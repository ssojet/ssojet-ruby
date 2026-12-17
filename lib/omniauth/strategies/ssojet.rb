# frozen_string_literal: true

require "omniauth"
require_relative "../../ssojet"

module OmniAuth
  module Strategies
    # OmniAuth strategy for SSOJet, for apps that already use OmniAuth (often
    # with Devise) and manage their own user session.
    #
    #   use OmniAuth::Builder do
    #     provider :ssojet, client: SSOJET_CLIENT   # client.config.callback_path "/auth/ssojet/callback"
    #   end
    #
    # The login transaction (state, nonce, PKCE verifier) is kept, sealed, in
    # the Rack session; the ID token is verified by SSOJet::Client. As with
    # every OmniAuth strategy, the request phase is a POST guarded by
    # OmniAuth's request validation (omniauth-rails_csrf_protection on Rails),
    # and the app must reset its session when it signs the user in.
    class SSOJet
      include OmniAuth::Strategy

      TRANSACTION_KEY = "omniauth.ssojet.transaction"

      option :name, "ssojet"
      # The ::SSOJet::Client to use (required).
      option :client, nil
      # Request-phase parameters forwarded to SSOJet.
      option :forward_params, %w[connection_id connection organization login_hint prompt]

      args [:client]

      uid { claims["sub"] }

      info do
        {
          "name" => claims["name"], "email" => claims["email"], "email_verified" => claims["email_verified"],
          "first_name" => claims["given_name"], "last_name" => claims["family_name"],
          "nickname" => claims["preferred_username"], "image" => claims["picture"]
        }.compact
      end

      credentials do
        session_data = @ssojet_result.session
        { "token" => session_data.access_token, "refresh_token" => session_data.refresh_token,
          "id_token" => session_data.id_token, "expires_at" => session_data.expires_at, "expires" => true }.compact
      end

      extra { { "raw_info" => claims } }

      def request_phase
        forwarded = Array(options.forward_params).to_h { [_1.to_s, request.params[_1.to_s]] }
                                                 .select { |_, v| v.is_a?(String) && !v.empty? }
        start = ssojet_client.start_login(return_to: "/", authorization_params: forwarded)
        session[TRANSACTION_KEY] = start.transaction_cookie
        redirect start.authorization_url
      end

      def callback_phase
        params = request.GET
        @ssojet_result = ssojet_client.handle_callback(
          code: params["code"], state: params["state"], transaction_cookie: session.delete(TRANSACTION_KEY),
          error: params["error"], error_description: params["error_description"], iss: params["iss"]
        )
        super
      rescue ::SSOJet::CallbackError, ::SSOJet::TokenError, ::SSOJet::DiscoveryError => e
        fail!(e.code.to_sym, e)
      end

      # The callback path is the one the client's redirect_uri names, so the
      # two cannot disagree.
      def callback_path
        ssojet_client.config.callback_path
      end

      private

      def claims = @ssojet_result.session.user

      def ssojet_client
        client = options.client
        unless client.is_a?(::SSOJet::Client)
          raise ::SSOJet::ConfigError, "provider :ssojet needs client: an SSOJet::Client"
        end

        client
      end
    end
  end
end

OmniAuth.config.add_camelization("ssojet", "SSOJet")
