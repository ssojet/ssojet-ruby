# frozen_string_literal: true

require "active_support/concern"

module SSOJet
  # Included into every ActionController::Base controller by SSOJet::Engine.
  #
  #   before_action :authenticate_ssojet_user!
  #   ssojet_user["email"]         # verified ID-token claims
  #   ssojet_access_token          # refreshed when near expiry
  module ControllerHelpers
    extend ActiveSupport::Concern

    included do
      helper_method :ssojet_user, :ssojet_signed_in? if respond_to?(:helper_method)
    end

    def ssojet_client = SSOJet::Engine.client

    # The signed-in SSOJet::Session, or nil.
    def ssojet_session
      return @ssojet_session if defined?(@ssojet_session)

      sealed = Cookies.read_session(request.cookies)
      @ssojet_session = sealed && ssojet_client.read_session(sealed)
    rescue SessionError
      @ssojet_session = nil
    end

    # The verified ID-token claims of the signed-in user, or nil.
    def ssojet_user = ssojet_session&.user

    def ssojet_signed_in? = !ssojet_session.nil?

    # before_action: sends signed-out browsers to the login route (and back
    # afterwards); other requests get 401.
    def authenticate_ssojet_user!
      return if ssojet_signed_in?

      if request.get? && request.format.html?
        redirect_to ssojet.login_path(return_to: request.fullpath)
      else
        head :unauthorized
      end
    end

    # A valid access token, refreshed when near expiry; the session cookie
    # is rewritten when it was. Raises SessionError when signed out.
    def ssojet_access_token
      current = ssojet_session or raise SessionError.new("Not signed in", code: "not_signed_in")
      result = ssojet_client.access_token(current)
      if result.changed
        sealed = ssojet_client.seal_session(result.session)
        ssojet_apply_cookies(Cookies.write_session(sealed, request.cookies, ssojet_client.config.session_ttl))
        @ssojet_session = result.session
      end
      result.access_token
    end

    private

    def ssojet_apply_cookies(ops)
      attributes = Cookies.attributes(ssojet_client.config)
      ops.each do |op|
        if op.delete?
          cookies.delete(op.name, path: "/")
        else
          cookies[op.name] = attributes.merge(value: op.value, expires: Time.now + op.max_age)
        end
      end
    end
  end
end
