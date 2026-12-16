# frozen_string_literal: true

require "digest"
require "json"
require "uri"
require_relative "config"
require_relative "crypto"
require_relative "errors"
require_relative "http"
require_relative "id_token_verifier"
require_relative "session"
require_relative "transaction"

module SSOJet
  # The fields of the discovery document this SDK uses.
  Metadata = Data.define(:issuer, :authorization_endpoint, :token_endpoint, :jwks_uri, :userinfo_endpoint,
                         :end_session_endpoint, :revocation_endpoint, :raw) do
    def inspect
      "#<SSOJet::Metadata issuer=#{issuer.inspect}>"
    end
  end

  # Tokens from the token endpoint. +expires_at+ is epoch seconds.
  TokenSet = Data.define(:access_token, :expires_at, :refresh_token, :id_token, :scope, :token_type) do
    def inspect
      "#<SSOJet::TokenSet expires_at=#{expires_at} scope=#{scope.inspect}>"
    end
  end

  # +authorization_url+: redirect the browser here. +transaction_cookie+:
  # store in the short-lived transaction cookie.
  LoginStart = Data.define(:authorization_url, :transaction_cookie) do
    def inspect = "#<SSOJet::LoginStart>"
  end

  # +session_cookie+: store in the session cookie (and clear the transaction
  # cookie). +return_to+: same-origin path to redirect to, already sanitised.
  CallbackResult = Data.define(:session, :session_cookie, :return_to) do
    def inspect = "#<SSOJet::CallbackResult session=#{session.inspect} return_to=#{return_to.inspect}>"
  end

  # +changed+ is true when the tokens were refreshed and the session cookie
  # must be rewritten.
  AccessTokenResult = Data.define(:access_token, :session, :changed) do
    def inspect = "#<SSOJet::AccessTokenResult changed=#{changed}>"
  end

  # +idp_logout_supported+ is false when SSOJet advertises no
  # +end_session_endpoint+: only local cookies are cleared.
  LogoutResult = Data.define(:redirect_to, :idp_logout_supported)

  # Signs users in with SSOJet: OpenID Connect authorization code flow with
  # PKCE (S256), state and nonce, and ID-token verification.
  #
  # Framework-agnostic: it returns sealed cookie values and redirect URLs. The
  # Rack middleware, the Rails engine and the OmniAuth strategy set the cookies.
  # Discovery and the JWKS are cached per instance: create one client at boot
  # and share it (it is thread-safe).
  class Client
    RESERVED_PARAMS = %w[response_type client_id redirect_uri scope state nonce code_challenge
                         code_challenge_method].freeze
    REQUIRED_METADATA = %w[issuer authorization_endpoint token_endpoint jwks_uri].freeze
    FALLBACK_EXPIRES_IN = 3600
    REFRESH_REUSE_WINDOW = 30

    attr_reader :config

    # Options as Config, plus:
    # +http+:: a transport (see HTTP); default Net::HTTP with +timeout+ seconds.
    # +discovery_ttl+, +jwks_max_age+, +jwks_cooldown+:: cache lifetimes, seconds.
    def initialize(http: nil, timeout: 10, discovery_ttl: 3600, jwks_max_age: 600, jwks_cooldown: 30, **)
      @config = Config.new(**)
      @http = http || HTTP::NetHttp.new(timeout: timeout)
      @discovery_ttl = discovery_ttl
      @meta = nil
      @meta_at = 0.0
      @meta_lock = Mutex.new
      @refresh_lock = Mutex.new
      @recent_refreshes = {}
      @verifier = IdTokenVerifier.new(fetch_jwks: method(:fetch_jwks), max_age: jwks_max_age, cooldown: jwks_cooldown)
    end

    def redirect_uri = config.redirect_uri

    def inspect
      "#<SSOJet::Client domain=#{config.domain.inspect} client_id=#{config.client_id.inspect}>"
    end
    alias to_s inspect

    # The discovery document, cached for +discovery_ttl+ seconds. A failed
    # re-fetch keeps serving the previous document.
    def metadata(force_refresh: false)
      cached = fresh_meta
      return cached if cached && !force_refresh

      @meta_lock.synchronize do
        cached = fresh_meta
        return cached if cached && !force_refresh

        begin
          meta = fetch_metadata
        rescue DiscoveryError
          raise if @meta.nil? || force_refresh

          return @meta
        end
        @meta = meta
        @meta_at = monotonic
        meta
      end
    end

    # Builds the authorization URL and the sealed transaction cookie.
    # +authorization_params+ adds e.g. +connection+, +organization+,
    # +login_hint+ or +prompt+; the OIDC parameters set by the SDK cannot be
    # overridden.
    def start_login(return_to: "/", authorization_params: {})
      meta = metadata
      tx = Transaction.create(return_to: return_to)
      LoginStart.new(authorization_url: authorization_url(meta, tx, authorization_params),
                     transaction_cookie: tx.seal(config.session_secrets))
    end

    # Completes the login: checks state, exchanges the code (with the PKCE
    # verifier), verifies the ID token and its nonce. Pass the callback's
    # query parameters and the transaction cookie.
    def handle_callback(code:, state:, transaction_cookie:, error: nil, error_description: nil, iss: nil)
      check_callback_error(error, error_description)
      tx = open_transaction(code, transaction_cookie)
      # CSRF check, before any network call.
      unless Crypto.secure_compare(state, tx.state)
        raise CallbackError.new("State parameter did not match the login request; the callback may be forged",
                                code: "state_mismatch")
      end

      meta = metadata
      # RFC 9207: when the IdP names itself in the callback, it must be the issuer used.
      if iss && iss != meta.issuer
        raise CallbackError.new("The callback came from an unexpected issuer", code: "issuer_mismatch")
      end

      tokens = token_request(meta.token_endpoint, "grant_type" => "authorization_code", "code" => code,
                                                  "redirect_uri" => config.redirect_uri,
                                                  "code_verifier" => tx.code_verifier,
                                                  "client_id" => config.client_id)
      unless tokens.id_token
        raise TokenError, 'Token response did not include an id_token. Ensure the "openid" scope is granted.'
      end

      claims = verify_id_token(tokens.id_token, nonce: tx.nonce)
      session = Session.new(user: claims, access_token: tokens.access_token, id_token: tokens.id_token,
                            expires_at: tokens.expires_at, refresh_token: tokens.refresh_token)
      CallbackResult.new(session: session, session_cookie: seal_session(session), return_to: tx.return_to)
    end

    # Verifies an ID token and returns its claims. See IdTokenVerifier.
    def verify_id_token(id_token, nonce: nil)
      @verifier.verify(id_token, jwks_uri: metadata.jwks_uri, issuer: config.issuer, audience: config.client_id,
                                 leeway: config.clock_tolerance, nonce: nonce)
    end

    # Uses a refresh token. Concurrent calls with the same token share one
    # request, so parallel requests on an expired session do not race.
    def refresh_tokens(refresh_token)
      key = Digest::SHA256.hexdigest(refresh_token)
      @refresh_lock.synchronize do
        now = monotonic
        @recent_refreshes.delete_if { |_, (at, _)| now - at >= REFRESH_REUSE_WINDOW }
        hit = @recent_refreshes[key]
        return hit[1] if hit

        tokens = token_request(metadata.token_endpoint, "grant_type" => "refresh_token",
                                                        "refresh_token" => refresh_token,
                                                        "client_id" => config.client_id)
        # Rotation is optional; without a new refresh token, keep the old one.
        tokens = tokens.with(refresh_token: refresh_token) if tokens.refresh_token.nil?
        @recent_refreshes[key] = [now, tokens]
        tokens
      end
    end

    # A valid access token for +session+, refreshed when within +skew+
    # seconds of expiry. When +changed+, re-seal the returned session.
    def access_token(session, skew: 60)
      unless session.expired?(skew: skew)
        return AccessTokenResult.new(access_token: session.access_token, session: session, changed: false)
      end
      unless session.refresh_token
        raise TokenError.new("The access token has expired and no refresh token is available. Request the " \
                             '"offline_access" scope to enable refresh.', code: "refresh_unavailable")
      end

      tokens = refresh_tokens(session.refresh_token)
      updated = session.with_tokens(access_token: tokens.access_token, expires_at: tokens.expires_at,
                                    refresh_token: tokens.refresh_token, id_token: tokens.id_token)
      AccessTokenResult.new(access_token: updated.access_token, session: updated, changed: true)
    end

    # Claims from the userinfo endpoint.
    def userinfo(access_token)
      endpoint = metadata.userinfo_endpoint
      raise DiscoveryError, "The identity provider advertises no userinfo_endpoint" unless endpoint

      response = send_request("GET", endpoint, { "authorization" => "Bearer #{access_token}" }, nil, "userinfo")
      raise TokenError, "Userinfo request failed with HTTP #{response.status}" unless response.status == 200

      data = parse_json(response.body)
      raise TokenError, "Userinfo response was not a JSON object" unless data.is_a?(Hash)

      data
    end

    # Opens a session cookie; raises SessionError when invalid or issued for
    # another tenant or application.
    def read_session(session_cookie)
      session = Session.unseal(session_cookie, config.session_secrets)
      raise SessionError, "Session was issued for a different tenant" unless session.user["iss"] == config.issuer
      unless Array(session.user["aud"]).include?(config.client_id)
        raise SessionError, "Session was issued for a different application"
      end

      session
    end

    def seal_session(session)
      session.seal(config.session_secrets, config.session_ttl)
    end

    # Opens a transaction cookie. Exposed for adapters and tests.
    def read_transaction(transaction_cookie)
      Transaction.unseal(transaction_cookie, config.session_secrets)
    end

    # Where to send the browser after the local session cookies are cleared.
    # SSOJet advertises no end_session_endpoint today, so this normally is
    # the app URL with +idp_logout_supported+ false; RP-initiated logout is
    # used automatically once the endpoint is published.
    def logout(return_to: "/", id_token: nil)
      return_url = "#{config.app_base_url}#{ReturnTo.sanitize(return_to)}"
      endpoint = metadata.end_session_endpoint
      return LogoutResult.new(redirect_to: return_url, idp_logout_supported: false) unless endpoint

      params = { "post_logout_redirect_uri" => return_url, "client_id" => config.client_id }
      params["id_token_hint"] = id_token if id_token
      LogoutResult.new(redirect_to: with_query(endpoint, params), idp_logout_supported: true)
    end

    private

    def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    def fresh_meta
      @meta if @meta && monotonic - @meta_at < @discovery_ttl
    end

    def fetch_metadata
      url = config.discovery_url
      response = begin
        @http.call("GET", url, base_headers, nil)
      rescue HTTP::TransportError
        raise DiscoveryError, "Could not reach the discovery document at #{url}"
      end
      raise DiscoveryError, "Discovery request to #{url} failed with HTTP #{response.status}" if response.status != 200

      data = parse_json(response.body)
      raise DiscoveryError, "Discovery document at #{url} was not a JSON object" unless data.is_a?(Hash)

      build_metadata(data, url)
    end

    def build_metadata(data, url)
      REQUIRED_METADATA.each do |name|
        unless data[name].is_a?(String) && !data[name].empty?
          raise DiscoveryError, "Discovery document at #{url} is missing required field #{name.inspect}"
        end
      end
      # OIDC Discovery 4.3: the returned issuer must match the one requested.
      unless data["issuer"] == config.discovery_issuer
        raise DiscoveryError, "Discovery issuer #{data['issuer'].inspect} does not match " \
                              "expected #{config.discovery_issuer.inspect}"
      end

      optional = ->(name) { data[name].is_a?(String) && !data[name].empty? ? data[name] : nil }
      Metadata.new(issuer: data["issuer"], authorization_endpoint: data["authorization_endpoint"],
                   token_endpoint: data["token_endpoint"], jwks_uri: data["jwks_uri"],
                   userinfo_endpoint: optional.call("userinfo_endpoint"),
                   end_session_endpoint: optional.call("end_session_endpoint"),
                   revocation_endpoint: optional.call("revocation_endpoint"), raw: data.freeze)
    end

    def authorization_url(meta, transaction, extra)
      merged = config.authorization_params.merge((extra || {}).to_h { |k, v| [k.to_s, v.to_s] })
      reserved = merged.keys & RESERVED_PARAMS
      unless reserved.empty?
        raise ConfigError, "authorization_params may not override the reserved OIDC parameter #{reserved.first.inspect}"
      end

      params = {
        "response_type" => "code", "client_id" => config.client_id, "redirect_uri" => config.redirect_uri,
        "scope" => config.scope, "state" => transaction.state, "nonce" => transaction.nonce,
        "code_challenge" => transaction.code_challenge, "code_challenge_method" => "S256"
      }.merge(merged)
      with_query(meta.authorization_endpoint, params)
    end

    def with_query(url, params)
      uri = URI.parse(url)
      existing = URI.decode_www_form(uri.query || "").reject { |k, _| params.key?(k) }
      uri.query = URI.encode_www_form(existing + params.to_a)
      uri.to_s
    end

    def check_callback_error(error, description)
      return if error.nil? || error.to_s.empty?

      detail = description.to_s.empty? ? "" : ": #{description.to_s[0, 300]}"
      raise CallbackError.new("The identity provider returned #{error.to_s[0, 100].inspect}#{detail}",
                              code: "idp_error", error: error, error_description: description)
    end

    def open_transaction(code, transaction_cookie)
      if transaction_cookie.nil? || transaction_cookie.empty?
        raise CallbackError.new("No login transaction cookie was present. The login may have expired or " \
                                "cookies may be blocked.", code: "missing_transaction")
      end
      if code.nil? || code.to_s.empty?
        raise CallbackError.new("The callback did not include an authorization code", code: "missing_code")
      end

      read_transaction(transaction_cookie)
    rescue SessionError
      raise CallbackError.new("The login transaction cookie is invalid or has expired; restart the login",
                              code: "invalid_transaction")
    end

    def token_request(endpoint, form)
      credentials = ["#{form_escape(config.client_id)}:#{form_escape(config.client_secret)}"].pack("m0")
      headers = base_headers.merge("content-type" => "application/x-www-form-urlencoded",
                                   "authorization" => "Basic #{credentials}")
      response = send_request("POST", endpoint, headers, URI.encode_www_form(form), "token endpoint")
      parse_token_response(response)
    end

    # RFC 6749 section 2.3.1: credentials are percent-encoded before Basic
    # (SSOJet decodes them; %20 rather than "+" for a space).
    def form_escape(value) = URI.encode_uri_component(value)

    def send_request(method, url, headers, body, what)
      @http.call(method, url, base_headers.merge(headers), body)
    rescue HTTP::TransportError
      raise TokenError, "Could not reach the #{what}"
    end

    def parse_token_response(response)
      data = parse_json(response.body)
      raise TokenError, "Token endpoint returned a non-JSON response (HTTP #{response.status})" unless data.is_a?(Hash)

      if response.status != 200 || data["error"]
        error = data["error"] || response.status
        desc = data["error_description"].is_a?(String) ? ": #{data['error_description'][0, 300]}" : ""
        raise TokenError.new("Token request failed with #{error.to_s[0, 100].inspect}#{desc}",
                             code: "token_request_failed")
      end
      build_token_set(data)
    end

    def build_token_set(data)
      access = data["access_token"]
      raise TokenError, "Token endpoint response did not include an access_token" unless access.is_a?(String) &&
                                                                                         !access.empty?

      expires_in = data["expires_in"]
      expires_in = FALLBACK_EXPIRES_IN unless expires_in.is_a?(Numeric) && expires_in.positive?
      opt = ->(name) { data[name].is_a?(String) && !data[name].empty? ? data[name] : nil }
      TokenSet.new(access_token: access, expires_at: Time.now.to_i + expires_in.to_i,
                   refresh_token: opt.call("refresh_token"), id_token: opt.call("id_token"),
                   scope: opt.call("scope"), token_type: opt.call("token_type"))
    end

    def fetch_jwks(uri)
      response = send_request("GET", uri, {}, nil, "JWKS")
      raise TokenError, "JWKS request failed with HTTP #{response.status}" unless response.status == 200

      data = parse_json(response.body)
      keys = data.is_a?(Hash) ? data["keys"] : nil
      raise TokenError, "JWKS has no keys array" unless keys.is_a?(Array)

      keys.grep(Hash)
    end

    def parse_json(body)
      JSON.parse(body.to_s)
    rescue JSON::ParserError
      nil
    end

    def base_headers
      { "accept" => "application/json", "user-agent" => HTTP::USER_AGENT }
    end
  end
end
