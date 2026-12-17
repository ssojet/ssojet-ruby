# frozen_string_literal: true

require "rack"
require_relative "../ssojet"

module SSOJet
  # Rack integration: login, callback and logout routes plus per-request
  # access to the signed-in session. Works with any Rack app (Sinatra, Roda,
  # Hanami, plain Rack); Rails apps can use it or SSOJet::Engine.
  #
  #   use SSOJet::Rack::Middleware, client: SSOJET_CLIENT
  #
  # Routes (configurable): <tt>GET /auth/login?returnTo=/path</tt>,
  # <tt>GET {callback_path}</tt>, <tt>POST /auth/logout</tt>.
  module Rack
    ENV_CLIENT = "ssojet.client"
    ENV_SESSION = "ssojet.session"
    ENV_UPDATED = "ssojet.session.updated"
    ENV_INVALID = "ssojet.session.invalid"

    module_function

    # The signed-in Session for this request, or nil. Read once and cached.
    def session(env)
      return env[ENV_UPDATED] if env[ENV_UPDATED]
      return env[ENV_SESSION] if env.key?(ENV_SESSION)

      env[ENV_SESSION] = begin
        sealed = Cookies.read_session(::Rack::Request.new(env).cookies)
        sealed && env.fetch(ENV_CLIENT).read_session(sealed)
      rescue SessionError
        env[ENV_INVALID] = true
        nil
      end
    end

    # The verified ID-token claims of the signed-in user, or nil.
    def user(env) = session(env)&.user

    # A valid access token, refreshed when near expiry (the middleware then
    # rewrites the session cookie). Raises SessionError when signed out.
    def access_token(env)
      current = session(env) or raise SessionError.new("Not signed in", code: "not_signed_in")
      result = env.fetch(ENV_CLIENT).access_token(current)
      env[ENV_UPDATED] = result.session if result.changed
      result.access_token
    end

    # Applies cookie operations to a Rack::Response.
    def apply(response, ops, config)
      attributes = Cookies.attributes(config)
      ops.each do |op|
        if op.delete?
          response.delete_cookie(op.name, path: "/")
        else
          response.set_cookie(op.name, attributes.merge(value: op.value, max_age: op.max_age.to_s))
        end
      end
    end

    # The middleware. Options:
    # +client+:: an SSOJet::Client (required).
    # +login_path+, +logout_path+:: route paths; the callback is the client's +callback_path+.
    # +login_params+:: query parameters of the login route forwarded to SSOJet.
    # +on_error+:: <tt>call(env, error)</tt> returning a Rack response for a failed callback.
    class Middleware
      RETURN_TO = "returnTo"
      DEFAULT_LOGIN_PARAMS = %w[connection_id connection organization login_hint prompt].freeze

      def initialize(app, client:, login_path: "/auth/login", logout_path: "/auth/logout",
                     login_params: DEFAULT_LOGIN_PARAMS, on_error: nil)
        @app = app
        @client = client
        @login_path = login_path
        @logout_path = logout_path
        @callback_path = URI.parse(client.config.callback_path).path
        @login_params = login_params.map(&:to_s)
        @on_error = on_error || method(:default_error)
      end

      def call(env)
        env[ENV_CLIENT] = @client
        case env["PATH_INFO"]
        when @login_path then only("GET", env) { login(env) }
        when @callback_path then only("GET", env) { callback(env) }
        when @logout_path then only("POST", env) { logout(env) }
        else pass(env)
        end
      end

      private

      def only(method, env)
        method_ok = env["REQUEST_METHOD"] == method || (method == "GET" && env["REQUEST_METHOD"] == "HEAD")
        return yield if method_ok

        [405, { "allow" => method, "content-type" => "text/plain", "cache-control" => "no-store" },
         ["Method Not Allowed"]]
      end

      def pass(env)
        status, headers, body = @app.call(env)
        updated = env[ENV_UPDATED]
        return [status, headers, body] unless updated || env[ENV_INVALID]

        response = ::Rack::Response.new(body, status, headers)
        cookies = ::Rack::Request.new(env).cookies
        ops = if updated
                Cookies.write_session(@client.seal_session(updated), cookies, @client.config.session_ttl)
              else
                Cookies.clear_session(cookies)
              end
        Rack.apply(response, ops, @client.config)
        response.finish
      end

      def login(env)
        request = ::Rack::Request.new(env)
        params = @login_params.to_h { [_1, request.GET[_1]] }.select { |_, v| v.is_a?(String) && !v.empty? }
        start = @client.start_login(return_to: request.GET[RETURN_TO], authorization_params: params)
        redirect(start.authorization_url) do |response|
          Rack.apply(response, [Cookies.store_transaction(start.transaction_cookie)], config)
        end
      end

      def callback(env)
        request = ::Rack::Request.new(env)
        query = request.GET
        result = @client.handle_callback(
          code: query["code"], state: query["state"], transaction_cookie: request.cookies[Cookies::TRANSACTION],
          error: query["error"], error_description: query["error_description"], iss: query["iss"]
        )
        reset_rack_session(env)
        ops = Cookies.write_session(result.session_cookie, request.cookies, config.session_ttl) +
              [Cookies.clear_transaction]
        redirect(result.return_to) { Rack.apply(_1, ops, config) }
      rescue CallbackError, TokenError, DiscoveryError => e
        status, headers, body = @on_error.call(env, e)
        response = ::Rack::Response.new(body, status, headers)
        Rack.apply(response, [Cookies.clear_transaction], config)
        response.finish
      end

      def logout(env)
        request = ::Rack::Request.new(env)
        unless Cookies.same_origin?(request.get_header("HTTP_ORIGIN"), request.referer, config.app_origin)
          return [403, { "content-type" => "text/plain", "cache-control" => "no-store" }, ["Forbidden"]]
        end

        id_token = Rack.session(env)&.id_token
        reset_rack_session(env)
        result = @client.logout(return_to: request.POST[RETURN_TO] || request.GET[RETURN_TO], id_token: id_token)
        ops = Cookies.clear_session(request.cookies) + [Cookies.clear_transaction]
        redirect(result.redirect_to, 303) { Rack.apply(_1, ops, config) }
      end

      # Session fixation defence: the app's own Rack session (if any) is
      # emptied and given a new ID whenever the signed-in user changes.
      def reset_rack_session(env)
        session = env["rack.session"]
        session&.clear
        options = env["rack.session.options"]
        options[:renew] = true if options.respond_to?(:[]=)
      end

      def redirect(location, status = 302)
        response = ::Rack::Response.new([], status, { "location" => location, "cache-control" => "no-store" })
        yield response
        response.finish
      end

      def config = @client.config

      def default_error(_env, error)
        message = "Sign-in failed (#{error.code}). Please try again."
        [400, { "content-type" => "text/plain; charset=utf-8", "cache-control" => "no-store" }, [message]]
      end
    end
  end
end
