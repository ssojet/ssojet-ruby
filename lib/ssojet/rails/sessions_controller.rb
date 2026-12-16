# frozen_string_literal: true

module SSOJet
  # The engine's login, callback and logout actions.
  class SessionsController < ActionController::Base
    # Logout is a POST that needs Rails' authenticity token (and, below, a
    # same-origin Origin/Referer), so a cross-site form cannot sign users out.
    protect_from_forgery with: :exception
    before_action :verify_same_origin, only: :logout
    after_action :no_store

    def login
      start = ssojet_client.start_login(return_to: params[:return_to], authorization_params: login_params)
      ssojet_apply_cookies([Cookies.store_transaction(start.transaction_cookie)])
      redirect_to start.authorization_url, allow_other_host: true
    end

    def callback
      result = ssojet_client.handle_callback(
        code: params[:code], state: params[:state], transaction_cookie: request.cookies[Cookies::TRANSACTION],
        error: params[:error], error_description: params[:error_description], iss: params[:iss]
      )
      # Session fixation defence: a new Rails session for the new user.
      reset_session
      ops = Cookies.write_session(result.session_cookie, request.cookies, ssojet_client.config.session_ttl)
      ssojet_apply_cookies(ops + [Cookies.clear_transaction])
      redirect_to result.return_to
    rescue CallbackError, TokenError, DiscoveryError => e
      ssojet_apply_cookies([Cookies.clear_transaction])
      handle_error(e)
    end

    def logout
      id_token = ssojet_session&.id_token
      reset_session
      ssojet_apply_cookies(Cookies.clear_session(request.cookies) + [Cookies.clear_transaction])
      result = ssojet_client.logout(return_to: params[:return_to], id_token: id_token)
      redirect_to result.redirect_to, allow_other_host: result.idp_logout_supported, status: :see_other
    end

    private

    def login_params
      Engine.settings.login_params.to_h { [_1.to_s, params[_1]] }.select { |_, v| v.is_a?(String) && !v.empty? }
    end

    def verify_same_origin
      return if Cookies.same_origin?(request.origin, request.referer, ssojet_client.config.app_origin)

      head :forbidden
    end

    def handle_error(error)
      handler = Engine.settings.on_error
      return instance_exec(error, &handler) if handler

      render plain: "Sign-in failed (#{error.code}). Please try again.", status: :bad_request
    end

    def no_store
      response.headers["Cache-Control"] = "no-store"
    end
  end
end
