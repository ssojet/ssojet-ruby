# frozen_string_literal: true

require "logger"
require "rails"
require "action_controller/railtie"
require "ssojet/rails"

# A minimal Rails app mounting the engine, with CSRF protection on (as in
# production, unlike Rails' default test environment).
class DummyRailsApp < Rails::Application
  config.root = File.expand_path("../../tmp/dummy", __dir__)
  config.eager_load = false
  config.secret_key_base = "a" * 64
  config.logger = Logger.new(nil)
  config.hosts.clear
  config.session_store :cookie_store, key: "_dummy_session"
  config.action_controller.allow_forgery_protection = true
  config.action_controller.forgery_protection_origin_check = true
  config.action_dispatch.show_exceptions = :rescuable
  config.active_support.deprecation = :silence

  routes.append do
    mount SSOJet::Engine, at: "/auth"
    get "/private" => "private#show"
    get "/token" => "private#token"
    get "/csrf" => "private#csrf"
    get "/remember" => "private#remember"
    get "/recall" => "private#recall"
    post "/api" => "private#show"
  end
end

DummyRailsApp.initialize!

# Defined after initialization, as an app's autoloaded controllers are.
class PrivateController < ActionController::Base
  before_action :authenticate_ssojet_user!, only: %i[show token]
  skip_forgery_protection only: :show

  def show = render(plain: "#{ssojet_user['sub']} #{ssojet_signed_in?}")
  def token = render(plain: ssojet_access_token)
  def csrf = render(plain: form_authenticity_token)

  def remember
    session[:cart] = "full"
    head :ok
  end

  def recall = render(plain: session[:cart].to_s)
end
