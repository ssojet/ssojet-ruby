# frozen_string_literal: true

require "rails"
require "action_controller/railtie"
require_relative "../ssojet"
require_relative "rails/controller_helpers"

# Rails integration for SSOJet (loaded by <tt>require "ssojet/rails"</tt>).
module SSOJet
  # Rails engine: login, callback and logout routes, plus controller helpers.
  #
  #   # config/initializers/ssojet.rb
  #   Rails.application.config.ssojet.client = SSOJet::Client.new(
  #     domain: ENV.fetch("SSOJET_DOMAIN"), client_id: ..., client_secret: ...,
  #     app_base_url: "https://app.example.com", session_secrets: [ENV.fetch("SSOJET_SESSION_ENCRYPTION_KEY")]
  #   )
  #
  #   # config/routes.rb (the client's callback_path must be "/auth/callback")
  #   mount SSOJet::Engine, at: "/auth"
  #
  # Logout is a POST protected by Rails' authenticity token and an Origin
  # check: <tt>button_to "Sign out", ssojet.logout_path</tt>.
  class Engine < ::Rails::Engine
    isolate_namespace SSOJet
    engine_name "ssojet"

    config.ssojet = ActiveSupport::OrderedOptions.new
    # The SSOJet::Client the engine uses (required).
    config.ssojet.client = nil
    # Query parameters of the login route forwarded to SSOJet.
    config.ssojet.login_params = %w[connection_id connection organization login_hint prompt]
    # Called in the controller with the error when a callback fails; when
    # nil, a plain 400 page is rendered.
    config.ssojet.on_error = nil

    def self.settings = ::Rails.application.config.ssojet

    def self.client
      settings.client or raise ConfigError, "Set Rails.application.config.ssojet.client to an SSOJet::Client"
    end

    initializer "ssojet.controller_helpers" do
      ActiveSupport.on_load(:action_controller_base) { include SSOJet::ControllerHelpers }
    end
  end
end
