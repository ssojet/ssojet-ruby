# frozen_string_literal: true

# Loaded here, once the app is configured, rather than when the gem is required.
require_relative "../lib/ssojet/rails/sessions_controller"

# Routes of SSOJet::Engine, relative to where it is mounted. The controller is
# referenced directly, so no inflection rule for "SSOJet" is needed.
SSOJet::Engine.routes.draw do
  get "login", to: SSOJet::SessionsController.action(:login), as: :login
  get "callback", to: SSOJet::SessionsController.action(:callback), as: :callback
  post "logout", to: SSOJet::SessionsController.action(:logout), as: :logout
end
