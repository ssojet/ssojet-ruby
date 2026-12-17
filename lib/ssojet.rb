# frozen_string_literal: true

require_relative "ssojet/version"
require_relative "ssojet/errors"
require_relative "ssojet/crypto"
require_relative "ssojet/http"
require_relative "ssojet/config"
require_relative "ssojet/transaction"
require_relative "ssojet/session"
require_relative "ssojet/id_token_verifier"
require_relative "ssojet/client"
require_relative "ssojet/cookies"
require_relative "ssojet/webhook"
require_relative "ssojet/management/client"

# In a Rails app (Bundler requires the gem after Rails), load the engine too.
require_relative "ssojet/rails" if defined?(Rails::Railtie)

# The official SSOJet SDK for Ruby.
#
# * SSOJet::Client: sign users in (OIDC authorization code + PKCE).
# * SSOJet::Rack::Middleware (<tt>require "ssojet/rack"</tt>) and
#   SSOJet::Engine (<tt>require "ssojet/rails"</tt>): web integration.
# * OmniAuth::Strategies::SSOJet (<tt>require "ssojet/omniauth"</tt>).
# * SSOJet::Management::Client: the Management API.
# * SSOJet::Webhook.verify: webhook signature verification.
module SSOJet
end
