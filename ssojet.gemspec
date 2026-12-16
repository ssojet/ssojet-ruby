# frozen_string_literal: true

require_relative "lib/ssojet/version"

Gem::Specification.new do |spec|
  spec.name = "ssojet"
  spec.version = SSOJet::VERSION
  spec.authors = ["SSOJet"]
  spec.summary = "Official SSOJet SDK for Ruby: OIDC login, Rack and Rails integration, " \
                 "OmniAuth strategy, Management API client and webhook verification."
  spec.description = <<~DESC
    Sign users in with SSOJet (OpenID Connect authorization code flow with PKCE,
    ID-token verification against the JWKS), protect Rack and Rails apps with
    encrypted session cookies, call the SSOJet Management API and verify webhook
    deliveries.
  DESC
  spec.homepage = "https://github.com/ssojet/ssojet-ruby"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2"

  spec.metadata = {
    "homepage_uri" => spec.homepage,
    "source_code_uri" => spec.homepage,
    "changelog_uri" => "#{spec.homepage}/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "#{spec.homepage}/issues",
    "documentation_uri" => "#{spec.homepage}#readme",
    "rubygems_mfa_required" => "true"
  }

  spec.files = Dir["lib/**/*.rb", "config/**/*.rb", "README.md", "CHANGELOG.md", "LICENSE", "SECURITY.md"]
  spec.require_paths = ["lib"]

  # The one runtime dependency: ID-token signature and claim verification.
  # Rack, Rails and OmniAuth are optional and loaded only by their adapters.
  spec.add_dependency "jwt", ">= 2.10", "< 4"
end
