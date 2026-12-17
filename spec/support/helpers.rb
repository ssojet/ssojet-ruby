# frozen_string_literal: true

module SpecHelpers
  SESSION_SECRET = "0123456789abcdef0123456789abcdef-session"
  APP = "https://app.example.com"
  FORWARDED = %w[connection_id connection organization login_hint prompt].freeze
  # Every allow-listed login parameter, plus values that need encoding and
  # parameters that must never reach /authorize.
  LOGIN_QUERY = {
    "connection_id" => "conn_1", "connection" => "acme-okta", "organization" => "org 1&x=y",
    "login_hint" => "jane+x@acme.com", "prompt" => "login",
    "max_age" => "0", "redirect_uri" => "https://evil.example.com/cb", "foo" => "bar"
  }.freeze

  # Asserts the authorize URL carries exactly the allow-listed login parameters.
  def expect_forwarded_login_params(location, redirect_uri)
    params = URI.decode_www_form(URI(location).query).to_h
    FORWARDED.each { expect(params[_1]).to eq(LOGIN_QUERY[_1]) }
    expect(params.keys).not_to include("max_age", "foo", "x", "returnTo")
    expect(params["redirect_uri"]).to eq(redirect_uri)
    expect(location).to include("login_hint=jane%2Bx%40acme.com").and include("organization=org+1%26x%3Dy")
  end

  def provider
    @provider ||= MockProvider.new.tap do |p|
      stub_request(:any, %r{\Ahttps://tenant\.auth\.example\.com/}).to_rack(p)
    end
  end

  def build_client(**overrides)
    provider
    SSOJet::Client.new(domain: "tenant.auth.example.com", client_id: MockProvider::CLIENT_ID,
                       client_secret: MockProvider::CLIENT_SECRET, app_base_url: APP,
                       session_secrets: [SESSION_SECRET], **overrides)
  end

  # Runs the authorize step at the mock provider and returns the callback query.
  def approve_at_provider(url)
    response = Net::HTTP.get_response(URI(url))
    URI.decode_www_form(URI(response["location"]).query).to_h
  end
end
