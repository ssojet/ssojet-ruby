# frozen_string_literal: true

require "rack/test"
require_relative "../support/rails_app"

RSpec.describe SSOJet::Engine do
  include Rack::Test::Methods

  let(:client) { build_client }

  before { Rails.application.config.ssojet.client = client }

  after do
    Rails.application.config.ssojet.client = nil
    Rails.application.config.ssojet.on_error = nil
  end

  def app = Rails.application

  def url(path) = "#{SpecHelpers::APP}#{path}"

  def set_cookies = Array(last_response.headers["set-cookie"]).flat_map { _1.split("\n") }

  def cookie_header(name) = set_cookies.find { _1.start_with?("#{name}=") }

  def sign_in(return_to: "/private")
    get url("/auth/login"), returnTo: return_to, organization: "org_1"
    get url("/auth/callback"), approve_at_provider(last_response.location)
  end

  def csrf_token
    get url("/csrf")
    last_response.body
  end

  it "redirects signed-out browsers to login and back after the callback" do
    get url("/private")
    expect(last_response.location).to eq(url("/auth/login?returnTo=%2Fprivate"))
    get last_response.location
    expect(last_response.location).to start_with("https://tenant.auth.example.com/oauth2/authorize?")
    expect(URI.decode_www_form(URI(last_response.location).query).to_h).not_to have_key("organization")
    expect(cookie_header("__ssojet_tx")).to match(/httponly/i).and match(/samesite=lax/i).and match(/secure/i)
    get url("/auth/callback"), approve_at_provider(last_response.location)
    expect(last_response.location).to eq(url("/private"))
    expect(cookie_header("__ssojet_session")).to match(/httponly/i).and match(/samesite=lax/i).and match(/secure/i)
    get url("/private")
    expect(last_response.body).to eq("user_1 true")
  end

  it "forwards allow-listed login parameters" do
    get url("/auth/login"), organization: "org_1", nonce: "x"
    params = URI.decode_www_form(URI(last_response.location).query).to_h
    expect(params["organization"]).to eq("org_1")
    expect(params["nonce"]).not_to eq("x")
  end

  it "forwards each allow-listed parameter, encoded, and drops the rest" do
    get url("/auth/login"), SpecHelpers::LOGIN_QUERY.merge("returnTo" => "/private")
    expect_forwarded_login_params(last_response.location, url("/auth/callback"))
  end

  it "answers 401 to signed-out non-HTML requests" do
    post url("/api")
    expect(last_response.status).to eq(401)
  end

  it "resets the Rails session on login (session fixation)" do
    get url("/remember")
    get url("/recall")
    expect(last_response.body).to eq("full")
    sign_in
    get url("/recall")
    expect(last_response.body).to eq("")
  end

  it "rejects open redirects" do
    sign_in(return_to: "/%2F%2Fevil.example.com")
    expect(last_response.location).to eq(url("/"))
  end

  it "renders a safe error page for a failed callback" do
    get url("/auth/callback"), error: "access_denied", error_description: "<script>"
    expect(last_response.status).to eq(400)
    expect(last_response.body).to eq("Sign-in failed (idp_error). Please try again.")
  end

  it "calls a configured error handler" do
    Rails.application.config.ssojet.on_error = ->(error) { render plain: "nope #{error.code}", status: :forbidden }
    get url("/auth/callback"), code: "x", state: "y"
    expect([last_response.status, last_response.body]).to eq([403, "nope missing_transaction"])
  end

  it "refreshes the access token through the helper" do
    provider.token_overrides = { "expires_in" => 30 }
    sign_in
    get url("/token")
    first = last_response.body
    expect(cookie_header("__ssojet_session")).not_to be_nil
    get url("/token")
    expect(last_response.body).not_to eq(first)
  end

  describe "logout" do
    before { sign_in }

    it "is not routable with GET" do
      get url("/auth/logout")
      expect(last_response.status).to eq(404)
    end

    it "rejects a POST without the authenticity token" do
      post url("/auth/logout"), {}, "HTTP_ORIGIN" => SpecHelpers::APP
      expect(last_response.status).to eq(422)
      get url("/private")
      expect(last_response.body).to eq("user_1 true")
    end

    it "rejects a cross-origin POST even with a token" do
      token = csrf_token
      post url("/auth/logout"), { authenticity_token: token }, "HTTP_ORIGIN" => "https://evil.example.com"
      expect(last_response.status).to eq(422)
    end

    it "rejects a POST with a token but no Origin or Referer" do
      token = csrf_token
      post url("/auth/logout"), authenticity_token: token
      expect(last_response.status).to eq(403)
    end

    it "signs out with a valid token and same origin" do
      token = csrf_token
      post url("/auth/logout"), { authenticity_token: token, returnTo: "https://evil.example.com" },
           "HTTP_ORIGIN" => SpecHelpers::APP
      expect(last_response.status).to eq(303)
      expect(last_response.location).to eq(url("/"))
      expect(cookie_header("__ssojet_session")).to match(/max-age=0|expires=Thu, 01 Jan 1970/i)
      get url("/private")
      expect(last_response.status).to eq(302)
    end
  end

  it "explains a missing client" do
    Rails.application.config.ssojet.client = nil
    expect { described_class.client }.to raise_error(SSOJet::ConfigError, /config.ssojet.client/)
  end
end
