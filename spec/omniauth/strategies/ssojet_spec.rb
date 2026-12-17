# frozen_string_literal: true

require "logger"
require "rack/test"
require "rack/session"
require "ssojet/omniauth"

RSpec.describe OmniAuth::Strategies::SSOJet do
  include Rack::Test::Methods

  let(:client) { build_client(callback_path: "/auth/ssojet/callback") }
  let(:app) do
    client = self.client
    Rack::Builder.new do
      use Rack::Session::Cookie, secret: "s" * 64, key: "rack.session"
      use OmniAuth::Builder do
        provider :ssojet, client: client
      end
      run lambda { |env|
        auth = env["omniauth.auth"]
        [200, { "content-type" => "application/json" }, [auth ? JSON.generate(auth.to_hash) : "none"]]
      }
    end
  end

  around do |example|
    OmniAuth.config.logger = Logger.new(nil)
    validation = OmniAuth.config.request_validation_phase
    example.run
  ensure
    OmniAuth.config.request_validation_phase = validation
  end

  def url(path) = "#{SpecHelpers::APP}#{path}"

  def start_login(params = {})
    OmniAuth.config.request_validation_phase = nil
    post url("/auth/ssojet"), params
  end

  it "refuses a request phase without OmniAuth's CSRF token" do
    post url("/auth/ssojet")
    expect(last_response.location).to include("/auth/failure?message=authenticity_error")
  end

  it "does not start a login on GET" do
    get url("/auth/ssojet")
    expect(last_response.body).to eq("none")
  end

  it "forwards each allow-listed parameter, encoded, and drops the rest" do
    start_login(SpecHelpers::LOGIN_QUERY)
    expect_forwarded_login_params(last_response.location, url("/auth/ssojet/callback"))
  end

  it "builds the auth hash from the verified ID token" do
    start_login(organization: "org_1", nonce: "x")
    params = URI.decode_www_form(URI(last_response.location).query).to_h
    expect(params).to include("organization" => "org_1", "code_challenge_method" => "S256",
                              "redirect_uri" => url("/auth/ssojet/callback"))
    get url("/auth/ssojet/callback"), approve_at_provider(last_response.location)
    auth = JSON.parse(last_response.body)
    expect(auth).to include("provider" => "ssojet", "uid" => "user_1")
    expect(auth["info"]).to include("email" => "ada@example.com", "name" => "Ada Lovelace")
    expect(auth["credentials"]).to include("expires" => true)
    expect(auth["credentials"]["token"]).to start_with("at_")
    expect(auth["extra"]["raw_info"]["iss"]).to eq(MockProvider::ISSUER)
  end

  it "fails on a forged state" do
    start_login
    query = approve_at_provider(last_response.location)
    get url("/auth/ssojet/callback"), query.merge("state" => "forged")
    expect(last_response.location).to include("message=state_mismatch")
  end

  it "fails when the transaction is missing or reused" do
    start_login
    query = approve_at_provider(last_response.location)
    get url("/auth/ssojet/callback"), query
    get url("/auth/ssojet/callback"), query
    expect(last_response.location).to include("message=missing_transaction")
  end

  it "requires an SSOJet client" do
    strategy = described_class.new(nil, client: "nope")
    expect { strategy.callback_path }.to raise_error(SSOJet::ConfigError)
  end
end
