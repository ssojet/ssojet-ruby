# frozen_string_literal: true

require "rack/test"
require "ssojet/rack"
require_relative "../../support/fake_session"

RSpec.describe SSOJet::Rack::Middleware do
  include Rack::Test::Methods

  let(:client) { build_client }
  let(:on_error) { nil }

  let(:app) do
    client = self.client
    on_error = self.on_error
    middleware = described_class
    Rack::Builder.new do
      use FakeSession
      use middleware, client: client, on_error: on_error
      run lambda { |env|
        case env["PATH_INFO"]
        when "/me"
          user = SSOJet::Rack.user(env)
          [200, { "content-type" => "text/plain" }, [user ? "#{user['sub']} #{env['rack.session']['cart']}" : "anon"]]
        when "/token" then [200, {}, [SSOJet::Rack.access_token(env)]]
        else [404, {}, []]
        end
      }
    end
  end

  def url(path) = "#{SpecHelpers::APP}#{path}"

  def set_cookies = Array(last_response.headers["set-cookie"]).flat_map { _1.split("\n") }

  def cookie_header(name) = set_cookies.find { _1.start_with?("#{name}=") }

  def sign_in(return_to: "/dashboard")
    get url("/auth/login"), returnTo: return_to
    query = approve_at_provider(last_response.location)
    get url("/auth/callback"), query
  end

  describe "login" do
    it "redirects to SSOJet with forwarded parameters and sets the transaction cookie" do
      get url("/auth/login"), returnTo: "/dashboard", organization: "org_1", scope: "admin"
      expect(last_response.status).to eq(302)
      params = URI.decode_www_form(URI(last_response.location).query).to_h
      expect(params).to include("organization" => "org_1", "scope" => "openid profile email offline_access")
      header = cookie_header("__ssojet_tx")
      expect(header).to match(/HttpOnly/i).and match(/SameSite=Lax/i).and match(/secure/i)
        .and match(%r{path=/}i).and match(/max-age=600/i)
      expect(last_response.headers["cache-control"]).to eq("no-store")
    end

    it "forwards each allow-listed parameter, encoded, and drops the rest" do
      get url("/auth/login"), SpecHelpers::LOGIN_QUERY.merge("returnTo" => "/dashboard")
      expect_forwarded_login_params(last_response.location, url("/auth/callback"))
    end

    it "redirects to the returnTo path after the callback" do
      sign_in(return_to: "/after")
      expect(last_response.location).to eq("/after")
    end

    it "only answers GET" do
      post url("/auth/login")
      expect(last_response.status).to eq(405)
      expect(last_response.headers["allow"]).to eq("GET")
    end
  end

  describe "callback" do
    it "signs the user in, renews the app session and redirects to return_to" do
      sign_in
      expect(last_response.status).to eq(302)
      expect(last_response.location).to eq("/dashboard")
      expect(cookie_header("__ssojet_session")).to match(/HttpOnly/i).and match(/SameSite=Lax/i).and match(/secure/i)
      expect(cookie_header("__ssojet_tx")).to match(/max-age=0/i)
      expect(FakeSession.last.options[:renew]).to be(true)
      get url("/me")
      expect(last_response.body).to eq("user_1 full")
    end

    it "never redirects off-site" do
      sign_in(return_to: "https://evil.example.com/")
      expect(last_response.location).to eq("/")
    end

    it "fails closed on a forged state and clears the transaction" do
      get url("/auth/login")
      query = approve_at_provider(last_response.location)
      get url("/auth/callback"), query.merge("state" => "forged")
      expect(last_response.status).to eq(400)
      expect(last_response.body).to include("state_mismatch")
      expect(cookie_header("__ssojet_tx")).to match(/max-age=0/i)
      expect(cookie_header("__ssojet_session")).to be_nil
    end

    it "fails without the transaction cookie (cross-browser replay)" do
      get url("/auth/login")
      query = approve_at_provider(last_response.location)
      clear_cookies
      get url("/auth/callback"), query
      expect(last_response.body).to include("missing_transaction")
    end

    context "with a custom error handler" do
      let(:on_error) { ->(_env, error) { [401, { "content-type" => "text/plain" }, ["custom #{error.error}"]] } }

      it "uses it" do
        get url("/auth/callback"), error: "access_denied"
        expect([last_response.status, last_response.body]).to eq([401, "custom access_denied"])
      end
    end
  end

  describe "sessions" do
    it "treats a tampered session cookie as signed out and clears it" do
      sign_in
      set_cookie("__ssojet_session=tampered; path=/; secure", URI(url("/")))
      get url("/me")
      expect(last_response.body).to eq("anon")
      expect(cookie_header("__ssojet_session")).to match(/max-age=0/i)
    end

    it "splits a large session into chunks and reads them back" do
      provider.id_token_overrides = { "blob" => "x" * 6000 }
      sign_in
      names = set_cookies.map { _1.split("=").first }
      expect(names).to include("__ssojet_session.0", "__ssojet_session.1")
      get url("/me")
      expect(last_response.body).to eq("user_1 full")
    end

    it "refreshes the access token and rewrites the cookie" do
      provider.token_overrides = { "expires_in" => 30 }
      sign_in
      get url("/token")
      first = last_response.body
      expect(cookie_header("__ssojet_session")).not_to be_nil
      get url("/token")
      expect(last_response.body).not_to eq(first)
    end

    it "refuses an access token when signed out" do
      expect { get url("/token") }.to raise_error(SSOJet::SessionError)
    end

    it "passes other requests through untouched" do
      get url("/elsewhere")
      expect(last_response.status).to eq(404)
      expect(set_cookies).to be_empty
    end
  end

  describe "logout" do
    before { sign_in }

    it "requires POST" do
      get url("/auth/logout")
      expect(last_response.status).to eq(405)
    end

    it "refuses a POST without a same-origin Origin or Referer" do
      post url("/auth/logout")
      expect(last_response.status).to eq(403)
      post url("/auth/logout"), {}, "HTTP_ORIGIN" => "https://evil.example.com"
      expect(last_response.status).to eq(403)
      post url("/auth/logout"), {}, "HTTP_REFERER" => "https://evil.example.com/app.example.com"
      expect(last_response.status).to eq(403)
      get url("/me")
      expect(last_response.body).to start_with("user_1")
    end

    it "clears the session and redirects with 303" do
      post url("/auth/logout"), { returnTo: "//evil.example.com" }, "HTTP_ORIGIN" => SpecHelpers::APP
      expect(last_response.status).to eq(303)
      expect(last_response.location).to eq("#{SpecHelpers::APP}/")
      expect(cookie_header("__ssojet_session")).to match(/max-age=0/i)
      get url("/me")
      expect(last_response.body).to eq("anon")
    end

    it "accepts a same-origin Referer when Origin is absent" do
      post url("/auth/logout"), {}, "HTTP_REFERER" => "#{SpecHelpers::APP}/settings"
      expect(last_response.status).to eq(303)
    end
  end
end
