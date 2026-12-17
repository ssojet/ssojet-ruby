# frozen_string_literal: true

RSpec.describe SSOJet::Client do
  let(:client) { build_client }

  before { provider }

  def login_and_callback(client = self.client, return_to: "/dashboard")
    start = client.start_login(return_to: return_to)
    query = approve_at_provider(start.authorization_url)
    client.handle_callback(code: query["code"], state: query["state"], iss: query["iss"],
                           transaction_cookie: start.transaction_cookie)
  end

  describe "discovery" do
    it "fetches and caches the document" do
      2.times { client.metadata }
      expect(provider.count("/.well-known/openid-configuration")).to eq(1)
      expect(client.metadata.issuer).to eq(MockProvider::ISSUER)
      expect(client.metadata.end_session_endpoint).to be_nil
    end

    it "rejects an issuer that differs from the requested one" do
      provider.discovery_overrides = { "issuer" => "https://evil.example.com/" }
      expect { client.metadata }.to raise_error(SSOJet::DiscoveryError, /does not match/)
    end

    it "rejects a document missing a required field" do
      provider.discovery_overrides = { "jwks_uri" => nil }
      expect { client.metadata }.to raise_error(SSOJet::DiscoveryError, /jwks_uri/)
    end

    it "fails on HTTP errors and non-JSON bodies" do
      stub_request(:get, /openid-configuration/).to_return(status: 500)
      expect { client.metadata }.to raise_error(SSOJet::DiscoveryError, /HTTP 500/)
      stub_request(:get, /openid-configuration/).to_return(status: 200, body: "<html>")
      expect { client.metadata }.to raise_error(SSOJet::DiscoveryError, /JSON object/)
    end

    it "fails when the endpoint is unreachable" do
      stub_request(:get, /openid-configuration/).to_raise(SocketError)
      expect { client.metadata }.to raise_error(SSOJet::DiscoveryError, /Could not reach/)
    end

    it "keeps serving a stale document when a refresh fails" do
      client = build_client(discovery_ttl: 0)
      client.metadata
      stub_request(:get, /openid-configuration/).to_return(status: 503)
      expect(client.metadata.issuer).to eq(MockProvider::ISSUER)
      expect { client.metadata(force_refresh: true) }.to raise_error(SSOJet::DiscoveryError)
    end
  end

  describe "#start_login" do
    it "builds an authorization request with PKCE S256, state and nonce" do
      start = client.start_login(return_to: "/after", authorization_params: { organization: "org_1" })
      params = URI.decode_www_form(URI(start.authorization_url).query).to_h
      tx = client.read_transaction(start.transaction_cookie)

      expect(params).to include("response_type" => "code", "client_id" => MockProvider::CLIENT_ID,
                                "redirect_uri" => "#{SpecHelpers::APP}/auth/callback",
                                "scope" => "openid profile email offline_access",
                                "code_challenge_method" => "S256", "organization" => "org_1")
      expect(params["state"]).to eq(tx.state)
      expect(params["nonce"]).to eq(tx.nonce)
      expect(params["code_challenge"]).to eq(SSOJet::Crypto.pkce_challenge(tx.code_verifier))
      expect(params).not_to have_key("code_verifier")
      expect(tx.return_to).to eq("/after")
      expect(tx.state.length).to eq(43)
    end

    it "uses fresh random values for every login" do
      a = client.read_transaction(client.start_login.transaction_cookie)
      b = client.read_transaction(client.start_login.transaction_cookie)
      expect([a.state, a.nonce, a.code_verifier]).not_to include(b.state, b.nonce, b.code_verifier)
    end

    it "refuses to override reserved parameters" do
      expect { client.start_login(authorization_params: { "state" => "x" }) }
        .to raise_error(SSOJet::ConfigError, /reserved/)
      expect { build_client(authorization_params: { "code_challenge_method" => "plain" }).start_login }
        .to raise_error(SSOJet::ConfigError, /reserved/)
    end

    it "sanitises return_to" do
      tx = client.read_transaction(client.start_login(return_to: "//evil.example.com").transaction_cookie)
      expect(tx.return_to).to eq("/")
    end
  end

  describe "#handle_callback" do
    it "completes the login and returns a sealed session" do
      result = login_and_callback
      expect(result.return_to).to eq("/dashboard")
      expect(result.session.sub).to eq("user_1")
      expect(result.session.refresh_token).to start_with("rt_")
      expect(client.read_session(result.session_cookie).user["email"]).to eq("ada@example.com")
      token_request = provider.requests["/oauth2/token"].last
      expect(token_request.POST["code_verifier"]).not_to be_nil
      expect(result.inspect).not_to include(result.session.access_token)
    end

    it "rejects a state mismatch before any network call" do
      start = client.start_login
      expect do
        client.handle_callback(code: "c", state: "forged", transaction_cookie: start.transaction_cookie)
      end.to raise_error(SSOJet::CallbackError) { |e| expect(e.code).to eq("state_mismatch") }
      expect(provider.count("/oauth2/token")).to eq(0)
    end

    it "rejects a missing state" do
      start = client.start_login
      expect { client.handle_callback(code: "c", state: nil, transaction_cookie: start.transaction_cookie) }
        .to raise_error(SSOJet::CallbackError, /State/)
    end

    it "rejects a missing, tampered or foreign transaction cookie" do
      expect { client.handle_callback(code: "c", state: "s", transaction_cookie: nil) }
        .to raise_error(SSOJet::CallbackError) { |e| expect(e.code).to eq("missing_transaction") }
      sealed = client.start_login.transaction_cookie
      expect { client.handle_callback(code: "c", state: "s", transaction_cookie: "#{sealed}x") }
        .to raise_error(SSOJet::CallbackError) { |e| expect(e.code).to eq("invalid_transaction") }
      other = build_client(session_secrets: ["another-secret-another-secret-another-secret"])
      expect { client.handle_callback(code: "c", state: "s", transaction_cookie: other.start_login.transaction_cookie) }
        .to raise_error(SSOJet::CallbackError) { |e| expect(e.code).to eq("invalid_transaction") }
    end

    it "rejects a missing code" do
      sealed = client.start_login.transaction_cookie
      expect { client.handle_callback(code: "", state: "s", transaction_cookie: sealed) }
        .to raise_error(SSOJet::CallbackError) { |e| expect(e.code).to eq("missing_code") }
    end

    it "surfaces an IdP error with its unauthenticated details" do
      expect do
        client.handle_callback(code: nil, state: nil, transaction_cookie: nil, error: "access_denied",
                               error_description: "User cancelled")
      end.to raise_error(SSOJet::CallbackError) { |e|
        expect([e.code, e.error, e.error_description]).to eq(["idp_error", "access_denied", "User cancelled"])
      }
    end

    it "rejects a callback naming another issuer (RFC 9207)" do
      start = client.start_login
      query = approve_at_provider(start.authorization_url)
      expect do
        client.handle_callback(code: query["code"], state: query["state"], iss: "https://evil.example.com/",
                               transaction_cookie: start.transaction_cookie)
      end.to raise_error(SSOJet::CallbackError) { |e| expect(e.code).to eq("issuer_mismatch") }
    end

    it "rejects an ID token whose nonce does not match" do
      provider.id_token_overrides = { "nonce" => "other" }
      expect { login_and_callback }.to raise_error(SSOJet::TokenError) { |e| expect(e.code).to eq("nonce_mismatch") }
    end

    it "rejects an ID token without a nonce" do
      provider.id_token_overrides = { "nonce" => nil }
      expect { login_and_callback }.to raise_error(SSOJet::TokenError) { |e| expect(e.code).to eq("nonce_mismatch") }
    end

    it "fails when the token response has no id_token" do
      provider.token_overrides = { "id_token" => nil }
      expect { login_and_callback }.to raise_error(SSOJet::TokenError, /id_token/)
    end

    it "reports token endpoint errors without leaking the secret" do
      start = client.start_login
      tx = client.read_transaction(start.transaction_cookie)
      expect { client.handle_callback(code: "bad", state: tx.state, transaction_cookie: start.transaction_cookie) }
        .to raise_error(SSOJet::TokenError) { |e|
          expect(e.message).to include("invalid_grant")
          expect(e.message).not_to include(MockProvider::CLIENT_SECRET)
        }
    end

    it "handles malformed token responses" do
      start = client.start_login
      tx = client.read_transaction(start.transaction_cookie)
      run = -> { client.handle_callback(code: "c", state: tx.state, transaction_cookie: start.transaction_cookie) }
      stub_request(:post, %r{oauth2/token}).to_return(status: 200, body: "nope")
      expect { run.call }.to raise_error(SSOJet::TokenError, /non-JSON/)
      stub_request(:post, %r{oauth2/token}).to_return(status: 200, body: "{}")
      expect { run.call }.to raise_error(SSOJet::TokenError, /access_token/)
      stub_request(:post, %r{oauth2/token}).to_raise(Errno::ECONNRESET)
      expect { run.call }.to raise_error(SSOJet::TokenError, /Could not reach/)
    end
  end

  describe "#verify_id_token" do
    def verify(token, nonce: nil) = client.verify_id_token(token, nonce: nonce)

    def expect_invalid(token, code = "invalid_id_token")
      expect { verify(token) }.to raise_error(SSOJet::TokenError) { |e| expect(e.code).to eq(code) }
    end

    it "accepts a valid token" do
      expect(verify(provider.id_token)["sub"]).to eq("user_1")
    end

    it "accepts an aud array containing the client with a matching azp" do
      token = provider.id_token("aud" => [MockProvider::CLIENT_ID, "other"], "azp" => MockProvider::CLIENT_ID)
      expect(verify(token)["sub"]).to eq("user_1")
    end

    it "rejects a bad signature" do
      expect_invalid(provider.id_token({}, key: MockProvider.other_key))
      token = provider.id_token
      expect_invalid("#{token[0..-3]}#{token[-2] == 'A' ? 'B' : 'A'}#{token[-1]}")
    end

    it "rejects the wrong issuer" do
      expect_invalid(provider.id_token("iss" => "https://evil.example.com/"))
    end

    it "rejects the wrong audience" do
      expect_invalid(provider.id_token("aud" => "someone_else"))
    end

    it "rejects several audiences without azp, and a foreign azp" do
      expect_invalid(provider.id_token("aud" => [MockProvider::CLIENT_ID, "other"]))
      expect_invalid(provider.id_token("azp" => "other"))
    end

    it "rejects an expired token, beyond the leeway only" do
      expect_invalid(provider.id_token("exp" => Time.now.to_i - 61), "id_token_expired")
      expect(verify(provider.id_token("exp" => Time.now.to_i - 30))).to be_a(Hash)
    end

    it "rejects missing exp, iat or sub" do
      expect_invalid(provider.id_token("exp" => nil))
      expect_invalid(provider.id_token("iat" => nil))
      expect_invalid(provider.id_token("sub" => nil))
      expect_invalid(provider.id_token("sub" => ""))
    end

    it "rejects a non-numeric exp and an iat in the future" do
      expect_invalid(provider.id_token("iat" => Time.now.to_i + 600))
      # jwt 3 reports a non-numeric exp as invalid, jwt 2 as expired: rejected either way.
      expect { verify(provider.raw_token(provider.claims("exp" => "soon"))) }.to raise_error(SSOJet::TokenError)
    end

    it "rejects a token not yet valid (nbf)" do
      expect_invalid(provider.id_token("nbf" => Time.now.to_i + 600))
    end

    it "rejects alg none and HS256 before fetching any key" do
      none = JWT.encode({ "sub" => "x" }, nil, "none")
      hs = JWT.encode({ "sub" => "x", "iss" => MockProvider::ISSUER, "aud" => MockProvider::CLIENT_ID },
                      "secret", "HS256")
      expect_invalid(none)
      expect_invalid(hs)
      expect(provider.count("/.well-known/jwks.json")).to eq(0)
    end

    it "rejects malformed tokens" do
      expect_invalid("not-a-jwt")
      expect_invalid("a.b.c")
      expect_invalid(nil)
      expect_invalid("#{Crypto64.encode('[1]')}.e30.sig")
    end

    it "re-fetches the JWKS once for an unknown kid, then rate-limits" do
      verify(provider.id_token)
      provider.rotate!
      expect(verify(provider.id_token)["sub"]).to eq("user_1")
      expect(provider.count("/.well-known/jwks.json")).to eq(2)

      forged = provider.id_token({}, kid: "unknown", key: MockProvider.other_key)
      expect_invalid(forged, "jwks_no_matching_key")
      expect_invalid(forged, "jwks_no_matching_key")
      expect(provider.count("/.well-known/jwks.json")).to eq(2)
    end

    it "allows another re-fetch once the cooldown has passed" do
      client = build_client(jwks_cooldown: 0)
      forged = provider.id_token({}, kid: "unknown")
      client.verify_id_token(provider.id_token)
      2.times { expect { client.verify_id_token(forged) }.to raise_error(SSOJet::TokenError) }
      expect(provider.count("/.well-known/jwks.json")).to eq(3)
    end

    it "uses the only key when the token has no kid, and refuses ambiguity" do
      expect(verify(provider.id_token({}, kid: nil))["sub"]).to eq("user_1")
      provider.keys["k2"] = MockProvider.other_key
      client2 = build_client
      expect { client2.verify_id_token(provider.id_token({}, kid: nil)) }.to raise_error(SSOJet::TokenError)
    end

    it "rejects an unusable JWK and JWKS errors" do
      stub_request(:get, /jwks/).to_return(body: JSON.generate("keys" => [{ "kty" => "RSA", "kid" => "k1" }]))
      expect_invalid(provider.id_token)
      client2 = build_client
      stub_request(:get, /jwks/).to_return(status: 500)
      expect { client2.verify_id_token(provider.id_token) }.to raise_error(SSOJet::TokenError, /HTTP 500/)
      stub_request(:get, /jwks/).to_return(body: "{}")
      expect { client2.verify_id_token(provider.id_token) }.to raise_error(SSOJet::TokenError, /keys/)
    end
  end

  describe "tokens and sessions" do
    let(:session) { login_and_callback.session }

    it "returns the current access token while it is valid" do
      result = client.access_token(session)
      expect([result.access_token, result.changed]).to eq([session.access_token, false])
    end

    it "refreshes an expiring token and shares concurrent refreshes" do
      expiring = session.with_tokens(access_token: "old", expires_at: Time.now.to_i + 10)
      results = Array.new(3) { Thread.new { client.access_token(expiring) } }.map(&:value)
      expect(results.map(&:changed)).to all(be(true))
      expect(results.map(&:access_token).uniq.length).to eq(1)
      expect(provider.requests["/oauth2/token"].count { _1.POST["grant_type"] == "refresh_token" }).to eq(1)
      expect(results.first.session.refresh_token).not_to eq(session.refresh_token)
    end

    it "keeps the old refresh token when none is returned" do
      session
      provider.token_overrides = { "refresh_token" => nil }
      tokens = client.refresh_tokens(session.refresh_token)
      expect(tokens.refresh_token).to eq(session.refresh_token)
    end

    it "explains when no refresh token is available" do
      expired = SSOJet::Session.new(user: session.user, access_token: "a", id_token: "i", expires_at: 0)
      expect { client.access_token(expired) }
        .to raise_error(SSOJet::TokenError) { |e| expect(e.code).to eq("refresh_unavailable") }
    end

    it "fetches userinfo" do
      expect(client.userinfo(session.access_token)).to eq("sub" => "user_1", "email" => "ada@example.com")
      expect { client.userinfo("bad") }.to raise_error(SSOJet::TokenError, /HTTP 401/)
      stub_request(:get, /userinfo/).to_return(body: "[]")
      expect { client.userinfo("at_x") }.to raise_error(SSOJet::TokenError, /JSON object/)
    end

    it "explains a missing userinfo endpoint" do
      provider.discovery_overrides = { "userinfo_endpoint" => nil }
      expect { client.userinfo("at") }.to raise_error(SSOJet::DiscoveryError)
    end

    it "rejects sessions for another tenant or application" do
      foreign = session.class.new(user: session.user.merge("iss" => "https://x/"), access_token: "a",
                                  id_token: "i", expires_at: 1)
      expect { client.read_session(client.seal_session(foreign)) }.to raise_error(SSOJet::SessionError, /tenant/)
      other_app = session.class.new(user: session.user.merge("aud" => "x"), access_token: "a", id_token: "i",
                                    expires_at: 1)
      expect { client.read_session(client.seal_session(other_app)) }.to raise_error(SSOJet::SessionError, /application/)
    end
  end

  describe "#logout" do
    it "returns a local redirect when SSOJet has no end_session_endpoint" do
      result = client.logout(return_to: "https://evil.example.com")
      expect(result).to eq(SSOJet::LogoutResult.new(redirect_to: "#{SpecHelpers::APP}/", idp_logout_supported: false))
    end

    it "uses RP-initiated logout once the endpoint is advertised" do
      provider.discovery_overrides = { "end_session_endpoint" => "#{MockProvider::ISSUER}oauth2/logout?x=1" }
      result = client.logout(return_to: "/bye", id_token: "idt")
      query = URI.decode_www_form(URI(result.redirect_to).query).to_h
      expect(result.idp_logout_supported).to be(true)
      expect(query).to eq("x" => "1", "post_logout_redirect_uri" => "#{SpecHelpers::APP}/bye",
                          "client_id" => MockProvider::CLIENT_ID, "id_token_hint" => "idt")
    end
  end

  it "never shows secrets in inspect" do
    expect(client.inspect).not_to include(MockProvider::CLIENT_SECRET)
    expect(client.config.inspect).not_to include(SpecHelpers::SESSION_SECRET)
  end
end

module Crypto64
  def self.encode(text) = SSOJet::Crypto.b64url_encode(text)
end
