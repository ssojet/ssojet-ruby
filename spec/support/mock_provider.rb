# frozen_string_literal: true

require "json"
require "jwt"
require "openssl"
require "rack"
require "securerandom"

# An in-process OpenID Provider that behaves like SSOJet: discovery, JWKS,
# authorize (auto-approves), token (authorization_code with PKCE, and
# refresh_token), and userinfo. Mounted with WebMock's to_rack.
class MockProvider
  ISSUER = "https://tenant.auth.example.com/"
  CLIENT_ID = "client_123"
  CLIENT_SECRET = "secret+/with:specials"

  attr_reader :keys, :requests
  attr_accessor :discovery_overrides, :token_overrides, :id_token_overrides, :token_status, :sub

  def self.key = (@key ||= OpenSSL::PKey::RSA.new(2048))
  def self.other_key = (@other_key ||= OpenSSL::PKey::RSA.new(2048))

  def initialize
    @keys = { "k1" => self.class.key }
    @requests = Hash.new { |h, k| h[k] = [] }
    @codes = {}
    @refresh_tokens = {}
    @discovery_overrides = {}
    @token_overrides = {}
    @id_token_overrides = {}
    @token_status = 200
    @sub = "user_1"
  end

  def count(path) = requests[path].length

  def rotate!(kid = "k2", key = self.class.other_key)
    @keys = { kid => key }
  end

  def call(env)
    request = Rack::Request.new(env)
    requests[request.path] << request
    case request.path
    when "/.well-known/openid-configuration" then json(discovery)
    when "/.well-known/jwks.json" then json({ "keys" => jwks })
    when "/oauth2/authorize" then authorize(request)
    when "/oauth2/token" then token(request)
    when "/oauth2/userinfo" then userinfo(request)
    else [404, {}, ["not found"]]
    end
  end

  def discovery
    {
      "issuer" => ISSUER,
      "authorization_endpoint" => "#{ISSUER}oauth2/authorize",
      "token_endpoint" => "#{ISSUER}oauth2/token",
      "jwks_uri" => "#{ISSUER}.well-known/jwks.json",
      "userinfo_endpoint" => "#{ISSUER}oauth2/userinfo",
      "id_token_signing_alg_values_supported" => ["RS256"]
    }.merge(discovery_overrides).compact
  end

  def jwks
    keys.map { |kid, key| JWT::JWK.new(key.public_key, kid: kid).export.merge(use: "sig", alg: "RS256") }
        .map { |k| k.transform_keys(&:to_s) }
  end

  # A signed ID token; +claims+ override the defaults (nil removes a claim).
  # String-keyed keywords are claims too: id_token("aud" => "x").
  def id_token(claims = {}, kid: keys.keys.first, key: keys.values.first, alg: "RS256", header: {}, **extra)
    JWT.encode(claims(claims.merge(extra)), key, alg, { kid: kid }.merge(header).compact)
  end

  def claims(overrides = {})
    now = Time.now.to_i
    { "iss" => ISSUER, "aud" => CLIENT_ID, "sub" => sub, "iat" => now, "exp" => now + 300,
      "email" => "ada@example.com", "name" => "Ada Lovelace" }.merge(overrides).compact
  end

  # RS256-signed without any of the jwt gem's encode-time claim checks.
  def raw_token(payload, kid: keys.keys.first, key: keys.values.first)
    b64 = ->(s) { [s].pack("m0").tr("+/", "-_").delete("=") }
    input = "#{b64.call(JSON.generate('alg' => 'RS256', 'kid' => kid))}.#{b64.call(JSON.generate(payload))}"
    "#{input}.#{b64.call(key.sign('SHA256', input))}"
  end

  private

  def json(body, status = 200)
    [status, { "content-type" => "application/json" }, [JSON.generate(body)]]
  end

  def authorize(request)
    params = request.GET
    code = SecureRandom.hex(8)
    @codes[code] = params
    location = "#{params['redirect_uri']}?#{URI.encode_www_form(code: code, state: params['state'],
                                                                iss: ISSUER)}"
    [302, { "location" => location }, []]
  end

  def token(request)
    return json({ "error" => "invalid_client" }, 401) unless client_authenticated?(request)
    return json({ "error" => "server_error" }, token_status) unless token_status == 200

    params = request.POST
    case params["grant_type"]
    when "authorization_code" then code_grant(params)
    when "refresh_token" then refresh_grant(params)
    else json({ "error" => "unsupported_grant_type" }, 400)
    end
  end

  def client_authenticated?(request)
    auth = request.get_header("HTTP_AUTHORIZATION").to_s
    return false unless auth.start_with?("Basic ")

    id, secret = auth.delete_prefix("Basic ").unpack1("m0").split(":", 2).map { URI.decode_uri_component(_1) }
    id == CLIENT_ID && secret == CLIENT_SECRET
  end

  def code_grant(params)
    stored = @codes.delete(params["code"])
    return json({ "error" => "invalid_grant" }, 400) unless stored
    return json({ "error" => "invalid_grant" }, 400) unless stored["redirect_uri"] == params["redirect_uri"]

    challenge = [Digest::SHA256.digest(params["code_verifier"].to_s)].pack("m0").tr("+/", "-_").delete("=")
    return json({ "error" => "invalid_grant", "error_description" => "PKCE" }, 400) unless
      stored["code_challenge_method"] == "S256" && challenge == stored["code_challenge"]

    issue_tokens(stored["nonce"])
  end

  def refresh_grant(params)
    return json({ "error" => "invalid_grant" }, 400) unless @refresh_tokens.delete(params["refresh_token"])

    issue_tokens(nil)
  end

  def issue_tokens(nonce)
    refresh = "rt_#{SecureRandom.hex(8)}"
    @refresh_tokens[refresh] = true
    json({
      "access_token" => "at_#{SecureRandom.hex(8)}", "token_type" => "Bearer", "expires_in" => 3600,
      "refresh_token" => refresh, "scope" => "openid profile email offline_access",
      "id_token" => id_token({ "nonce" => nonce }.merge(id_token_overrides))
    }.merge(token_overrides).compact)
  end

  def userinfo(request)
    auth = request.get_header("HTTP_AUTHORIZATION").to_s
    return json({ "error" => "invalid_token" }, 401) unless auth.start_with?("Bearer at_")

    json({ "sub" => sub, "email" => "ada@example.com" })
  end
end
