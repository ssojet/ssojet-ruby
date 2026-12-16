# frozen_string_literal: true

require "json"
require "jwt"
require_relative "crypto"
require_relative "errors"

module SSOJet
  # Verifies ID tokens: RS256 signature against the provider's JWKS, exact
  # +iss+, +aud+ containing the client ID (and +azp+), required +exp+ and
  # +iat+, +nbf+, and the nonce, with a small bounded clock leeway.
  #
  # The JWKS is cached. A token naming an unknown +kid+ causes at most one
  # re-fetch per +jwks_cooldown+ seconds, so forged tokens carrying random
  # key IDs cannot flood the JWKS endpoint.
  class IdTokenVerifier
    ALLOWED_ALGORITHMS = %w[RS256].freeze
    REQUIRED_CLAIMS = %w[iss aud exp iat sub].freeze

    # +fetch_jwks+ is a callable taking the JWKS URI and returning its keys.
    def initialize(fetch_jwks:, max_age: 600, cooldown: 30, clock: lambda {
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    })
      @fetch_jwks = fetch_jwks
      @max_age = max_age
      @cooldown = cooldown
      @clock = clock
      @lock = Mutex.new
      @keys = nil
      @keys_uri = nil
      @keys_at = 0.0
      @forced_at = nil
    end

    def verify(token, jwks_uri:, issuer:, audience:, leeway:, nonce: nil, now: Time.now.to_i)
      header = unverified_header(token)
      jwk = signing_key(jwks_uri, header["kid"].is_a?(String) ? header["kid"] : nil)
      claims = decode(token, jwk, issuer: issuer, audience: audience, leeway: leeway)
      check_claims(claims, audience: audience, leeway: leeway, nonce: nonce, now: now)
      claims
    end

    # The JOSE header, decided before any key is fetched: "none", HS256 and
    # every other algorithm never reach signature verification.
    def unverified_header(token)
      parts = token.is_a?(String) ? token.split(".", -1) : []
      raise TokenError.new("ID token is malformed", code: "invalid_id_token") unless parts.length == 3

      header = begin
        JSON.parse(Crypto.b64url_decode(parts[0]))
      rescue ArgumentError, JSON::ParserError
        nil
      end
      raise TokenError.new("ID token is malformed", code: "invalid_id_token") unless header.is_a?(Hash)

      alg = header["alg"]
      unless ALLOWED_ALGORITHMS.include?(alg)
        raise TokenError.new("ID token algorithm #{alg.to_s[0, 20].inspect} is not allowed", code: "invalid_id_token")
      end

      header
    end

    private

    def signing_key(jwks_uri, kid)
      @lock.synchronize do
        now = @clock.call
        if @keys && @keys_uri == jwks_uri && now - @keys_at < @max_age
          key = select_key(@keys, kid)
          return key if key

          # Unknown kid: the keys may have rotated. Re-fetch, but at most once
          # per cooldown.
          raise no_key if @forced_at && now - @forced_at < @cooldown

          @forced_at = now
        end
        @keys = @fetch_jwks.call(jwks_uri)
        @keys_uri = jwks_uri
        @keys_at = @clock.call
        select_key(@keys, kid) || raise(no_key)
      end
    end

    def no_key
      TokenError.new("No key in the JWKS matches the ID token", code: "jwks_no_matching_key")
    end

    # The key for +kid+; with no +kid+, the only RSA signing key if there is exactly one.
    def select_key(keys, kid)
      candidates = keys.select do |k|
        k["kty"] == "RSA" && k.fetch("use", "sig") == "sig" && ALLOWED_ALGORITHMS.include?(k.fetch("alg", "RS256"))
      end
      return candidates.find { |k| k["kid"] == kid } if kid

      candidates.length == 1 ? candidates.first : nil
    end

    def decode(token, jwk, issuer:, audience:, leeway:)
      key = begin
        JWT::JWK.import(jwk.transform_keys(&:to_sym)).verify_key
      rescue StandardError
        raise TokenError.new("The signing key in the JWKS is unusable", code: "invalid_id_token")
      end
      payload, = JWT.decode(
        token, key, true,
        algorithms: ALLOWED_ALGORITHMS, iss: issuer, verify_iss: true, aud: audience, verify_aud: true,
        verify_expiration: true, verify_not_before: true, verify_iat: false,
        required_claims: REQUIRED_CLAIMS, leeway: leeway
      )
      payload
    rescue JWT::ExpiredSignature
      raise TokenError.new("The ID token has expired", code: "id_token_expired")
    rescue JWT::DecodeError => e
      raise TokenError.new("ID token verification failed: #{e.class.name.split('::').last}", code: "invalid_id_token")
    end

    # Read only after the signature verified: unverified claims are never trusted.
    def check_claims(claims, audience:, leeway:, nonce:, now:)
      iat = claims["iat"]
      unless iat.is_a?(Numeric) && iat <= now + leeway
        raise TokenError.new("ID token iat is missing or in the future", code: "invalid_id_token")
      end

      exp = claims["exp"]
      raise TokenError.new("ID token exp is not a number", code: "invalid_id_token") unless exp.is_a?(Numeric)

      check_azp(claims, audience)
      if nonce && !Crypto.secure_compare(claims["nonce"], nonce)
        raise TokenError.new("ID token nonce did not match the value from the login request", code: "nonce_mismatch")
      end

      sub = claims["sub"]
      return if sub.is_a?(String) && !sub.empty?

      raise TokenError.new('ID token is missing the required "sub" claim', code: "invalid_id_token")
    end

    def check_azp(claims, audience)
      aud = claims["aud"]
      azp = claims["azp"]
      if aud.is_a?(Array) && aud.length > 1 && azp.nil?
        raise TokenError.new("ID token has several audiences but no azp", code: "invalid_id_token")
      end
      return if azp.nil? || azp == audience

      raise TokenError.new("ID token azp does not match the client ID", code: "invalid_id_token")
    end
  end
end
