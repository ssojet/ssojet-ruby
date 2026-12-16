# frozen_string_literal: true

require_relative "crypto"
require_relative "errors"

module SSOJet
  # A signed-in user: the verified ID-token claims plus the token set. Sealed
  # into an encrypted, authenticated cookie (see Crypto).
  class Session
    # Claims from the verified ID token; <tt>user["sub"]</tt> is the user ID.
    attr_reader :user, :access_token, :id_token, :refresh_token
    # Access-token expiry, epoch seconds.
    attr_reader :expires_at

    def self.from_h(data)
      user, access, id_token, expires, refresh = data.values_at("user", "accessToken", "idToken", "expiresAt",
                                                                "refreshToken")
      unless user.is_a?(Hash) && user["sub"].is_a?(String) && access.is_a?(String) && id_token.is_a?(String) &&
             expires.is_a?(Numeric) && (refresh.nil? || refresh.is_a?(String))
        raise SessionError, "Session payload is malformed"
      end

      new(user: user, access_token: access, id_token: id_token, expires_at: expires.to_i, refresh_token: refresh)
    end

    # Opens a sealed session, trying every secret in order so sessions
    # survive a key rotation.
    def self.unseal(value, secrets)
      from_h(Crypto.unseal(value, secrets))
    rescue ArgumentError, JSON::ParserError
      raise SessionError, "Session could not be decrypted; it may be expired, tampered with, " \
                          "or sealed under a retired key"
    end

    def initialize(user:, access_token:, id_token:, expires_at:, refresh_token: nil)
      @user = user.freeze
      @access_token = access_token
      @id_token = id_token
      @expires_at = expires_at
      @refresh_token = refresh_token
      freeze
    end

    def sub
      user["sub"]
    end

    def expired?(skew: 0, now: Time.now.to_i)
      expires_at - skew <= now
    end

    def with_tokens(access_token:, expires_at:, refresh_token: nil, id_token: nil)
      self.class.new(user: user, access_token: access_token, expires_at: expires_at,
                     refresh_token: refresh_token || self.refresh_token, id_token: id_token || self.id_token)
    end

    # The wire form, field for field the same as the Node and Python SDKs.
    def to_h
      data = { "user" => user, "accessToken" => access_token, "idToken" => id_token, "expiresAt" => expires_at }
      data["refreshToken"] = refresh_token if refresh_token
      data
    end

    # Encrypts with the first secret. To rotate keys, prepend the new one.
    def seal(secrets, ttl)
      Crypto.seal(to_h, secrets.first, ttl)
    end

    def inspect
      "#<SSOJet::Session sub=#{sub.inspect} expires_at=#{expires_at}>"
    end
    alias to_s inspect
  end
end
