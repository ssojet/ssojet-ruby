# frozen_string_literal: true

require "uri"
require_relative "crypto"
require_relative "errors"

module SSOJet
  # One login attempt: state, nonce and PKCE verifier, sealed into a
  # short-lived cookie between the redirect to SSOJet and the callback.
  class Transaction
    TTL = 600

    attr_reader :state, :nonce, :code_verifier, :return_to

    def self.create(return_to: "/")
      new(
        state: Crypto.random_string,
        nonce: Crypto.random_string,
        code_verifier: Crypto.random_string,
        return_to: ReturnTo.sanitize(return_to)
      )
    end

    def self.unseal(value, secrets)
      payload = Crypto.unseal(value, secrets)
      fields = %w[state nonce codeVerifier returnTo]
      unless fields.all? { |k| payload[k].is_a?(String) && !payload[k].empty? }
        raise SessionError, "Login transaction is incomplete"
      end

      new(state: payload["state"], nonce: payload["nonce"], code_verifier: payload["codeVerifier"],
          return_to: ReturnTo.sanitize(payload["returnTo"]))
    rescue ArgumentError, JSON::ParserError
      raise SessionError.new("Login transaction could not be decrypted; it may have expired",
                             code: "invalid_transaction")
    end

    def initialize(state:, nonce:, code_verifier:, return_to:)
      @state = state
      @nonce = nonce
      @code_verifier = code_verifier
      @return_to = return_to
      freeze
    end

    def code_challenge
      Crypto.pkce_challenge(code_verifier)
    end

    # Sealed with the first secret, in the same wire form as the Node SDK.
    def seal(secrets)
      Crypto.seal({ "state" => state, "nonce" => nonce, "codeVerifier" => code_verifier, "returnTo" => return_to },
                  secrets.first, TTL)
    end

    def inspect
      "#<SSOJet::Transaction return_to=#{return_to.inspect}>"
    end
  end

  # Open-redirect defence for post-login and post-logout destinations.
  module ReturnTo
    MAX_LENGTH = 2048
    CONTROL = /[\x00-\x1f\x7f]/
    MAX_DECODE_ROUNDS = 3

    module_function

    # Confines +value+ to a same-origin absolute path; anything else is "/".
    #
    # Rejected: absolute and scheme-relative URLs (<tt>https://x</tt>,
    # <tt>//x</tt>), backslash forms (<tt>/\\x</tt>), control characters, and
    # the same after percent-decoding (<tt>/%2F%2Fx</tt>, <tt>/%5Cx</tt>,
    # double-encoded variants), since some frameworks decode before redirecting.
    def sanitize(value)
      return "/" unless value.is_a?(String) && value.length <= MAX_LENGTH && value.valid_encoding?
      return "/" unless safe?(value)

      current = value
      MAX_DECODE_ROUNDS.times do
        decoded = decode(current)
        return "/" if decoded.nil? || !safe?(decoded)
        break if decoded == current

        current = decoded
      end
      return "/" unless decode(current) == current

      value
    end

    def safe?(path)
      path.start_with?("/") && !path.start_with?("//") && !path.include?("\\") && !CONTROL.match?(path)
    end

    def decode(value)
      decoded = URI.decode_uri_component(value)
      decoded.valid_encoding? ? decoded : nil
    rescue ArgumentError
      nil
    end
  end
end
