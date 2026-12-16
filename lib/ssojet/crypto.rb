# frozen_string_literal: true

require "digest"
require "json"
require "openssl"
require "securerandom"

module SSOJet
  # Random values, PKCE and sealed (encrypted) values.
  #
  # Sealed values are compact JWE tokens using direct encryption with
  # AES-256-GCM (<tt>{"alg":"dir","enc":"A256GCM"}</tt>), the key being SHA-256
  # of the configured secret. That is the format the SSOJet Node and Python
  # SDKs produce, so a session sealed by one opens in the others when they
  # share the secret.
  module Crypto
    HEADER = { "alg" => "dir", "enc" => "A256GCM" }.freeze
    B64URL = /\A[A-Za-z0-9_-]*\z/
    IV_LENGTH = 12
    TAG_LENGTH = 16

    module_function

    def b64url_encode(data)
      [data].pack("m0").tr("+/", "-_").delete("=")
    end

    # Strict base64url: no padding, nothing outside the alphabet.
    def b64url_decode(value)
      unless value.is_a?(String) && B64URL.match?(value) && value.length % 4 != 1
        raise ArgumentError,
              "invalid base64url"
      end

      padded = value.tr("-_", "+/")
      padded += "=" * (-padded.length % 4)
      padded.unpack1("m0")
    end

    HEADER_B64 = b64url_encode(JSON.generate(HEADER))

    # A URL-safe string from the CSPRNG; 32 bytes encode to 43 characters.
    def random_string(byte_length = 32)
      b64url_encode(SecureRandom.random_bytes(byte_length))
    end

    # The PKCE S256 code challenge for +verifier+ (RFC 7636 section 4.2).
    def pkce_challenge(verifier)
      b64url_encode(Digest::SHA256.digest(verifier))
    end

    # A 32-byte AES key from a high-entropy secret. SHA-256 suffices: the
    # input is a random server-side secret, not a password.
    def derive_key(secret)
      Digest::SHA256.digest(secret.encode(Encoding::UTF_8))
    end

    # Encrypts +payload+ (plus +iat+/+exp+) under +secret+.
    def seal(payload, secret, ttl, now: Time.now.to_i)
      body = payload.to_h.merge("iat" => now, "exp" => now + ttl)
      cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
      cipher.key = derive_key(secret)
      iv = SecureRandom.random_bytes(IV_LENGTH)
      cipher.iv = iv
      cipher.auth_data = HEADER_B64
      ciphertext = cipher.update(JSON.generate(body)) + cipher.final
      [HEADER_B64, "", b64url_encode(iv), b64url_encode(ciphertext),
       b64url_encode(cipher.auth_tag(TAG_LENGTH))].join(".")
    end

    # Decrypts a value from #seal, trying every secret in order. Raises
    # ArgumentError when no secret opens it, it was tampered with, its header
    # is anything but dir/A256GCM, or it has expired.
    def unseal(token, secrets, now: Time.now.to_i)
      header_b64, iv, ciphertext, tag = parse_sealed(token)
      secrets.each do |secret|
        plaintext = open_with(secret, header_b64, iv, ciphertext, tag)
        next if plaintext.nil?

        payload = JSON.parse(plaintext)
        raise ArgumentError, "sealed payload is not an object" unless payload.is_a?(Hash)

        exp = payload["exp"]
        raise ArgumentError, "sealed value has expired" unless exp.is_a?(Numeric) && exp > now

        return payload
      end
      raise ArgumentError, "no configured secret opens this sealed value"
    end

    def parse_sealed(token)
      parts = token.is_a?(String) ? token.split(".", -1) : []
      raise ArgumentError, "malformed sealed value" unless parts.length == 5 && parts[1].empty?

      header_b64, _, iv_b64, ct_b64, tag_b64 = parts
      begin
        header = JSON.parse(b64url_decode(header_b64))
        iv = b64url_decode(iv_b64)
        ciphertext = b64url_decode(ct_b64)
        tag = b64url_decode(tag_b64)
      rescue JSON::ParserError
        raise ArgumentError, "malformed sealed value"
      end
      # Exactly one algorithm pair is accepted; the tag length is checked
      # because OpenSSL would otherwise accept a truncated tag.
      unless header == HEADER && iv.bytesize == IV_LENGTH && tag.bytesize == TAG_LENGTH
        raise ArgumentError, "unsupported sealed value header"
      end

      [header_b64, iv, ciphertext, tag]
    end

    def open_with(secret, header_b64, iv, ciphertext, tag) # rubocop:disable Naming/MethodParameterName
      cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
      cipher.key = derive_key(secret)
      cipher.iv = iv
      cipher.auth_tag = tag
      cipher.auth_data = header_b64
      (cipher.update(ciphertext) + cipher.final).force_encoding(Encoding::UTF_8)
    rescue OpenSSL::Cipher::CipherError
      nil
    end

    # Constant-time string comparison (lengths may differ).
    def secure_compare(left, right)
      return false unless left.is_a?(String) && right.is_a?(String)

      OpenSSL.secure_compare(left, right)
    end
  end
end
