# frozen_string_literal: true

require "json"
require "openssl"
require_relative "errors"

module SSOJet
  # Verification of SSOJet webhook deliveries (Standard Webhooks format).
  #
  # The signature is HMAC-SHA256 over <tt>"{webhook-id}.{webhook-timestamp}.{body}"</tt>,
  # keyed by the UTF-8 bytes of the endpoint secret (not base64-decoded),
  # sent base64-encoded in +webhook-signature+ as space-separated
  # <tt>v1,<signature></tt> entries. Any v1 entry may match; other versions
  # are ignored. The legacy +ssojet-signature+ header is not accepted.
  module Webhook
    DEFAULT_TOLERANCE = 300
    MAX_HEADER_LENGTH = 8192

    module_function

    # The <tt>v1,<signature></tt> value SSOJet sends for this delivery. Useful
    # in tests of your own webhook handler.
    def sign(secret:, id:, timestamp:, payload:)
      signed = "#{id}.#{timestamp}.".b + payload.to_s.b
      "v1,#{[OpenSSL::HMAC.digest('SHA256', secret.to_s.encode(Encoding::UTF_8), signed)].pack('m0')}"
    end

    # Verifies a delivery and returns its decoded JSON body (a Hash).
    #
    # +payload+ must be the raw request body exactly as received: verify
    # before parsing. +headers+ is a Hash of header names (any case) to
    # values. Deliveries whose timestamp is more than +tolerance+ seconds from
    # now, either way, are rejected, which bounds replay; to reject replays
    # inside the window, record +webhook-id+. Raises WebhookVerificationError.
    def verify(payload:, headers:, secret:, tolerance: DEFAULT_TOLERANCE, now: Time.now.to_i)
      raise WebhookVerificationError.new("A webhook secret is required", code: "missing_secret") if blank?(secret)
      unless payload.is_a?(String)
        raise WebhookVerificationError.new("payload must be the raw body as a String", code: "invalid_payload")
      end
      unless tolerance.is_a?(Integer) && tolerance >= 0
        raise WebhookVerificationError.new("tolerance must be a non-negative integer", code: "invalid_tolerance")
      end

      id = header(headers, "webhook-id")
      timestamp = header(headers, "webhook-timestamp")
      signatures = header(headers, "webhook-signature")
      check_timestamp(timestamp, tolerance, now)
      check_signature(signatures, sign(secret: secret, id: id, timestamp: timestamp, payload: payload))
      parse(payload)
    end

    # Verifies a Rack request (reads and rewinds its body).
    def verify_rack_request(request, secret:, tolerance: DEFAULT_TOLERANCE, now: Time.now.to_i)
      body = request.body.read.to_s
      request.body.rewind if request.body.respond_to?(:rewind)
      headers = %w[webhook-id webhook-timestamp webhook-signature].to_h do |name|
        [name, request.get_header("HTTP_#{name.upcase.tr('-', '_')}")]
      end
      verify(payload: body, headers: headers, secret: secret, tolerance: tolerance, now: now)
    end

    def blank?(value)
      !value.is_a?(String) || value.empty?
    end

    def header(headers, name)
      pair = headers.to_h.find { |key, _| key.to_s.downcase == name }
      value = pair&.last
      raise WebhookVerificationError.new("Missing the #{name} header", code: "missing_header") if blank?(value)
      if value.length > MAX_HEADER_LENGTH
        raise WebhookVerificationError.new("The #{name} header is too long", code: "invalid_header")
      end

      value
    end

    def check_timestamp(raw, tolerance, now)
      unless raw.match?(/\A[0-9]{1,12}\z/)
        raise WebhookVerificationError.new("The webhook-timestamp header is invalid", code: "invalid_timestamp")
      end

      timestamp = raw.to_i
      if timestamp < now - tolerance
        raise WebhookVerificationError.new("The webhook timestamp is too old", code: "timestamp_too_old")
      end
      return unless timestamp > now + tolerance

      raise WebhookVerificationError.new("The webhook timestamp is too far in the future", code: "timestamp_in_future")
    end

    def check_signature(signatures, expected)
      expected_value = expected.delete_prefix("v1,")
      matched = false
      signatures.split.each do |entry|
        version, value = entry.split(",", 2)
        next unless version == "v1" && value && !value.empty?

        # Constant-time; checked against every v1 entry.
        matched = true if OpenSSL.secure_compare(value, expected_value)
      end
      raise WebhookVerificationError.new("No webhook signature matched", code: "invalid_signature") unless matched
    end

    def parse(payload)
      data = JSON.parse(payload)
      raise WebhookVerificationError.new("The webhook body is not a JSON object", code: "invalid_payload") unless
        data.is_a?(Hash)

      data
    rescue JSON::ParserError
      raise WebhookVerificationError.new("The webhook body is not valid JSON", code: "invalid_payload")
    end
  end
end
