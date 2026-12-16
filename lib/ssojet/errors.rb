# frozen_string_literal: true

module SSOJet
  # Base class of every error this SDK raises. Messages never contain client
  # secrets, tokens or session contents.
  class Error < StandardError
    # A stable, machine-readable reason, e.g. "state_mismatch".
    attr_reader :code

    def initialize(message = nil, code: nil)
      super(message)
      @code = code
    end
  end

  # Invalid configuration or arguments, detected before any request is sent.
  class ConfigError < Error
    def initialize(message = nil, code: "invalid_config")
      super
    end
  end

  # The OpenID Provider's discovery document could not be fetched or is invalid.
  class DiscoveryError < Error
    def initialize(message = nil, code: "discovery_failed")
      super
    end
  end

  # A token request failed, or an ID token did not verify.
  class TokenError < Error
    def initialize(message = nil, code: "token_error")
      super
    end
  end

  # The login callback could not be completed (IdP error, state mismatch, ...).
  class CallbackError < Error
    # The +error+ / +error_description+ query parameters sent by the IdP, when
    # it reported the failure. They are unauthenticated: escape before display.
    attr_reader :error, :error_description

    def initialize(message = nil, code: "callback_error", error: nil, error_description: nil)
      super(message, code: code)
      @error = error
      @error_description = error_description
    end
  end

  # A session or transaction cookie is missing, tampered with or expired.
  class SessionError < Error
    def initialize(message = nil, code: "invalid_session")
      super
    end
  end

  # A webhook delivery failed verification.
  class WebhookVerificationError < Error
    def initialize(message = nil, code: "invalid_webhook")
      super
    end
  end

  # An error answered by (or on the way to) the SSOJet Management API.
  class ManagementApiError < Error
    # HTTP status, 0 when no response was received.
    attr_reader :status
    # SSOJet's numeric +error_code+, when present.
    attr_reader :error_code
    # The +x-request-id+ (or +cf-ray+) of the response, for support requests.
    attr_reader :request_id
    # Seconds to wait before retrying, from +Retry-After+.
    attr_reader :retry_after

    def initialize(message = nil, status: 0, code: "api_error", error_code: nil, request_id: nil, retry_after: nil)
      super(message, code: code)
      @status = status
      @error_code = error_code
      @request_id = request_id
      @retry_after = retry_after
    end
  end

  # 400 or 422: the request was invalid.
  class BadRequestError < ManagementApiError; end
  # 401: the management credentials or token were rejected.
  class AuthenticationError < ManagementApiError; end
  # 403: the application may not perform this operation.
  class PermissionDeniedError < ManagementApiError; end
  # 404: the resource does not exist.
  class NotFoundError < ManagementApiError; end
  # 409: a conflict, such as a duplicate name or removing the last owner.
  class ConflictError < ManagementApiError; end
  # 429, or SSOJet's 401 with error code 1030.
  class RateLimitError < ManagementApiError; end
  # 5xx.
  class ServerError < ManagementApiError; end
  # The API could not be reached (DNS, connection, TLS or timeout).
  class NetworkError < ManagementApiError; end
end
