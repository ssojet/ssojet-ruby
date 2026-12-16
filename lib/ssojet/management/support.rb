# frozen_string_literal: true

require "json"
require "time"
require "uri"
require_relative "../errors"

module SSOJet
  module Management
    # I/O-free helpers shared by the client and its resources.
    module Support
      DEFAULT_API_URL = "https://api.ssojet.com/api/v1"
      # SSOJet answers some rate limits with 401 and this code instead of 429.
      RATE_LIMIT_ERROR_CODE = 1030
      # Error codes meaning the management token itself is invalid or expired.
      TOKEN_ERROR_CODES = [1003, 1028].freeze
      RETRYABLE_STATUSES = [429, 500, 502, 503, 504].freeze
      IDEMPOTENT_METHODS = %w[GET HEAD OPTIONS PUT DELETE].freeze
      MAX_RETRY_AFTER = 60.0
      BACKOFF_BASE = 0.5
      BACKOFF_CAP = 8.0
      LOCAL_HOSTS = %w[localhost 127.0.0.1 ::1 [::1]].freeze
      DURATION = /\A[1-9][0-9]*[a-z]+\z/

      module_function

      def normalize_api_url(value)
        url = value.to_s.strip.chomp("/")
        uri = begin
          URI.parse(url)
        rescue URI::InvalidURIError
          raise ConfigError, "api_url is not a valid URL"
        end
        unless %w[http https].include?(uri.scheme) && uri.host && !uri.host.empty?
          raise ConfigError, "api_url must be an absolute https URL"
        end
        raise ConfigError, "api_url must use https" if uri.scheme != "https" && !LOCAL_HOSTS.include?(uri.host)
        raise ConfigError, "api_url must not contain a query or fragment" if uri.query || uri.fragment

        url
      end

      # One percent-encoded path segment: "/", "?", "#" and dot segments
      # cannot escape it.
      def segment(value, name)
        raise ConfigError, "#{name} must be a non-empty string" unless value.is_a?(String) && !value.strip.empty?
        raise ConfigError, "#{name} is not a valid identifier" if %w[. ..].include?(value)

        URI.encode_uri_component(value)
      end

      # Fills +{name}+ placeholders in +template+ with encoded segments.
      def path(template, **params)
        template.gsub(/\{(\w+)\}/) do
          name = Regexp.last_match(1).to_sym
          segment(params.fetch(name), name)
        end
      end

      def ids(values, name)
        raise ConfigError, "#{name} must be a list of IDs, not a single string" if values.is_a?(String)

        list = Array(values)
        raise ConfigError, "#{name} must not be empty" if list.empty?
        unless list.all? { |v| v.is_a?(String) && !v.strip.empty? }
          raise ConfigError, "#{name} must contain only non-empty strings"
        end

        list
      end

      def query_scalar(value)
        case value
        when Time, DateTime then value.to_time.utc.iso8601
        when Date then value.iso8601
        else value.to_s
        end
      end

      # Query pairs; nil and "" are dropped, arrays become repeated keys.
      def build_query(client_id, params)
        pairs = []
        pairs << ["client_id", client_id] if client_id
        params.each do |key, value|
          next if value.nil? || value == ""

          if value.is_a?(Array)
            value.each { |v| pairs << [key.to_s, query_scalar(v)] unless v.nil? || v == "" }
          else
            pairs << [key.to_s, query_scalar(value)]
          end
        end
        pairs
      end

      # Drops nil members so unset optional arguments are not sent.
      def compact(body) = body.compact

      def read_body(text)
        return nil if text.nil? || text.empty?

        JSON.parse(text)
      rescue JSON::ParserError
        text
      end

      def error_code(data)
        return nil unless data.is_a?(Hash)

        %w[error_code error].each do |key|
          value = data[key]
          return value if value.is_a?(Integer)
          return value.to_i if value.is_a?(String) && value.match?(/\A\d+\z/)
        end
        nil
      end

      def rate_limited?(status, data)
        status == 429 || error_code(data) == RATE_LIMIT_ERROR_CODE
      end

      def token_rejected?(status, data)
        status == 401 && TOKEN_ERROR_CODES.include?(error_code(data))
      end

      # 429 (and SSOJet's 401/1030) is retried for every method, as the request
      # was refused before it ran; 5xx only for idempotent methods.
      def retry_status?(method, status, data)
        return true if rate_limited?(status, data)

        RETRYABLE_STATUSES.include?(status) && IDEMPOTENT_METHODS.include?(method)
      end

      # A connection that never opened is safe to retry; anything that may
      # have reached the server only for idempotent methods.
      def retry_transport?(method, error)
        error.connect_failed? || IDEMPOTENT_METHODS.include?(method)
      end

      def parse_retry_after(value, now: Time.now)
        return nil if value.nil?

        text = value.strip
        return text.to_f if text.match?(/\A\d+(\.\d+)?\z/)

        [Time.httpdate(text) - now, 0.0].max
      rescue ArgumentError
        nil
      end

      # Exponential backoff with jitter: random in [d/2, d], d = base * 2**attempt.
      def backoff_delay(attempt, base: BACKOFF_BASE, cap: BACKOFF_CAP)
        ceiling = [cap, base * (2**attempt)].min
        (ceiling / 2) + (Random.rand * ceiling / 2)
      end

      ERROR_CLASSES = { 400 => BadRequestError, 422 => BadRequestError, 401 => AuthenticationError,
                        403 => PermissionDeniedError, 404 => NotFoundError, 409 => ConflictError }.freeze

      # Maps an error response to a typed error. Uses only fields SSOJet
      # returns, never request data, so secrets cannot leak into the message.
      def to_error(status, data, fallback, request_id: nil, retry_after: nil)
        code, message = describe(data, fallback)
        klass = ERROR_CLASSES.fetch(status) { status >= 500 ? ServerError : ManagementApiError }
        if rate_limited?(status, data)
          klass = RateLimitError
          code = "rate_limited"
        elsif status == 409 && data.is_a?(String) && data.downcase.include?("last owner")
          code = "last_owner"
        end
        klass.new(message, status: status, code: code, error_code: error_code(data), request_id: request_id,
                           retry_after: retry_after)
      end

      # [code, message] of an error body: the first non-numeric error name,
      # and the description (or that name, or the fallback).
      def describe(data, fallback)
        if data.is_a?(Hash)
          name = [data["error"], data["error_code"]].find { word?(_1) }
          desc = [data["error_description"], data["message"]].find { _1.is_a?(String) && !_1.empty? }
          [name || "api_error", desc || name || fallback]
        elsif data.is_a?(String) && !data.strip.empty?
          ["api_error", data.strip[0, 500]]
        else
          ["api_error", fallback]
        end
      end

      def word?(value) = value.is_a?(String) && !value.empty? && !value.match?(/\A\d+\z/)

      def expect_object(data, what)
        return data if data.is_a?(Hash)

        raise ManagementApiError.new("Unexpected response from SSOJet for #{what}", status: 200,
                                                                                    code: "unexpected_response")
      end

      # Items under the first present key, or the body itself when it is an array.
      def list_of(data, *keys)
        return data.grep(Hash) if data.is_a?(Array)
        return [] unless data.is_a?(Hash)

        keys.each do |key|
          value = data[key]
          return value.grep(Hash) if value.is_a?(Array)
        end
        []
      end

      def next_cursor(data)
        value = data.is_a?(Hash) ? data["next_cursor"] : nil
        value.is_a?(String) && !value.empty? ? value : nil
      end

      def check_limit(limit, maximum)
        return nil if limit.nil?
        raise ConfigError, "limit must be an integer between 1 and #{maximum}" unless
          limit.is_a?(Integer) && limit.between?(1, maximum)

        limit
      end

      # Some SSOJet endpoints have answered 200 having done nothing; an
      # explicit false acknowledgement is treated as a failure.
      def check_applied(data, what)
        return unless data.is_a?(Hash)
        return unless %w[is_deleted is_added is_updated success].any? { |key| data[key] == false }

        raise ManagementApiError.new("SSOJet reported that #{what} did not take effect", status: 200,
                                                                                         code: "not_applied")
      end

      def check_duration(duration)
        return duration if duration.is_a?(String) && DURATION.match?(duration)

        raise ConfigError, 'duration must look like "30m", "1h", "24h" or "7d"'
      end
    end
  end
end
