# frozen_string_literal: true

require "json"
require_relative "../errors"
require_relative "../http"
require_relative "support"
require_relative "models"
require_relative "page"
require_relative "resources"

module SSOJet
  module Management
    # Calls the SSOJet Management API with a machine-to-machine application.
    #
    # *Server-side only.* It holds a client secret and a management token that
    # can act on every organization in the environment.
    #
    # The token (client credentials) is fetched once, cached until a minute
    # before it expires, shared by concurrent threads, and renewed once if
    # SSOJet rejects it. Retries are off by default; with +max_retries:+ set,
    # rate-limited requests (429, or SSOJet's 401 with error code 1030) and,
    # for idempotent methods, 5xx responses and dropped connections are
    # retried with exponential backoff and jitter, honouring +Retry-After+.
    class Client
      TOKEN_REFRESH_MARGIN = 60

      attr_reader :api_url, :users, :organizations, :invitations, :roles, :permissions, :directories,
                  :admin_portal, :webhooks, :events

      # +http+:: a transport (see SSOJet::HTTP); default Net::HTTP with +timeout+.
      # +sleeper+:: called with the delay in seconds between retries.
      def initialize(client_id:, client_secret:, api_url: Support::DEFAULT_API_URL, scope: "sys_owner",
                     timeout: 15, max_retries: 0, http: nil, sleeper: ->(seconds) { sleep(seconds) })
        raise ConfigError, "client_id is required" unless client_id.is_a?(String) && !client_id.strip.empty?
        raise ConfigError, "client_secret is required" unless client_secret.is_a?(String) && !client_secret.strip.empty?
        raise ConfigError, "max_retries must be a non-negative integer" unless max_retries.is_a?(Integer) &&
                                                                               max_retries >= 0

        @client_id = client_id.strip
        @client_secret = client_secret
        @api_url = Support.normalize_api_url(api_url)
        @scope = scope
        @max_retries = max_retries
        @http = http || HTTP::NetHttp.new(timeout: timeout)
        @sleeper = sleeper
        @token = nil
        @token_expires_at = 0.0
        @token_lock = Mutex.new
        build_resources
      end

      def inspect = "#<SSOJet::Management::Client client_id=#{@client_id.inspect} api_url=#{@api_url.inspect}>"
      alias to_s inspect

      # Calls any Management API path (relative to +api_url+) and returns the
      # decoded JSON body. Encode path segments yourself (Support.path), or use
      # the resource methods, which do. Raises ManagementApiError.
      def request(method, path, query: {}, json: nil, form: nil, include_client_id: true)
        method = method.to_s.upcase
        raise ConfigError, "path must start with /" unless path.start_with?("/")

        url = with_query(@api_url + path, Support.build_query(include_client_id ? @client_id : nil, query || {}))
        headers, body = encode_body(json, form)
        token_renewed = false
        loop do
          response, data = send_with_retries(method, url, headers.merge("authorization" => "Bearer #{access_token}"),
                                             body)
          return data if (200..299).cover?(response.status)

          # A token revoked or expired early: get a new one and try once more.
          if !token_renewed && Support.token_rejected?(response.status, data)
            invalidate_token
            token_renewed = true
            next
          end
          raise error_for(response, data, "#{method} #{path.split('?').first} failed with HTTP #{response.status}")
        end
      end

      private

      def build_resources
        @users = Users.new(self)
        @organizations = Organizations.new(self)
        @invitations = Invitations.new(self)
        @roles = Roles.new(self)
        @permissions = Permissions.new(self)
        @directories = Directories.new(self)
        @admin_portal = AdminPortal.new(self)
        @webhooks = Webhooks.new(self)
        @events = Events.new(self)
      end

      def encode_body(json, form)
        if form
          [{ "content-type" => "application/x-www-form-urlencoded" }, URI.encode_www_form(form)]
        elsif !json.nil?
          [{ "content-type" => "application/json" }, JSON.generate(json)]
        else
          [{}, nil]
        end
      end

      def with_query(url, pairs)
        pairs.empty? ? url : "#{url}?#{URI.encode_www_form(pairs)}"
      end

      def access_token
        return @token if token_fresh?

        @token_lock.synchronize do
          # Re-checked under the lock: concurrent callers share one token request.
          return @token if token_fresh?

          fetch_token
        end
      end

      def token_fresh?
        !@token.nil? && @token_expires_at - TOKEN_REFRESH_MARGIN > Time.now.to_f
      end

      def fetch_token
        body = { "grant_type" => "client_credentials", "client_id" => @client_id,
                 "client_secret" => @client_secret, "scope" => @scope }
        # SSOJet matches the content type exactly: JSON, no charset parameter.
        response, data = send_with_retries("POST", "#{@api_url}/oauth2/token",
                                           { "content-type" => "application/json" }, JSON.generate(body))
        token = data.is_a?(Hash) ? data["access_token"] : nil
        unless response.status == 200 && token.is_a?(String) && !token.empty?
          if response.status == 200
            raise AuthenticationError.new("The token response did not include an access_token",
                                          status: 200, code: "invalid_token_response")
          end
          raise error_for(response, data, "Could not get a management token")
        end
        expires_in = data["expires_in"]
        expires_in = 3600 unless expires_in.is_a?(Numeric) && expires_in.positive?
        @token_expires_at = Time.now.to_f + expires_in
        @token = token
      end

      def invalidate_token
        @token_lock.synchronize do
          @token = nil
          @token_expires_at = 0.0
        end
      end

      # One logical request, retried (when enabled) on transport failures and
      # retryable statuses. Returns the final response and its decoded body.
      def send_with_retries(method, url, headers, body)
        headers = { "accept" => "application/json", "user-agent" => HTTP::USER_AGENT }.merge(headers)
        attempt = 0
        loop do
          response = begin
            @http.call(method, url, headers, body)
          rescue HTTP::TransportError => e
            if attempt < @max_retries && Support.retry_transport?(method, e)
              @sleeper.call(Support.backoff_delay(attempt))
              attempt += 1
              next
            end
            raise NetworkError.new("Could not reach the SSOJet Management API (#{URI.parse(url).host})",
                                   status: 0, code: "network_error")
          end
          data = Support.read_body(response.body)
          if attempt < @max_retries && Support.retry_status?(method, response.status, data)
            retry_after = Support.parse_retry_after(response.header("retry-after"))
            if retry_after.nil? || retry_after <= Support::MAX_RETRY_AFTER
              @sleeper.call(retry_after || Support.backoff_delay(attempt))
              attempt += 1
              next
            end
          end
          return [response, data]
        end
      end

      def error_for(response, data, fallback)
        Support.to_error(response.status, data, fallback,
                         request_id: response.header("x-request-id") || response.header("cf-ray"),
                         retry_after: Support.parse_retry_after(response.header("retry-after")))
      end
    end
  end
end
