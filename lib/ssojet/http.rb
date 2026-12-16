# frozen_string_literal: true

require "net/http"
require "openssl"
require "uri"
require_relative "version"

module SSOJet
  # The HTTP layer, on Net::HTTP from the standard library.
  #
  # Net::HTTP rather than Faraday: it adds no dependency (so no version
  # conflict with the Faraday an application already pins), it never follows
  # redirects on its own, and its timeouts and TLS verification are explicit.
  # Any object responding to <tt>call(method, url, headers, body)</tt> and
  # returning an HTTP::Response can replace it (the +http+ option).
  module HTTP
    USER_AGENT = "ssojet-ruby/#{VERSION}".freeze

    # A response: integer status, lower-cased header names, body string.
    Response = Data.define(:status, :headers, :body) do
      def header(name)
        headers[name.downcase]
      end

      def inspect
        "#<SSOJet::HTTP::Response status=#{status}>"
      end
    end

    # Raised by a transport when no response was received.
    class TransportError < StandardError
      # True when the connection was never established, so the request
      # cannot have reached the server and is safe to retry for any method.
      def connect_failed?
        @connect_failed
      end

      def initialize(message, connect_failed:)
        super(message)
        @connect_failed = connect_failed
      end
    end

    CONNECT_ERRORS = [
      Net::OpenTimeout, SocketError, Errno::ECONNREFUSED, Errno::EHOSTUNREACH,
      Errno::ENETUNREACH, Errno::EADDRNOTAVAIL
    ].freeze
    OTHER_ERRORS = [
      Net::ReadTimeout, Net::WriteTimeout, IOError, EOFError, SystemCallError,
      OpenSSL::SSL::SSLError, Timeout::Error, Net::HTTPBadResponse
    ].freeze

    METHODS = {
      "GET" => Net::HTTP::Get, "POST" => Net::HTTP::Post, "PUT" => Net::HTTP::Put,
      "PATCH" => Net::HTTP::Patch, "DELETE" => Net::HTTP::Delete, "HEAD" => Net::HTTP::Head
    }.freeze

    # The default transport: one Net::HTTP connection per request, TLS peer
    # verification on, no redirects, bounded timeouts.
    class NetHttp
      def initialize(timeout: 10, open_timeout: nil)
        @timeout = timeout
        @open_timeout = open_timeout || timeout
      end

      def call(method, url, headers, body = nil)
        uri = URI.parse(url)
        request = METHODS.fetch(method.upcase).new(uri)
        headers.each { |name, value| request[name] = value }
        request.body = body unless body.nil?
        response = connection(uri).start { |http| http.request(request) }
        Response.new(status: response.code.to_i, headers: lower_headers(response), body: response.body.to_s)
      rescue *CONNECT_ERRORS => e
        raise TransportError.new("#{e.class} connecting to #{uri&.host}", connect_failed: true)
      rescue *OTHER_ERRORS => e
        raise TransportError.new("#{e.class} talking to #{uri&.host}", connect_failed: false)
      end

      private

      def connection(uri)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == "https"
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.open_timeout = @open_timeout
        http.read_timeout = @timeout
        http.write_timeout = @timeout
        http
      end

      def lower_headers(response)
        response.each_header.to_h { |name, value| [name.downcase, value] }
      end
    end
  end
end
