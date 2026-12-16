# frozen_string_literal: true

require "uri"
require_relative "errors"

module SSOJet
  # Validated configuration of the login (OIDC) client.
  class Config
    DEFAULT_SCOPE = "openid profile email offline_access"
    DEFAULT_CALLBACK_PATH = "/auth/callback"
    DEFAULT_CLOCK_TOLERANCE = 60
    MAX_CLOCK_TOLERANCE = 300
    DEFAULT_SESSION_TTL = 60 * 60 * 24
    MIN_SECRET_LENGTH = 32
    LOCAL_HOSTS = %w[localhost 127.0.0.1 ::1 [::1]].freeze

    attr_reader :domain, :client_id, :client_secret, :app_base_url, :session_secrets, :scope,
                :authorization_params, :clock_tolerance, :session_ttl, :callback_path,
                :issuer, :discovery_issuer, :discovery_url

    def initialize(domain:, client_id:, client_secret:, app_base_url:, session_secrets:,
                   scope: nil, authorization_params: {}, clock_tolerance: DEFAULT_CLOCK_TOLERANCE,
                   session_ttl: DEFAULT_SESSION_TTL, callback_path: DEFAULT_CALLBACK_PATH, issuer: nil)
      @domain = normalize_domain(domain)
      @client_id = require_string(client_id, "client_id")
      @client_secret = require_string(client_secret, "client_secret")
      @app_base_url = normalize_base_url(app_base_url)
      @session_secrets = validate_secrets(session_secrets)
      @scope = scope.nil? ? DEFAULT_SCOPE : require_string(scope, "scope")
      @authorization_params = (authorization_params || {}).to_h { |k, v| [k.to_s, v.to_s] }.freeze
      @clock_tolerance = validate_integer(clock_tolerance, "clock_tolerance", 0..MAX_CLOCK_TOLERANCE)
      @session_ttl = validate_integer(session_ttl, "session_ttl", 1..)
      @callback_path = validate_callback_path(callback_path)
      @issuer, @discovery_issuer = resolve_issuer(issuer)
      @discovery_url = "#{@discovery_issuer}.well-known/openid-configuration"
      freeze
    end

    def redirect_uri
      "#{app_base_url}#{callback_path}"
    end

    def app_origin
      uri = URI.parse(app_base_url)
      default_port = uri.port == uri.default_port
      "#{uri.scheme}://#{uri.host}#{":#{uri.port}" unless default_port}"
    end

    def https?
      app_base_url.start_with?("https://")
    end

    def inspect
      "#<SSOJet::Config domain=#{domain.inspect} client_id=#{client_id.inspect} app_base_url=#{app_base_url.inspect}>"
    end
    alias to_s inspect

    private

    def require_string(value, name)
      raise ConfigError, "Missing required configuration: #{name}" unless value.is_a?(String) && !value.strip.empty?

      value.strip
    end

    def normalize_domain(domain)
      host = require_string(domain, "domain").sub(%r{\Ahttps?://}i, "").chomp("/")
      raise ConfigError, "Missing required configuration: domain" if host.empty?
      raise ConfigError, "domain must be a bare host name, e.g. acme.auth.ssojet.com" if host.match?(%r{[/?#@\s\\]})

      host
    end

    def normalize_base_url(value)
      base = require_string(value, "app_base_url").chomp("/")
      uri = parse_uri(base, "app_base_url")
      unless %w[http https].include?(uri.scheme) && uri.host && !uri.host.empty?
        raise ConfigError, "app_base_url must be an absolute http(s) URL"
      end
      raise ConfigError, "app_base_url must not contain a query or fragment" if uri.query || uri.fragment
      if uri.scheme == "http" && !LOCAL_HOSTS.include?(uri.host)
        raise ConfigError, "app_base_url must use https (http is allowed for localhost only)"
      end

      base
    end

    def parse_uri(value, name)
      URI.parse(value)
    rescue URI::InvalidURIError
      raise ConfigError, "#{name} is not a valid URL"
    end

    def validate_secrets(value)
      list = value.is_a?(String) ? [value] : Array(value)
      raise ConfigError, "At least one session secret is required" if list.empty?

      list.each do |secret|
        unless secret.is_a?(String) && secret.length >= MIN_SECRET_LENGTH
          raise ConfigError, "Each session secret must be at least #{MIN_SECRET_LENGTH} characters"
        end
        if secret.strip.empty? || secret.chars.uniq.length == 1
          raise ConfigError, "Each session secret must not be whitespace or a single repeated character"
        end
      end
      list.map { |s| s.dup.freeze }.freeze
    end

    def validate_integer(value, name, range)
      raise ConfigError, "#{name} must be an integer in #{range}" unless value.is_a?(Integer) && range.cover?(value)

      value
    end

    def validate_callback_path(path)
      unless path.is_a?(String) && path.start_with?("/") && !path.start_with?("//") && !path.include?("\\")
        raise ConfigError, "callback_path must be an absolute path such as /auth/callback"
      end

      path
    end

    # Default: iss and discovery are both https://<domain>/. An issuer on the
    # same host has its discovery document under it; any other value is a
    # custom token issuer (discovery stays on the domain).
    def resolve_issuer(configured)
      root = "https://#{domain}/"
      return [root, root] if configured.nil?

      value = configured.to_s.strip
      raise ConfigError, "issuer must not be empty when set" if value.empty?

      uri = parse_uri(value, "issuer")
      return [value, root] unless uri.host == domain

      raise ConfigError, "issuer on the SSOJet domain must use https" unless uri.scheme == "https"
      raise ConfigError, "issuer must not contain a query or fragment" if uri.query || uri.fragment

      with_slash = "https://#{uri.host}#{uri.path.chomp('/')}/"
      [with_slash, with_slash]
    end
  end
end
