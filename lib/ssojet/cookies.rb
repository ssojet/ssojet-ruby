# frozen_string_literal: true

require "uri"

module SSOJet
  # Cookie names, chunking and same-origin checks shared by the Rack
  # middleware and the Rails engine. The names match the Node and Python
  # SDKs, so the cookies are interchangeable when the secrets are shared.
  module Cookies
    SESSION = "__ssojet_session"
    TRANSACTION = "__ssojet_tx"
    MAX_CHUNK = 3800
    MAX_CHUNKS = 10
    CHUNK_NAME = /\A#{Regexp.escape(SESSION)}\.(\d)\z/

    # Set (+max_age+ > 0) or delete (+max_age+ == 0) one cookie.
    Op = Data.define(:name, :value, :max_age) do
      def delete? = max_age.zero?

      def inspect = "#<SSOJet::Cookies::Op name=#{name} delete=#{delete?}>"
    end

    module_function

    # Attributes of every cookie: HttpOnly, SameSite=Lax (the callback is a
    # top-level GET from SSOJet, which Lax permits), Secure on https, Path=/.
    def attributes(config)
      { path: "/", httponly: true, secure: config.https?, same_site: :lax }
    end

    # The sealed session from a single cookie or from ordered chunk cookies.
    def read_session(cookies)
      solo = cookies[SESSION]
      return solo if solo && !solo.empty?

      parts = []
      MAX_CHUNKS.times do |i|
        part = cookies["#{SESSION}.#{i}"]
        break if part.nil? || part.empty?

        parts << part
      end
      parts.empty? ? nil : parts.join
    end

    def present_chunks(cookies)
      cookies.keys.filter_map { |name| CHUNK_NAME.match(name)&.[](1)&.to_i }.sort
    end

    def write_session(sealed, cookies, max_age)
      chunks = sealed.scan(/.{1,#{MAX_CHUNK}}/mo)
      raise SessionError, "The session is too large to store in cookies" if chunks.length > MAX_CHUNKS

      present = present_chunks(cookies)
      if chunks.length == 1
        return [Op.new(SESSION, chunks.first, max_age)] + present.map { Op.new("#{SESSION}.#{_1}", "", 0) }
      end

      ops = cookies.key?(SESSION) ? [Op.new(SESSION, "", 0)] : []
      ops += chunks.each_with_index.map { |chunk, i| Op.new("#{SESSION}.#{i}", chunk, max_age) }
      ops + present.select { _1 >= chunks.length }.map { Op.new("#{SESSION}.#{_1}", "", 0) }
    end

    def clear_session(cookies)
      [Op.new(SESSION, "", 0)] + present_chunks(cookies).map { Op.new("#{SESSION}.#{_1}", "", 0) }
    end

    def store_transaction(sealed) = Op.new(TRANSACTION, sealed, Transaction::TTL)
    def clear_transaction = Op.new(TRANSACTION, "", 0)

    # CSRF check for state-changing requests (logout): the Origin (or, failing
    # that, the Referer) must be the app's own origin. Browsers send Origin
    # on every cross-origin POST; a request with neither header is refused.
    def same_origin?(origin, referer, app_origin)
      expected = app_origin.downcase
      return origin.downcase == expected if origin && !origin.empty? && origin != "null"
      return false if referer.nil? || referer.empty?

      origin_of(referer) == expected
    end

    def origin_of(url)
      uri = URI.parse(url)
      return nil unless uri.scheme && uri.host

      port = uri.port == uri.default_port ? "" : ":#{uri.port}"
      "#{uri.scheme}://#{uri.host}#{port}".downcase
    rescue URI::InvalidURIError
      nil
    end
  end
end
