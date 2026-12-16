# frozen_string_literal: true

module SpecHelpers
  SESSION_SECRET = "0123456789abcdef0123456789abcdef-session"
  APP = "https://app.example.com"

  def provider
    @provider ||= MockProvider.new.tap do |p|
      stub_request(:any, %r{\Ahttps://tenant\.auth\.example\.com/}).to_rack(p)
    end
  end

  def build_client(**overrides)
    provider
    SSOJet::Client.new(domain: "tenant.auth.example.com", client_id: MockProvider::CLIENT_ID,
                       client_secret: MockProvider::CLIENT_SECRET, app_base_url: APP,
                       session_secrets: [SESSION_SECRET], **overrides)
  end

  # Runs the authorize step at the mock provider and returns the callback query.
  def approve_at_provider(url)
    response = Net::HTTP.get_response(URI(url))
    URI.decode_www_form(URI(response["location"]).query).to_h
  end
end
