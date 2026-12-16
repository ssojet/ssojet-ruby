# frozen_string_literal: true

RSpec.describe SSOJet::Config do
  let(:base) do
    { domain: "tenant.auth.example.com", client_id: "cid", client_secret: "csecret",
      app_base_url: "https://app.example.com", session_secrets: SpecHelpers::SESSION_SECRET }
  end

  def config(**overrides) = described_class.new(**base, **overrides)

  it "normalises the domain and derives the issuer and URLs" do
    c = config(domain: "https://tenant.auth.example.com/", app_base_url: "https://app.example.com/")
    expect(c.domain).to eq("tenant.auth.example.com")
    expect(c.issuer).to eq("https://tenant.auth.example.com/")
    expect(c.discovery_url).to eq("https://tenant.auth.example.com/.well-known/openid-configuration")
    expect(c.redirect_uri).to eq("https://app.example.com/auth/callback")
    expect(c.app_origin).to eq("https://app.example.com")
    expect(c.https?).to be(true)
    expect(c).to be_frozen
  end

  it "supports an issuer path on the domain and a custom issuer" do
    expect(config(issuer: "https://tenant.auth.example.com/v1").issuer).to eq("https://tenant.auth.example.com/v1/")
    custom = config(issuer: "https://issuer.example.com")
    expect([custom.issuer, custom.discovery_issuer]).to eq(["https://issuer.example.com", "https://tenant.auth.example.com/"])
  end

  it "keeps the port in the origin" do
    expect(config(app_base_url: "http://localhost:3000").app_origin).to eq("http://localhost:3000")
  end

  {
    { domain: "" } => /domain/, { domain: "a.com/path" } => /bare host/, { domain: "https://" } => /domain/,
    { client_id: nil } => /client_id/, { client_secret: " " } => /client_secret/,
    { app_base_url: "http://app.example.com" } => /https/, { app_base_url: "ftp://x" } => /absolute/,
    { app_base_url: "https://app.example.com?x=1" } => /query/, { app_base_url: "https://a b" } => /valid URL/,
    { session_secrets: "short" } => /at least 32/, { session_secrets: [] } => /At least one/,
    { session_secrets: "a" * 40 } => /repeated/, { clock_tolerance: 301 } => /clock_tolerance/,
    { session_ttl: 0 } => /session_ttl/, { callback_path: "//cb" } => /callback_path/,
    { issuer: "" } => /issuer/, { issuer: "http://tenant.auth.example.com/" } => /https/,
    { issuer: "https://tenant.auth.example.com/?x" } => /query/, { scope: "" } => /scope/
  }.each do |overrides, message|
    it "rejects #{overrides.inspect}" do
      expect { config(**overrides) }.to raise_error(SSOJet::ConfigError, message)
    end
  end

  it "hides secrets from inspect" do
    expect(config.inspect).not_to include("csecret")
    expect(config.to_s).not_to include(SpecHelpers::SESSION_SECRET)
  end
end
