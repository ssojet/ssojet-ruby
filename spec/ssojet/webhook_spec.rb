# frozen_string_literal: true

require "rack"

RSpec.describe SSOJet::Webhook do
  let(:secret) { "test_secret_123" }
  let(:body) do
    '{"event":"user.created","event_id":"evt_01","data":{"test":true},"created_at":"2023-11-14T22:13:20Z"}'
  end
  let(:signature) { "v1,IA9oKfY9RE9LYwwleXj32iVDqy3dkIcJLaPrk2nyH4I=" }
  let(:headers) { { "Webhook-Id" => "evt_01", "WEBHOOK-TIMESTAMP" => "1700000000", "webhook-signature" => signature } }

  def verify(payload: body, headers: self.headers, now: 1_700_000_000, **opts)
    described_class.verify(payload: payload, headers: headers, secret: secret, now: now, **opts)
  end

  it "signs the known-answer vector" do
    expect(described_class.sign(secret: secret, id: "evt_01", timestamp: 1_700_000_000, payload: body)).to eq(signature)
  end

  it "verifies the known-answer vector and returns the event" do
    expect(verify).to include("event" => "user.created", "event_id" => "evt_01")
  end

  it "accepts any v1 entry and ignores other versions" do
    expect(verify(headers: headers.merge("webhook-signature" => "v2,abc v1,bm9wZQ== #{signature}"))).to be_a(Hash)
  end

  it "rejects a tampered body, id, timestamp or signature" do
    expect { verify(payload: body.sub("true", "false")) }.to raise_error(SSOJet::WebhookVerificationError, /matched/)
    expect { verify(headers: headers.merge("Webhook-Id" => "evt_02")) }.to raise_error(SSOJet::WebhookVerificationError)
    expect { verify(headers: headers.merge("WEBHOOK-TIMESTAMP" => "1700000001"), now: 1_700_000_001) }
      .to raise_error(SSOJet::WebhookVerificationError, /matched/)
    expect { verify(headers: headers.merge("webhook-signature" => signature.sub("v1,", "v2,"))) }
      .to raise_error(SSOJet::WebhookVerificationError, /matched/)
    expect { verify(headers: headers.merge("webhook-signature" => "v1, v1")) }
      .to raise_error(SSOJet::WebhookVerificationError, /matched/)
  end

  it "uses the secret's UTF-8 bytes, not a base64 decoding" do
    expect do
      described_class.verify(payload: body, headers: headers, secret: "dGVzdF9zZWNyZXRfMTIz", now: 1_700_000_000)
    end
      .to raise_error(SSOJet::WebhookVerificationError)
  end

  it "enforces the 300 second tolerance both ways" do
    expect(verify(now: 1_700_000_300)).to be_a(Hash)
    expect(verify(now: 1_699_999_700)).to be_a(Hash)
    expect { verify(now: 1_700_000_301) }.to raise_error(SSOJet::WebhookVerificationError) { expect(_1.code).to eq("timestamp_too_old") }
    expect { verify(now: 1_699_999_699) }.to raise_error(SSOJet::WebhookVerificationError) { expect(_1.code).to eq("timestamp_in_future") }
    expect { verify(now: 1_700_000_010, tolerance: 5) }.to raise_error(SSOJet::WebhookVerificationError)
  end

  it "rejects missing or malformed headers and arguments" do
    expect { verify(headers: headers.except("Webhook-Id")) }.to raise_error(SSOJet::WebhookVerificationError) { expect(_1.code).to eq("missing_header") }
    expect do
      verify(headers: headers.merge("WEBHOOK-TIMESTAMP" => "17e8"))
    end.to raise_error(SSOJet::WebhookVerificationError,
                       /invalid/)
    expect do
      verify(headers: headers.merge("webhook-signature" => "v1,#{'a' * 9000}"))
    end.to raise_error(
      SSOJet::WebhookVerificationError, /too long/
    )
    expect do
      described_class.verify(payload: body, headers: headers,
                             secret: "")
    end.to raise_error(SSOJet::WebhookVerificationError, /secret/)
    expect { verify(payload: { "a" => 1 }) }.to raise_error(SSOJet::WebhookVerificationError, /raw body/)
    expect { verify(tolerance: -1) }.to raise_error(SSOJet::WebhookVerificationError, /tolerance/)
  end

  it "rejects bodies that are not a JSON object" do
    %w[[1] nope].each do |payload|
      sig = described_class.sign(secret: secret, id: "evt_01", timestamp: "1700000000", payload: payload)
      expect { verify(payload: payload, headers: headers.merge("webhook-signature" => sig)) }
        .to raise_error(SSOJet::WebhookVerificationError) { expect(_1.code).to eq("invalid_payload") }
    end
  end

  it "verifies a Rack request" do
    env = Rack::MockRequest.env_for("/hooks", method: "POST", input: body,
                                              "HTTP_WEBHOOK_ID" => "evt_01", "HTTP_WEBHOOK_TIMESTAMP" => "1700000000",
                                              "HTTP_WEBHOOK_SIGNATURE" => signature)
    request = Rack::Request.new(env)
    expect(described_class.verify_rack_request(request, secret: secret, now: 1_700_000_000)["event_id"]).to eq("evt_01")
    expect(request.body.read).to eq(body)
  end
end
