# frozen_string_literal: true

RSpec.describe SSOJet::Crypto do
  let(:secret) { SpecHelpers::SESSION_SECRET }

  it "computes the RFC 7636 PKCE S256 example" do
    expect(described_class.pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
      .to eq("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
  end

  it "produces 256-bit URL-safe random strings" do
    value = described_class.random_string
    expect(value).to match(/\A[A-Za-z0-9_-]{43}\z/)
    expect(described_class.random_string).not_to eq(value)
  end

  it "seals as compact JWE dir/A256GCM and opens again" do
    sealed = described_class.seal({ "a" => 1 }, secret, 60)
    header = JSON.parse(described_class.b64url_decode(sealed.split(".").first))
    expect(header).to eq("alg" => "dir", "enc" => "A256GCM")
    expect(sealed.split(".", -1)[1]).to eq("")
    expect(described_class.unseal(sealed, [secret])).to include("a" => 1)
  end

  it "opens with any configured secret (rotation)" do
    sealed = described_class.seal({ "a" => 1 }, "old-secret-old-secret-old-secret-old", 60)
    expect(described_class.unseal(sealed, [secret, "old-secret-old-secret-old-secret-old"])["a"]).to eq(1)
  end

  it "rejects the wrong secret, tampering, expiry and other headers" do
    sealed = described_class.seal({ "a" => 1 }, secret, 60)
    parts = sealed.split(".", -1)
    expect { described_class.unseal(sealed, ["wrong-secret-wrong-secret-wrong-secret"]) }.to raise_error(ArgumentError)
    flipped = parts.dup
    bytes = described_class.b64url_decode(parts[3]).bytes
    bytes[0] ^= 1
    flipped[3] = described_class.b64url_encode(bytes.pack("C*"))
    expect { described_class.unseal(flipped.join("."), [secret]) }.to raise_error(ArgumentError)
    other_header = parts.dup
    other_header[0] = described_class.b64url_encode('{"alg":"dir","enc":"A128GCM"}')
    expect { described_class.unseal(other_header.join("."), [secret]) }.to raise_error(ArgumentError, /header/)
    truncated = parts.dup
    truncated[4] = described_class.b64url_encode(described_class.b64url_decode(parts[4])[0, 8])
    expect { described_class.unseal(truncated.join("."), [secret]) }.to raise_error(ArgumentError, /header/)
    expired = described_class.seal({ "a" => 1 }, secret, 60, now: Time.now.to_i - 120)
    expect { described_class.unseal(expired, [secret]) }.to raise_error(ArgumentError, /expired/)
  end

  it "rejects malformed values" do
    ["", "a.b.c", "a.x.c.d.e", nil, "!!..a.b.c", "#{described_class.b64url_encode('nope')}..a.b.c"].each do |bad|
      expect { described_class.unseal(bad, [secret]) }.to raise_error(ArgumentError)
    end
  end

  it "rejects a sealed non-object" do
    cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
    cipher.key = described_class.derive_key(secret)
    iv = "\0" * 12
    cipher.iv = iv
    cipher.auth_data = described_class::HEADER_B64
    ct = cipher.update("[1]") + cipher.final
    token = [described_class::HEADER_B64, "", described_class.b64url_encode(iv), described_class.b64url_encode(ct),
             described_class.b64url_encode(cipher.auth_tag)].join(".")
    expect { described_class.unseal(token, [secret]) }.to raise_error(ArgumentError, /object/)
  end

  it "decodes base64url strictly" do
    expect { described_class.b64url_decode("ab=") }.to raise_error(ArgumentError)
    expect { described_class.b64url_decode("a") }.to raise_error(ArgumentError)
    expect(described_class.b64url_decode("_-8")).to eq("\xFF\xEF".b + "\xFC".b[0, 0])
  end

  it "compares in constant time and handles non-strings" do
    expect(described_class.secure_compare("abc", "abc")).to be(true)
    expect(described_class.secure_compare("abc", "abcd")).to be(false)
    expect(described_class.secure_compare(nil, "abc")).to be(false)
  end
end
