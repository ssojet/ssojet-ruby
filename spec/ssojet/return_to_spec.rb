# frozen_string_literal: true

RSpec.describe SSOJet::ReturnTo do
  safe = ["/", "/dashboard", "/a/b?x=1&y=%2F#frag", "/search?q=a%20b", "/caf%C3%A9"]
  unsafe = [
    nil, "", "dashboard", "https://evil.example.com", "http:/evil", "//evil.example.com", "///evil.example.com",
    "/\\evil.example.com", "\\\\evil.example.com", "/%2F%2Fevil.example.com", "/%2f%2fevil.example.com",
    "/%5Cevil.example.com", "/%252F%252Fevil.example.com", "/%25252F%25252Fevil", "/%2525252F%2525252Fevil",
    "/\tevil", "/a\r\nSet-Cookie: x=1", "/%0d%0aSet-Cookie:x", " /dashboard", "javascript:alert(1)",
    "/#{'a' * 3000}", "/%E0%A4%A", "/%FF", 42
  ]

  safe.each do |value|
    it("keeps #{value.inspect}") { expect(described_class.sanitize(value)).to eq(value) }
  end

  unsafe.each do |value|
    it("rejects #{value.inspect[0, 60]}") { expect(described_class.sanitize(value)).to eq("/") }
  end
end
