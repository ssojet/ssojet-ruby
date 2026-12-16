# frozen_string_literal: true

RSpec.describe SSOJet::Management::Client do
  let(:api) { "https://api.example.com/api/v1" }
  let(:sleeps) { [] }
  let(:client) { build(max_retries: 0) }

  def build(**options)
    described_class.new(client_id: "m2m_id", client_secret: "m2m_secret", api_url: api,
                        sleeper: ->(s) { sleeps << s }, **options)
  end

  def json(body, status: 200, headers: {})
    { status: status, body: JSON.generate(body), headers: { "content-type" => "application/json" }.merge(headers) }
  end

  before do
    stub_request(:post, "#{api}/oauth2/token")
      .with(headers: { "Content-Type" => "application/json" })
      .to_return(json({ "access_token" => "mgmt_token", "expires_in" => 3600 }))
  end

  def stub_api(method, path, query: { "client_id" => "m2m_id" })
    stub_request(method, "#{api}#{path}").with(query: query, headers: { "Authorization" => "Bearer mgmt_token" })
  end

  describe "the management token" do
    it "is fetched once with an exact JSON content type and cached" do
      stub_api(:get, "/users/u1").to_return(json({ "id" => "u1" }))
      2.times { client.users.get("u1") }
      expect(a_request(:post, "#{api}/oauth2/token").with do |r|
        r.headers["Content-Type"] == "application/json" &&
          JSON.parse(r.body) == { "grant_type" => "client_credentials", "client_id" => "m2m_id",
                                  "client_secret" => "m2m_secret", "scope" => "sys_owner" }
      end).to have_been_made.once
    end

    it "is renewed before it expires" do
      stub_request(:post, "#{api}/oauth2/token").to_return(json({ "access_token" => "mgmt_token", "expires_in" => 30 }))
      stub_api(:get, "/users/u1").to_return(json({ "id" => "u1" }))
      2.times { client.users.get("u1") }
      expect(a_request(:post, "#{api}/oauth2/token")).to have_been_made.twice
    end

    it "is shared by concurrent threads" do
      stub_api(:get, "/users/u1").to_return(json({ "id" => "u1" }))
      Array.new(5) { Thread.new { client.users.get("u1") } }.each(&:join)
      expect(a_request(:post, "#{api}/oauth2/token")).to have_been_made.once
    end

    it "is renewed once when SSOJet rejects it" do
      stub_api(:get, "/users/u1").to_return(json({ "error_code" => 1003 }, status: 401))
                                 .then.to_return(json({ "id" => "u1" }))
      expect(client.users.get("u1").id).to eq("u1")
      expect(a_request(:post, "#{api}/oauth2/token")).to have_been_made.twice
    end

    it "raises typed errors for a failed or empty token response" do
      stub_request(:post, "#{api}/oauth2/token").to_return(json({ "error" => "invalid_client" }, status: 401))
      expect { client.users.get("u1") }.to raise_error(SSOJet::AuthenticationError) { |e|
        expect([e.status, e.code]).to eq([401, "invalid_client"])
        expect(e.message).not_to include("m2m_secret")
      }
      stub_request(:post, "#{api}/oauth2/token").to_return(json({}))
      expect { client.users.get("u1") }.to raise_error(SSOJet::AuthenticationError, /access_token/)
    end
  end

  describe "requests" do
    it "encodes every path segment and sends client_id" do
      stub_api(:get, "/users/a%2F..%3Fb%23c").to_return(json({ "id" => "x" }))
      expect(client.users.get("a/..?b#c").id).to eq("x")
    end

    it "refuses empty and dot-segment IDs" do
      expect { client.users.get("..") }.to raise_error(SSOJet::ConfigError)
      expect { client.users.get(" ") }.to raise_error(SSOJet::ConfigError)
      expect { client.users.get(nil) }.to raise_error(SSOJet::ConfigError)
    end

    it "sends JSON bodies without unset fields and parses the result" do
      roles = [{ "role_id" => "r", "role_name" => "admin" }]
      stub = stub_api(:post, "/users").with(body: { "email" => "ada@example.com", "first_name" => "Ada" })
                                      .to_return(json({ "id" => "u1", "email" => "ada@example.com",
                                                        "tenants" => [{ "tenant_id" => "t1", "roles" => roles }] }))
      user = client.users.create(email: " ada@example.com ", first_name: "Ada")
      expect(stub).to have_been_requested
      expect(user.organizations.first.roles.first.name).to eq("admin")
      expect(user.is_active).to be(true)
    end

    it "maps the list query and pages" do
      stub_api(:get, "/users", query: { "client_id" => "m2m_id", "limit" => "2", "search" => "ada" })
        .to_return(json({ "users" => [{ "id" => "u1" }, { "id" => "u2" }], "next_cursor" => "c2" }))
      page = client.users.list(limit: 2, search: "ada")
      expect(page.map(&:id)).to eq(%w[u1 u2])
      expect(page.has_more?).to be(true)
      expect(page.next_cursor).to eq("c2")
      expect { client.users.list(limit: 501) }.to raise_error(SSOJet::ConfigError, /limit/)
    end

    it "paginates with a lazy Enumerator" do
      stub_api(:get, "/tenants").to_return(json({ "tenants" => [{ "id" => "t1" }], "next_cursor" => "c2" }))
      stub_api(:get, "/tenants", query: { "client_id" => "m2m_id", "cursor" => "c2" })
        .to_return(json({ "tenants" => [{ "id" => "t2" }], "next_cursor" => nil }))
      enum = client.organizations.all
      expect(enum).to be_a(Enumerator)
      expect(a_request(:get, %r{/tenants})).not_to have_been_made
      expect(enum.first.id).to eq("t1")
      expect(enum.map(&:id)).to eq(%w[t1 t2])
    end

    it "stops on a repeated cursor" do
      stub_api(:get, "/roles").to_return(json({ "roles" => [{ "id" => "r1" }], "next_cursor" => "c" }))
      stub_api(:get, "/roles", query: { "client_id" => "m2m_id", "cursor" => "c" })
        .to_return(json({ "roles" => [{ "id" => "r2" }], "next_cursor" => "c" }))
      expect { client.roles.all.to_a }.to raise_error(SSOJet::ManagementApiError) { expect(_1.code).to eq("pagination_loop") }
    end

    it "treats an explicit false acknowledgement as a failure" do
      stub_api(:delete, "/users/u1").to_return(json({ "is_deleted" => false }))
      expect { client.users.delete("u1") }.to raise_error(SSOJet::ManagementApiError) { expect(_1.code).to eq("not_applied") }
    end

    it "requires at least one field to update" do
      expect { client.users.update("u1") }.to raise_error(SSOJet::ConfigError, /at least one/)
    end

    it "sends DELETE bodies, form bodies and omits client_id when asked" do
      remove = stub_api(:delete, "/tenants/t1/users").with(body: { "user_ids" => ["u1"] }).to_return(json({}))
      client.organizations.remove_members("t1", ["u1"])
      expect(remove).to have_been_requested
      accept = stub_request(:post, "#{api}/tenants/t1/invitations/accept")
               .with(body: { "invitation_id" => "i1", "invitation_token" => "tok" },
                     headers: { "Content-Type" => "application/x-www-form-urlencoded" })
               .to_return(json({ "accepted" => true, "tenant_id" => "t1" }))
      expect(client.invitations.accept("t1", invitation_id: "i1", invitation_token: "tok").accepted).to be(true)
      expect(accept).to have_been_requested
    end

    it "offers a raw request escape hatch" do
      WebMock::Config.instance.query_values_notation = :flat_array
      stub = stub_request(:get, "#{api}/custom?client_id=m2m_id&flag=true&ids=a&ids=b").to_return(status: 200, body: "")
      expect(client.request(:get, "/custom", query: { flag: true, ids: %w[a b], none: nil })).to be_nil
      expect(stub).to have_been_requested
    ensure
      WebMock::Config.instance.query_values_notation = :subscript
      expect { client.request(:get, "custom") }.to raise_error(SSOJet::ConfigError)
    end
  end

  describe "errors" do
    {
      400 => SSOJet::BadRequestError, 422 => SSOJet::BadRequestError, 401 => SSOJet::AuthenticationError,
      403 => SSOJet::PermissionDeniedError, 404 => SSOJet::NotFoundError, 409 => SSOJet::ConflictError,
      429 => SSOJet::RateLimitError, 500 => SSOJet::ServerError, 418 => SSOJet::ManagementApiError
    }.each do |status, klass|
      it "maps HTTP #{status} to #{klass}" do
        stub_api(:get, "/users/u1").to_return(json({ "error" => "bad_thing", "error_description" => "Nope" },
                                                   status: status, headers: { "x-request-id" => "req_1" }))
        expect { client.users.get("u1") }.to raise_error(klass) { |e|
          expect([e.status, e.message, e.request_id]).to eq([status, "Nope", "req_1"])
        }
      end
    end

    it "treats 401 with error_code 1030 as a rate limit" do
      stub_api(:get,
               "/users/u1").to_return(json({ "error" => "1030", "error_description" => "slow down" }, status: 401))
      expect { client.users.get("u1") }.to raise_error(SSOJet::RateLimitError) { |e|
        expect([e.code, e.error_code]).to eq(["rate_limited", 1030])
      }
    end

    it "recognises the last-owner refusal" do
      stub_api(:delete, "/tenants/t1/users").to_return(status: 409, body: "cannot remove the last owner")
      expect { client.organizations.remove_members("t1", ["u1"]) }
        .to raise_error(SSOJet::ConflictError) { expect(_1.code).to eq("last_owner") }
    end

    it "reports unreachable hosts as NetworkError" do
      stub_api(:get, "/users/u1").to_raise(Errno::ECONNREFUSED)
      expect { client.users.get("u1") }.to raise_error(SSOJet::NetworkError) { expect(_1.status).to eq(0) }
    end

    it "raises on unexpected response shapes" do
      stub_api(:get, "/users/u1").to_return(json([1]))
      expect { client.users.get("u1") }.to raise_error(SSOJet::ManagementApiError) { expect(_1.code).to eq("unexpected_response") }
    end
  end

  describe "retries" do
    it "are off by default" do
      stub_api(:get, "/users/u1").to_return(json({}, status: 503)).then.to_return(json({ "id" => "u1" }))
      expect { build.users.get("u1") }.to raise_error(SSOJet::ServerError)
      expect(sleeps).to be_empty
    end

    it "retry 5xx for idempotent methods with backoff when enabled" do
      stub_api(:get, "/users/u1").to_return(json({}, status: 503)).times(2).then.to_return(json({ "id" => "u1" }))
      expect(build(max_retries: 2).users.get("u1").id).to eq("u1")
      expect(sleeps.length).to eq(2)
      expect(sleeps).to all(be_between(0.25, 8))
    end

    it "do not retry 5xx for POST, but do retry rate limits honouring Retry-After" do
      stub_api(:post, "/roles").to_return(json({}, status: 502))
      expect { build(max_retries: 2).roles.create(name: "r") }.to raise_error(SSOJet::ServerError)
      stub_api(:post, "/permissions").to_return(json({}, status: 429, headers: { "Retry-After" => "3" }))
                                     .then.to_return(json({ "id" => "p1" }))
      expect(build(max_retries: 1).permissions.create(name: "p").id).to eq("p1")
      expect(sleeps).to eq([3.0])
    end

    it "give up when Retry-After is too long and expose it" do
      stub_api(:get, "/users/u1").to_return(json({}, status: 429, headers: { "Retry-After" => "120" }))
      expect { build(max_retries: 3).users.get("u1") }.to raise_error(SSOJet::RateLimitError) { expect(_1.retry_after).to eq(120.0) }
      expect(sleeps).to be_empty
    end

    it "retry connection failures for any method, other failures only when idempotent" do
      stub_api(:post, "/roles").to_raise(Net::OpenTimeout).then.to_return(json({ "id" => "r1" }))
      expect(build(max_retries: 1).roles.create(name: "r").id).to eq("r1")
      stub_api(:post, "/permissions").to_raise(Net::ReadTimeout)
      expect { build(max_retries: 1).permissions.create(name: "p") }.to raise_error(SSOJet::NetworkError)
      stub_api(:get, "/roles/r1").to_raise(Net::ReadTimeout).then.to_return(json({ "id" => "r1" }))
      expect(build(max_retries: 1).roles.get("r1").id).to eq("r1")
    end

    it "parse HTTP-date Retry-After values" do
      later = (Time.now + 5).httpdate
      expect(SSOJet::Management::Support.parse_retry_after(later)).to be_between(3, 5)
      expect(SSOJet::Management::Support.parse_retry_after("soon")).to be_nil
    end
  end

  describe "configuration" do
    it "validates its arguments" do
      expect { described_class.new(client_id: "", client_secret: "s") }.to raise_error(SSOJet::ConfigError)
      expect { described_class.new(client_id: "i", client_secret: nil) }.to raise_error(SSOJet::ConfigError)
      expect { described_class.new(client_id: "i", client_secret: "s", max_retries: -1) }.to raise_error(SSOJet::ConfigError)
      expect { described_class.new(client_id: "i", client_secret: "s", api_url: "http://api.example.com") }
        .to raise_error(SSOJet::ConfigError, /https/)
      expect { described_class.new(client_id: "i", client_secret: "s", api_url: "https://x/?q") }
        .to raise_error(SSOJet::ConfigError, /query/)
      expect { described_class.new(client_id: "i", client_secret: "s", api_url: "nope") }
        .to raise_error(SSOJet::ConfigError)
      expect(described_class.new(client_id: "i", client_secret: "s", api_url: "http://localhost:8080/api/v1/").api_url)
        .to eq("http://localhost:8080/api/v1")
    end

    it "keeps secrets out of inspect" do
      expect(client.inspect).not_to include("m2m_secret")
      expect(client.users.inspect).to eq("#<SSOJet::Management::Users>")
    end
  end
end
