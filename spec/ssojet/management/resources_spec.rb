# frozen_string_literal: true

RSpec.describe "Management API resources" do
  let(:api) { "https://api.example.com/api/v1" }
  let(:client) { SSOJet::Management::Client.new(client_id: "m2m", client_secret: "s", api_url: api) }
  let(:base_query) { { "client_id" => "m2m" } }

  before do
    stub_request(:post, "#{api}/oauth2/token").to_return(body: '{"access_token":"t","expires_in":3600}')
  end

  # [call, HTTP method, path, extra query, JSON body or nil, response body, check]
  cases = {
    "users.update" => [->(c) { c.users.update("u1", first_name: "A", user_metadata: { "k" => 1 }) }, :put, "/users/u1",
                       {}, { "first_name" => "A", "user_metadata" => { "k" => 1 } }, { "id" => "u1" }, lambda { |r|
                                                                                                         r.id == "u1"
                                                                                                       }],
    "users.list_organizations" => [->(c) { c.users.list_organizations("u1") }, :get, "/users/u1/tenants", {}, nil,
                                   { "tenants" => [{ "id" => "t1", "name" => "acme" }] }, lambda { |r|
                                                                                            r.first.name == "acme"
                                                                                          }],
    "users.list_roles" => [->(c) { c.users.list_roles("u1") }, :get, "/users/u1/roles", {}, nil,
                           { "tenants" => [{ "tenant_id" => "t1" }] }, ->(r) { r.first.id == "t1" }],
    "users.list_permissions" => [->(c) { c.users.list_permissions("u1") }, :get, "/users/u1/permissions", {}, nil,
                                 { "tenants" => [] }, ->(r) { r == [] }],
    "users.assign_roles" => [->(c) { c.users.assign_roles("u1", organization_id: "t1", role_ids: ["r1"]) }, :post,
                             "/tenants/t1/users/u1/roles", {}, { "role_ids" => ["r1"], "tenant_id" => "t1" }, {}, :nil?.to_proc],
    "organizations.get" => [->(c) { c.organizations.get("t 1") }, :get, "/tenants/t%201", {}, nil,
                            { "id" => "t 1", "domains" => ["a.com"], "directories_ids" => ["d1"] },
                            ->(r) { r.domains == ["a.com"] && r.directory_ids == ["d1"] }],
    "organizations.create" => [lambda { |c|
      c.organizations.create(name: " Acme ", domains: ["acme.com"], owner_user_ids: ["u1"],
                             allow_profiles_outside_organization: false)
    }, :post, "/tenants", {}, { "name" => "Acme", "domains" => ["acme.com"], "user_ids" => ["u1"],
                                "rules" => { "allow_profiles_outside_tenant" => false } }, { "id" => "t1" }, lambda { |r|
                                                                                                               r.id == "t1"
                                                                                                             }],
    "organizations.update" => [->(c) { c.organizations.update("t1", domains: ["b.com"]) }, :put, "/tenants/t1", {},
                               { "domains" => ["b.com"] }, { "id" => "t1" }, ->(r) { r.id == "t1" }],
    "organizations.delete" => [->(c) { c.organizations.delete("t1") }, :delete, "/tenants/t1", {}, nil,
                               { "is_deleted" => true }, :nil?.to_proc],
    "organizations.list_members" => [lambda { |c|
      c.organizations.list_members("t1", limit: 50)
    }, :get, "/tenants/t1/users/list",
                                     { "limit" => "50" }, nil,
                                     { "users" => [{ "id" => "u1", "tenants" => [{ "tenant_id" => "t1", "status" => "pending" }] },
                                                   { "id" => "u1" }] },
                                     ->(r) { r.size == 1 && r.first.status == "pending" }],
    "organizations.add_members" => [->(c) { c.organizations.add_members("t1", ["u1"]) }, :post, "/tenants/t1/users", {},
                                    { "user_ids" => ["u1"] }, { "is_added" => true }, :nil?.to_proc],
    "organizations.get_member_roles" => [->(c) { c.organizations.get_member_roles("t1", "u1") }, :get,
                                         "/tenants/t1/users/u1/roles", {}, nil, { "roles" => [{ "id" => "r1", "name" => "admin" }] },
                                         ->(r) { r.first.name == "admin" }],
    "invitations.create" => [lambda { |c|
      c.invitations.create("t1", invitee: SSOJet::Management::Models::Person.new(email: "b@x.com", first_name: "B"),
                                 inviter: "a@x.com", role_ids: ["r1"], expires_in_minutes: 60)
    }, :post, "/tenants/t1/invitations", {}, { "invitee" => { "email" => "b@x.com", "first_name" => "B" },
                                               "inviter" => { "email" => "a@x.com" }, "role_ids" => ["r1"],
                                               "expire_in_minutes" => 60, "send_invitation_email" => true },
                             { "invitation_id" => "i1", "invitation_url" => "https://x/secret", "send_invitation_email" => true },
                             ->(r) { r.id == "i1" && r.email_sent && !r.inspect.include?("secret") }],
    "invitations.list" => [lambda { |c|
      c.invitations.list("t1")
    }, :get, "/tenants/t1/invitations", { "status" => "pending" }, nil,
                           { "invitation" => [{ "id" => "i1", "roles" => [{ "role_id" => "r1" }] }] },
                           ->(r) { r.first.roles.first.id == "r1" }],
    "invitations.resend" => [->(c) { c.invitations.resend("t1", "i1") }, :post, "/tenants/t1/invitations/resend", {},
                             { "invitation_id" => "i1" }, { "id" => "i1" }, ->(r) { r.id == "i1" }],
    "invitations.revoke" => [->(c) { c.invitations.revoke("t1", "i1") }, :delete, "/tenants/t1/invitations",
                             { "invitation_id" => "i1" }, nil, {}, :nil?.to_proc],
    "roles.get" => [lambda { |c|
      c.roles.get("r1")
    }, :get, "/roles/r1", {}, nil, { "role_id" => "r1", "permission_ids" => ["p"] },
                    ->(r) { r.permission_ids == ["p"] }],
    "roles.update" => [->(c) { c.roles.update("r1", description: "d") }, :put, "/roles/r1", {},
                       { "description" => "d", "id" => "r1" }, { "id" => "r1" }, ->(r) { r.id == "r1" }],
    "roles.delete" => [->(c) { c.roles.delete("r1") }, :delete, "/roles/r1", {}, nil, nil, :nil?.to_proc],
    "roles.set_permissions" => [->(c) { c.roles.set_permissions("r1", ["p1"]) }, :put, "/roles/assignpermission", {},
                                { "id" => "r1", "permission_ids" => ["p1"] }, { "id" => "r1" }, ->(r) { r.id == "r1" }],
    "permissions.list" => [->(c) { c.permissions.all.to_a }, :get, "/permissions", {}, nil,
                           { "permissions" => [{ "id" => "p1" }] }, ->(r) { r.map(&:id) == ["p1"] }],
    "permissions.get" => [->(c) { c.permissions.get("p1") }, :get, "/permissions/p1", {}, nil, { "id" => "p1" },
                          ->(r) { r.id == "p1" }],
    "permissions.update" => [->(c) { c.permissions.update("p1", is_active: false) }, :put, "/permissions/p1", {},
                             { "is_active" => false }, { "id" => "p1", "is_active" => false }, lambda { |r|
                                                                                                 r.is_active == false
                                                                                               }],
    "permissions.delete" => [lambda { |c|
      c.permissions.delete("p1")
    }, :delete, "/permissions/p1", {}, nil, {}, :nil?.to_proc],
    "directories.all" => [->(c) { c.directories.all("t1").to_a }, :get, "/tenants/t1/directories", {}, nil,
                          { "directories" => [{ "id" => "d1", "tenant_id" => "t1" }] }, lambda { |r|
                                                                                          r.first.organization_id == "t1"
                                                                                        }],
    "directories.get" => [->(c) { c.directories.get("t1", "d1") }, :get, "/tenants/t1/directories/d1", {}, nil,
                          { "id" => "d1" }, ->(r) { r.id == "d1" }],
    "directories.all_users" => [lambda { |c|
      c.directories.all_users("t1", "d1").to_a
    }, :get, "/tenants/t1/directories/d1/users", {},
                                nil, { "users" => [{ "id" => "du1", "emails" => [{ "value" => "a@x" }, { "value" => "b@x", "primary" => true }],
                                                     "name" => { "givenName" => "A" } }] },
                                ->(r) { r.first.primary_email == "b@x" && r.first.given_name == "A" }],
    "directories.get_user" => [->(c) { c.directories.get_user("t1", "d1", "du/1") }, :get,
                               "/tenants/t1/directories/d1/users/du%2F1", {}, nil, { "id" => "du/1" }, lambda { |r|
                                                                                                         r.id == "du/1"
                                                                                                       }],
    "directories.all_groups" => [lambda { |c|
      c.directories.all_groups("t1", "d1").to_a
    }, :get, "/tenants/t1/directories/d1/groups",
                                 {}, nil, { "groups" => [{ "id" => "g1", "members" => [{ "value" => "du1" }] }] },
                                 ->(r) { r.first.member_ids == ["du1"] }],
    "directories.get_group" => [lambda { |c|
      c.directories.get_group("t1", "d1", "g1")
    }, :get, "/tenants/t1/directories/d1/groups/g1",
                                {}, nil, { "id" => "g1" }, ->(r) { r.id == "g1" }],
    "admin_portal.create_session" => [->(c) { c.admin_portal.create_session("t1", duration: "30m") }, :post,
                                      "/tenants/t1/admin-session", {}, { "duration" => "30m" },
                                      { "admin_session_token" => "tok", "admin_sso_portal_url" => "https://p/x" },
                                      ->(r) { r.token == "tok" && !r.inspect.include?("tok") }],
    "admin_portal.get_session" => [lambda { |c|
      c.admin_portal.get_session("t1")
    }, :get, "/tenants/t1/admin-session", {}, nil,
                                   { "expiry_time" => "later" }, ->(r) { r.expires_at == "later" }],
    "admin_portal.revoke_session" => [lambda { |c|
      c.admin_portal.revoke_session("t1")
    }, :delete, "/tenants/t1/admin-session", {},
                                      nil, {}, :nil?.to_proc],
    "admin_portal.generate_link" => [lambda { |c|
      c.admin_portal.generate_link("t1")
    }, :get, "/tenants/t1/portal/generate_link", {},
                                     nil, { "admin_sso_portal_url" => "https://p" }, ->(r) { r.url == "https://p" }],
    "webhooks.list" => [->(c) { c.webhooks.list }, :get, "/project/webhooks", {}, nil,
                        { "webhooks" => [{ "id" => "w1", "secret" => "whsec" }] },
                        ->(r) { r.first.secret == "whsec" && !r.first.inspect.include?("whsec") }],
    "webhooks.create" => [lambda { |c|
      c.webhooks.create(url: "https://h", events: ["user.created"])
    }, :post, "/project/webhooks", {},
                          { "url" => "https://h", "events" => ["user.created"] }, { "id" => "w1" }, lambda { |r|
                                                                                                      r.id == "w1"
                                                                                                    }],
    "webhooks.update" => [->(c) { c.webhooks.update("w1", url: "https://h", events: ["e"], status: "disabled") }, :put,
                          "/project/webhooks/w1", {}, { "url" => "https://h", "events" => ["e"], "status" => "disabled" },
                          { "id" => "w1" }, ->(r) { r.id == "w1" }],
    "webhooks.delete" => [lambda { |c|
      c.webhooks.delete("w1")
    }, :delete, "/project/webhooks/w1", {}, nil, {}, :nil?.to_proc],
    "webhooks.test" => [->(c) { c.webhooks.test("w1", event: "user.created") }, :post, "/project/webhooks/w1/test", {},
                        { "event" => "user.created" }, { "success" => true, "status_code" => 200 },
                        ->(r) { r.success && r.status_code == 200 }],
    "events.list" => [lambda { |c|
      c.events.list(events: "user.created", organization_id: "t1", since: Time.utc(2026, 1, 1), limit: 5)
    }, :get, "/events", { "event" => "user.created", "tenant_id" => "t1", "from" => "2026-01-01T00:00:00Z", "limit" => "5" },
                      nil, { "events" => [{ "id" => "e1", "name" => "user.created" }] }, lambda { |r|
                                                                                           r.first.name == "user.created"
                                                                                         }],
    "events.all" => [->(c) { c.events.all(user_id: "u1").to_a }, :get, "/events", { "user_id" => "u1" }, nil,
                     { "events" => [] }, ->(r) { r == [] }],
    "events.get" => [lambda { |c|
      c.events.get("e1")
    }, :get, "/events/e1", {}, nil, { "id" => "e1", "data" => { "a" => 1 } },
                     ->(r) { r.data == { "a" => 1 } }]
  }

  cases.each do |name, (call, method, path, query, body, response, check)|
    it name do
      stub = stub_request(method, "#{api}#{path}").with(query: base_query.merge(query))
      stub = stub.with(body: body) if body
      stub.to_return(status: 200, body: response.nil? ? "" : JSON.generate(response))
      expect(check.call(call.call(client))).to be(true)
      expect(stub).to have_been_requested
    end
  end

  it "checks admin status from live membership" do
    stub_request(:get, "#{api}/tenants/t1/users/list").with(query: hash_including({}))
                                                      .to_return(body: JSON.generate("users" => [
                                                                                       { "id" => "u1",
                                                                                         "tenants" => [{
                                                                                           "tenant_id" => "t1", "status" => "active", "roles" => [{ "role_name" => " Owner " }]
                                                                                         }] },
                                                                                       { "id" => "u2",
                                                                                         "tenants" => [{
                                                                                           "tenant_id" => "t1", "status" => "pending", "roles" => [{ "role_name" => "admin" }]
                                                                                         }] }
                                                                                     ]))
    expect(client.organizations.admin?("t1", "u1")).to be(true)
    expect(client.organizations.admin?("t1", "u2")).to be(false)
    expect(client.organizations.admin?("t1", "u3")).to be(false)
  end

  it "validates arguments before sending" do
    expect { client.organizations.create(name: "", domains: ["a"]) }.to raise_error(SSOJet::ConfigError)
    expect { client.organizations.create(name: "a", domains: "a.com") }.to raise_error(SSOJet::ConfigError, /list/)
    expect { client.organizations.create(name: "a", domains: []) }.to raise_error(SSOJet::ConfigError, /empty/)
    expect { client.organizations.create(name: "a", domains: [""]) }.to raise_error(SSOJet::ConfigError, /non-empty/)
    expect { client.invitations.create("t1", invitee: "", inviter: "a@x", role_ids: ["r"]) }.to raise_error(SSOJet::ConfigError)
    expect { client.invitations.create("t1", invitee: "b@x", inviter: "a@x", role_ids: ["r"], expires_in_minutes: 0) }
      .to raise_error(SSOJet::ConfigError)
    expect { client.webhooks.create(url: "http://h", events: ["e"]) }.to raise_error(SSOJet::ConfigError, /https/)
    expect { client.admin_portal.create_session("t1", duration: "1 hour") }.to raise_error(SSOJet::ConfigError)
    expect { client.users.create(email: nil) }.to raise_error(SSOJet::ConfigError)
  end
end
