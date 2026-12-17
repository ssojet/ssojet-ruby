# SSOJet Ruby SDK

The official Ruby SDK for [SSOJet](https://ssojet.com): enterprise SSO for your app.

- **Login**: OpenID Connect authorization code flow with PKCE, state and nonce,
  and ID-token verification against SSOJet's JWKS (`SSOJet::Client`).
- **Rails**: a mountable engine with login, callback and logout routes and
  controller helpers (`SSOJet::Engine`).
- **Rack**: the same routes as middleware for Sinatra, Roda, Hanami or plain
  Rack (`SSOJet::Rack::Middleware`).
- **OmniAuth**: a strategy for apps that already use OmniAuth or Devise
  (`OmniAuth::Strategies::SSOJet`).
- **Management API**: users, organizations, invitations, roles, permissions,
  SCIM directories, admin portal, webhooks and events (`SSOJet::Management::Client`).
- **Webhooks**: signature verification (`SSOJet::Webhook.verify`).

Requires Ruby 3.2 or later. The only runtime dependency is
[`jwt`](https://github.com/jwt/ruby-jwt) (2.10 or 3.x); Rack, Rails and
OmniAuth are used only when you load their integration.

## Install

```ruby
# Gemfile
gem "ssojet"
```

## Configure

You need, from the SSOJet dashboard: your tenant **domain** (for example
`acme.auth.ssojet.com`), an application's **client ID** and **client secret**,
and its **redirect URI** registered as `https://your-app.example.com/auth/callback`.
Generate a session secret of at least 32 random characters:

```sh
ruby -rsecurerandom -e 'puts SecureRandom.base64(48)'
```

```ruby
SSOJET = SSOJet::Client.new(
  domain: ENV.fetch("SSOJET_DOMAIN"),
  client_id: ENV.fetch("SSOJET_CLIENT_ID"),
  client_secret: ENV.fetch("SSOJET_CLIENT_SECRET"),
  app_base_url: "https://your-app.example.com",          # http only for localhost
  session_secrets: [ENV.fetch("SSOJET_SESSION_ENCRYPTION_KEY")], # prepend a new one to rotate
  # callback_path: "/auth/callback",
  # scope: "openid profile email offline_access",
  # authorization_params: { "connection" => "..." },
)
```

Create one client at boot and share it: it caches discovery and the JWKS and
is thread-safe.

## Rails

With `gem "ssojet"` in the Gemfile, Bundler loads the engine along with Rails.

```ruby
# config/initializers/ssojet.rb
Rails.application.config.ssojet.client = SSOJet::Client.new(...)   # as above
# Optional:
# Rails.application.config.ssojet.login_params = %w[connection_id connection organization login_hint prompt]
# Rails.application.config.ssojet.on_error = ->(error) { redirect_to "/", alert: "Sign-in failed" }
```

```ruby
# config/routes.rb — the client's callback_path must be "<mount point>/callback"
mount SSOJet::Engine, at: "/auth"
```

This adds `GET /auth/login?returnTo=/path`, `GET /auth/callback` and
`POST /auth/logout` (which reads a `returnTo` form field). The login route forwards only
`connection_id`, `connection`, `organization`, `login_hint` and `prompt` to `/authorize`
(e.g. `/auth/login?login_hint=jane@acme.com&connection=acme-okta`); other query parameters
are dropped. In controllers and views:

```ruby
class DashboardController < ApplicationController
  before_action :authenticate_ssojet_user!   # signed-out browsers go to login and come back

  def show
    @email = ssojet_user["email"]             # verified ID-token claims
    token = ssojet_access_token               # refreshed when near expiry
  end
end
```

```erb
<% if ssojet_signed_in? %>
  <%= button_to "Sign out", ssojet.logout_path %>   <%# POST with the authenticity token %>
<% else %>
  <%= link_to "Sign in", ssojet.login_path(returnTo: request.fullpath) %>
<% end %>
```

## Rack (Sinatra, Roda, Hanami, ...)

```ruby
require "ssojet/rack"

use SSOJet::Rack::Middleware, client: SSOJET   # /auth/login, /auth/callback, /auth/logout

get "/me" do
  user = SSOJet::Rack.user(env) or halt 401
  token = SSOJet::Rack.access_token(env)        # the middleware rewrites the cookie if refreshed
  user["email"]
end
```

Logout must be a `POST` from your own origin (the middleware checks `Origin`,
or `Referer` when `Origin` is absent). If your app has its own CSRF tokens,
include one in the logout form as usual.

## OmniAuth

Use OmniAuth when the app already signs users in through OmniAuth (often with
Devise) and keeps its own user session. The strategy delegates the protocol
work, including ID-token verification, to `SSOJet::Client`.

```ruby
require "ssojet/omniauth"

client = SSOJet::Client.new(..., callback_path: "/auth/ssojet/callback")

Rails.application.config.middleware.use OmniAuth::Builder do
  provider :ssojet, client: client
end
```

The request phase is `POST /auth/ssojet` (on Rails, add
`omniauth-rails_csrf_protection`); the callback sets `request.env["omniauth.auth"]`
with `uid` (the SSOJet user ID), `info`, `credentials` and `extra.raw_info`.
Call `reset_session` before you sign the user in.

### Which integration?

The engine and the middleware are complete integrations: they manage an
encrypted SSOJet session cookie, refresh tokens and protect logout. Choose
OmniAuth only if you already use it and want SSOJet as one more provider; the
session is then yours to manage.

## Without a framework

```ruby
start = SSOJET.start_login(return_to: "/dashboard")
# Store start.transaction_cookie in a short-lived HttpOnly cookie, redirect to start.authorization_url.

result = SSOJET.handle_callback(code: params["code"], state: params["state"], iss: params["iss"],
                                error: params["error"], error_description: params["error_description"],
                                transaction_cookie: cookies["__ssojet_tx"])
result.session.user          # verified claims
result.session_cookie        # store in an HttpOnly, Secure, SameSite=Lax cookie
result.return_to             # same-origin path

session = SSOJET.read_session(cookie_value)
fresh = SSOJET.access_token(session)        # fresh.changed => re-seal fresh.session
SSOJET.userinfo(fresh.access_token)
SSOJET.logout(return_to: "/")               # => redirect_to, idp_logout_supported
```

SSOJet does not advertise an `end_session_endpoint` today, so logout clears
the local session only (`idp_logout_supported` is false). The SDK reads
discovery at runtime and switches to RP-initiated logout when it appears.

## Management API

```ruby
mgmt = SSOJet::Management::Client.new(
  client_id: ENV.fetch("SSOJET_MANAGEMENT_CLIENT_ID"),
  client_secret: ENV.fetch("SSOJET_MANAGEMENT_CLIENT_SECRET"),
  # max_retries: 2,   # retries are off by default
)

org = mgmt.organizations.create(name: "acme", domains: ["acme.com"])
user = mgmt.users.create(email: "ada@acme.com", first_name: "Ada")
mgmt.organizations.add_members(org.id, [user.id])

mgmt.users.list(limit: 50)                  # one Page: .data, .next_cursor, .has_more?
mgmt.users.all.each { |u| puts u.email }    # Enumerator over every page, fetched lazily
mgmt.users.all(search: "ada").lazy.select(&:is_active).first(10)

invite = mgmt.invitations.create(org.id, invitee: "bob@acme.com", inviter: "ada@acme.com", role_ids: [role.id])
portal = mgmt.admin_portal.create_session(org.id, duration: "1h")   # send portal.url to the org's IT admin
mgmt.organizations.admin?(org.id, user.id)                           # live check, not the token's claim

mgmt.request(:get, "/some/new/endpoint")   # raw escape hatch; encode path segments yourself
```

Resources: `users`, `organizations` (SSOJet's *tenants*), `invitations`,
`roles`, `permissions`, `directories` (SCIM, read-only), `admin_portal`,
`webhooks`, `events`. Results are immutable `Data` objects with a `raw` hash.

Errors are `SSOJet::ManagementApiError` subclasses carrying `status`, `code`,
`error_code`, `request_id` and `retry_after`: `BadRequestError`,
`AuthenticationError`, `PermissionDeniedError`, `NotFoundError`,
`ConflictError` (`code == "last_owner"` when removing the last owner),
`RateLimitError` (HTTP 429, or SSOJet's 401 with error code 1030),
`ServerError` and `NetworkError`.

The client-credentials token is cached, renewed a minute before expiry,
shared across threads and renewed once if SSOJet rejects it. With
`max_retries:` set, rate-limited requests and (for idempotent methods) 5xx
responses and dropped connections are retried with exponential backoff and
jitter, honouring `Retry-After`.

## Webhooks

```ruby
post "/webhooks/ssojet" do
  event = SSOJet::Webhook.verify_rack_request(request, secret: ENV.fetch("SSOJET_WEBHOOK_SECRET"))
  # or: SSOJet::Webhook.verify(payload: raw_body, headers: headers_hash, secret: ...)
  handle(event["event"], event["data"])
  200
rescue SSOJet::WebhookVerificationError
  400
end
```

Verify the raw body before parsing it. Deliveries older or newer than 300
seconds are rejected; record `webhook-id` to reject replays within that window.
`SSOJet::Webhook.sign` produces signatures for your own tests.

## Security notes

- Only RS256-signed ID tokens are accepted; `none` and HMAC algorithms are
  refused before any key is fetched. `iss` must match exactly, `aud` must
  contain the client ID (with `azp` checked), `exp` and `iat` are required,
  `nbf` is honoured, and the nonce is compared in constant time. Clock leeway
  defaults to 60 seconds and is capped at 300.
- An unknown `kid` triggers at most one JWKS re-fetch per 30 seconds.
- `state`, `nonce` and the PKCE verifier are 256-bit values from
  `SecureRandom`, single-use (the transaction cookie is cleared on callback),
  and `state` is compared in constant time before any network call.
- Sessions and login transactions are sealed with AES-256-GCM (compact JWE,
  `dir`/`A256GCM`), carry an expiry, and are stored in `HttpOnly`,
  `SameSite=Lax` cookies that are `Secure` on https. The format is the one the
  SSOJet Node and Python SDKs use.
- The app's own session is reset on login (session fixation). Logout is a
  `POST` checked against the app's origin, plus Rails' authenticity token in
  the engine.
- The `returnTo` query parameter (the `return_to:` option) accepts same-origin paths only: absolute and scheme-relative
  URLs, backslashes, control characters and their percent-encoded forms fall
  back to `/`.
- Management path segments are percent-encoded and dot segments refused.
  Secrets and tokens never appear in error messages or `inspect`.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Development

```sh
bundle install
bundle exec rspec      # tests, with coverage in coverage/
bundle exec rubocop
gem build ssojet.gemspec
```

Tests make no network calls: an in-process OpenID Provider with generated RSA
keys stands in for SSOJet (`spec/support/mock_provider.rb`).

## License

MIT, see [LICENSE](LICENSE).
