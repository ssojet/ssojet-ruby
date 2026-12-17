# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

- The login and logout routes (Rack middleware and Rails engine) read the
  `returnTo` parameter, the same name as the other SSOJet SDKs.
- `connection_id` is forwarded to `/authorize` along with `connection`,
  `organization`, `login_hint` and `prompt`; nothing else is.
- Documented environment variables: `SSOJET_SESSION_ENCRYPTION_KEY` and
  `SSOJET_MANAGEMENT_CLIENT_ID` / `SSOJET_MANAGEMENT_CLIENT_SECRET`.

### 0.1.0

First release.

- `SSOJet::Client`: OpenID Connect login with PKCE (S256), state and nonce;
  discovery and JWKS caching; RS256 ID-token verification; refresh with
  shared concurrent refreshes; userinfo; local logout that switches to
  RP-initiated logout when SSOJet advertises an `end_session_endpoint`.
- Encrypted sessions (AES-256-GCM compact JWE) compatible with the SSOJet
  Node and Python SDKs, with key rotation and cookie chunking.
- `SSOJet::Rack::Middleware`: login, callback and origin-checked POST logout
  for any Rack app.
- `SSOJet::Engine`: Rails engine with the same routes, Rails CSRF protection
  on logout, session reset on login, and controller helpers.
- `OmniAuth::Strategies::SSOJet`.
- `SSOJet::Management::Client`: users, organizations, invitations, roles,
  permissions, SCIM directories, admin portal, webhooks and events; cursor
  pagination as Enumerators; typed errors; opt-in retries.
- `SSOJet::Webhook`: Standard Webhooks signature verification.
