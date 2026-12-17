# Security Policy

## Supported versions

Security fixes are released for the latest minor version of `ssojet`.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Report it privately through GitHub:
<https://github.com/ssojet/ssojet-ruby/security/advisories/new>

Include the affected version, a description, and steps to reproduce. We aim to
acknowledge a report within 3 business days and will keep you updated until it
is fixed and released.

## Scope

In scope: everything in this gem, in particular

- ID-token verification (signature, algorithm, issuer, audience, expiry, nonce);
- the PKCE, `state` and `nonce` handling of the login flow;
- session and transaction cookie encryption;
- `return_to` validation (open redirects) and the logout CSRF checks of the
  Rack middleware and the Rails engine;
- the OmniAuth strategy;
- webhook signature verification;
- leaks of credentials or tokens through errors, logs or `inspect`.

Problems in the SSOJet service itself should also be reported through the
address above; we will route them.

## Design notes

- ID tokens are accepted only when RS256-signed. The algorithm is checked
  before any key is fetched, so `none` and HMAC key-confusion tokens are
  refused outright.
- An unknown `kid` causes at most one JWKS re-fetch per 30 seconds, so forged
  tokens cannot be used to flood the JWKS endpoint.
- Cookies are sealed with AES-256-GCM (compact JWE, `dir`/`A256GCM`), carry an
  expiry, and are `HttpOnly`, `SameSite=Lax` and `Secure` on https. The tag
  length is checked, so truncated tags are refused.
- `state` and `nonce` are 256-bit random values from `SecureRandom`, compared
  in constant time.
- Management API path parameters are percent-encoded and dot segments are
  refused. Retries are off unless enabled.
