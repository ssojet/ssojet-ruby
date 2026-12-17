# Releasing

Releases are published to [RubyGems.org](https://rubygems.org/gems/ssojet) by
`.github/workflows/release.yml` when a `v*` tag is pushed. Publishing uses
RubyGems trusted publishing (OIDC); no API key is stored anywhere.

## One-time setup

1. **GitHub environment.** In this repository: Settings, Environments, New
   environment, name `rubygems`. Optionally add required reviewers and limit it
   to tags matching `v*`.
2. **RubyGems trusted publisher.** Signed in to RubyGems.org (with MFA
   enabled), open Settings, Trusted publishers, "Create pending trusted
   publisher" (the gem does not exist yet; after the first release, manage it
   from the gem's page instead) and enter:

   | Field | Value |
   |---|---|
   | Gem name | `ssojet` |
   | Repository owner | `ssojet` |
   | Repository name | `ssojet-ruby` |
   | Workflow filename | `release.yml` |
   | Environment | `rubygems` |

## Releasing a version

1. Set the version in `lib/ssojet/version.rb` and update `CHANGELOG.md`, in a
   pull request. Merge it to `main`.
2. Tag the merged commit on `main` and push the tag:

   ```sh
   git checkout main && git pull
   git tag v0.1.0 && git push origin v0.1.0
   ```

The workflow fails without publishing if the tag (minus the `v`) differs from
`SSOJet::VERSION`, or if RuboCop or the specs fail.
