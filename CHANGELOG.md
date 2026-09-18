# Changes

## Unreleased

- Added DNS-01 challenges alongside HTTP-01, with a system DNS lookup and direct authoritative nameserver fallback.
- Added opt-in wildcard certificates through `ACME_TARGET_DOMAIN_ALLOW_WILDCARD`.
- Added a database migration that preserves existing HTTP-01 challenges and allows both challenge types for new authorizations.
