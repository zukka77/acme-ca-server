# Changes

## Unreleased

- Added DNS-01 challenges alongside HTTP-01. DNS-01 uses system DNS by default, or optional trusted resolvers configured with `ACME_DNS01_RESOLVERS`; direct authoritative nameserver fallback has been removed.
- Added opt-in wildcard certificates through `ACME_TARGET_DOMAIN_ALLOW_WILDCARD`.
- Added a database migration that preserves existing HTTP-01 challenges and allows both challenge types for new authorizations.
