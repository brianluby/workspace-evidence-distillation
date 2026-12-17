# Changelog

All notable changes to this project are documented here. Versions follow the
published release tags; the crate version in `Cargo.toml` is independent.

## v0.1.2 (unreleased)

### Added

- `retirement-check` now emits `reviewed_at_unix_seconds` in the preservation
  gate verdict, carrying the validated dependency-review timestamp. Consumers
  that enforce gate freshness (for example the storage-lifecycle policy's
  300-second window) can validate the verdict itself instead of re-deriving
  the time from separate evidence. The value is taken after the existing
  freshness validation, so a stale or future-dated review still fails closed.
- Regression test asserting the gate timestamp equals the pinned review's
  timestamp (`controller_dependency_review_must_be_fresh_and_bound_to_exact_receipt`).
- `OPERATIONS.md`: deterministic reviewed-map workflow for Git-recoverable
  content - build `reviewed` entries from the pinned inventory for tracked,
  byte-identical files only; never attest untracked or modified content.
- `OPERATIONS.md`: scoped inventory guidance for roots that exceed a
  per-workspace limit.

### Changed

- Privacy path rule: ordinary source files are no longer treated as
  configuration stores. The bare-stem rule (`config`, `auth`, `accounts`) is
  skipped for recognised source extensions, so `src/config.rs` is admitted.
  Secret-word names (`secrets.rs`, `token_store.py`), `.env`/`id_rsa` prefixes,
  sensitive extensions (`.pem`, `.key`, ...) and all content detection still
  fail closed. Two regression tests cover the legitimate and sensitive cases.

## v0.1.1

- Preservation durability and nested VCS coverage (release tag).

## v0.1.0

- Initial public release.
