# Validation

## Local checks

See [Operations](OPERATIONS.md) for the Windows validated build and test flow. The offline batch, logical-unit verification (`unit-check` / `unit-manifest`), sidecar ingestion (`wed-sidecar/1`), and external-preservation verification (`wed-preservation/1`) paths are runnable locally without credentials or network access.

On this internal candidate (not the public snapshot), `cargo test --locked --offline -- --test-threads=1` passes **75 unit + 77 integration tests** (0 failed, 1 ignored: `unit_cli::external_preservation_distinct_volumes_cli_reaches_verified_exact`, which requires a second local fixed volume configured via `WED_TEST_SECOND_VOLUME`), and `cargo clippy --locked --offline --all-targets --no-deps -- -D warnings` passes with no warnings.

In the public snapshot package, a clean build from the staged snapshot passes the same suite: **75 unit + 76 integration tests** (0 failed, 1 ignored for the same second-volume reason), and clippy is clean. The only difference from the internal candidate is the excluded internal `poc_validation` target.

For the public snapshot, the PoC validation test lives in its own `poc_validation` target, which is internal-only: it needs `scripts/validate-poc.py`, and both are excluded from the snapshot because the script names private workspaces. `regression --offline` intentionally runs an abstaining negative control, not a live quality benchmark; exit 1 is expected. `regression --live CONFIG OUTPUT` is the only opt-in provider-backed check and is not part of the offline run. The regression fixtures bundled here exercise the CLI's typed scoring and parser contracts, not a public live comparison.

## Fixtures

The public snapshot ships three JSON fixtures under `fixtures/`; the internal candidate tracks two additional private fixture summaries whose checksums are in the historical manifest. They are sanitized summaries of the owner's own completed workspaces, with labels authored for this repository. They contain no third-party source files or credentials, and `fixtures/SHA256SUMS` pins their exact bytes. Rights are held by the owner; publication of the repository is subject to owner authorization.

## Long-context evidence

The advisory XL path makes one opt-in request across a cohort of admitted source files. Live XL was re-exercised on this integrated candidate (2026-12-11) against SubQ Savant 1.4 through the compatible `https://api.subq.ai/v1` route with two reviewed documents: HTTP 200, 1,176 input / 4,804 output / 4,139 reasoning tokens, 36.96 s, and a valid `ANALYSIS.json` with one grounded `manifest_handoff` dependency chain and one cross-document audit finding. The provider did not report a cost (`cost_status: UNKNOWN`), and the request ran under an explicit per-call ceiling and a batch spend fence. An earlier local validation (before the unit, sidecar, and external-preservation integration) recovered a conditional cross-file dependency missed by a summary-and-reduce comparison. That comparison used different aggregate budgets and controls; it establishes neither equal-cost superiority nor exhaustive recall. A literal citation can still support an incorrect interpretation. The analysis report cannot authorize retirement.
