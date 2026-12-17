# Configuration

JSON only; duplicate and unknown fields are rejected. No key values belong in config. Empty config `{}` defaults to the named free providers, 16 total API attempts, USD 0 spending limit, one 429 retry, 45 seconds per attempt, and 12 material records per model batch. Paid routes require an explicit positive `limits.max_spend_microusd` and a positive per-call ceiling (`decision.max_call_microusd` for SubQ, `generation.max_call_microusd` for OpenRouter). Neither credential is read in offline mode.

```json
{
  "decision": {"backend": "openrouter", "model": "perplexity/pplx-decider-v1.3:free"},
  "generation": {"backend": "openrouter", "model": "nvidia/nemotron-3.5-lightning:free", "minimum_reasoning": false},
  "limits": {"max_calls": 16, "max_spend_microusd": 0, "rate_retries": 1, "timeout_seconds": 45, "batch_items": 12},
  "workspaces": {}
}
```

`max_calls`: 1–256, all attempts including 429s. `max_spend_microusd`: integer millionths of USD, 0–10,000,000; it is the batch-wide fence and must be positive for any paid route. `rate_retries`: 0–3; `timeout_seconds`: 1–90; `batch_items`: 1–32. A single batch has at most 64 explicit, non-overlapping workspace roots. See [Providers](PROVIDERS.md) for explicit paid, compatible and SubQ routes; none is selected automatically.

Workspace policy entries are bounded per workspace: at most 65,536 `preserved` pins and 65,536 `reviewed` findings (plus the unchanged `share` 1,024 and `archive` 32 bounds), and one package holds at most 65,536 records. The bounds are generous enough for a whole multi-thousand-file workspace to be retired as one exact package, and still finite so malformed input cannot make memory unbounded. The workspace config, completion receipt and completion manifest are self-produced artifacts read under a separate 128 MiB bound; peer-supplied JSON (dependency review, prior-hold receipts, regression receipts) stays at 8 MiB. See [Validation](VALIDATION.md) for the measured sizes and runtime at the largest validated workspace.

`decision.legacy_contract` (OpenRouter only, default `false`) selects the legacy typed Decisions request/response shape and omits the Decisions-specific provider preferences. Leave it unset for normal use.

## Optional cohort analysis

Omit `analysis` (or set it to `null`) to disable it. With `batch --live`, the analysis call can send **whole UTF-8 documents** explicitly named in `workspaces.<id>.analysis_include`, not just the excerpts approved under `share`. Review those documents and the endpoint's terms before opting in. The result, `ANALYSIS.json`, is advisory and is not a retirement input.

- `analysis.generation`: endpoint and model, with the route's normal credential, transport, and spending constraints (see [Providers](PROVIDERS.md)). Defaults to the default generation route; it does not inherit top-level `generation`.
- `analysis.max_input_bytes`: configured corpus text bound, 1–16 MiB (default 12 MiB). The corpus builder admits at most 12 MiB regardless of this setting. The serialized analysis request, including its envelope and prompt overhead, has a separate 16 MiB limit.
- `analysis.max_output_tokens`: the **only** analysis token budget, 256–4,000,000 (default 8,192). It controls the request and optional prompt guidance. A compatible `analysis.generation.max_output_tokens` is accepted and validated for config compatibility, but has no effect on analysis; omit it. Top-level `generation.max_output_tokens` controls ordinary compatible generation only.
- `analysis.timeout_seconds`: 30–3,600 (default 600), independent of `limits.timeout_seconds`.
- `analysis.budget_guidance`: default `false`; when `true`, adds a planning hint targeting roughly three quarters of the analysis budget for reasoning. It neither sets a separate provider reasoning limit nor changes the response byte cap.

WED's token validation range is not a provider capability guarantee. Select a budget supported by the endpoint and model, taking the request context and any provider-specific reasoning accounting into account. The separate analysis response byte limit can still reject a response within its token budget.

## Workspace policy

The `workspaces` object is keyed by the exact ID returned by `identity`; use `inventory` to get exact hashes and relative paths. These settings are per workspace and optional:

| Field | Shape and boundary |
|---|---|
| `share` | Map from exact slash-separated relative path to `{"sha256":"…","excerpt":"optional approved line"}`. SHA-256 must match the inventory on every fresh run. No wildcard, parent path, secret-like path, or sensitive document. For admissible text types, an excerpt is an exact trimmed UTF-8 line found within the first 4 KiB and approved by the operator; at most 512 bytes. Without `excerpt`, only approved metadata is sent. |
| `analysis_include` | Up to 4,096 distinct slash-separated relative paths per workspace, default empty. Only inventoried candidate files are eligible; when live analysis is enabled, the admitted UTF-8 text is sent under the analysis limits above. This is a separate opt-in from `share`. |
| `reviewed` | Map from candidate SHA-256 to `{"kind":"distilled","finding":"…"}` or `{"kind":"immaterial","rationale":"…"}`. This records owner-attested knowledge sufficient without originals, or an explicit immateriality assessment. Matching reviewed findings in related workspaces cite one canonical note per batch. Local findings and rationales are never sent. When a decision model is used for the record, its label stays authoritative and disagreement requires review. |
| `preserved` | Map from candidate SHA-256 to a pinned canonical record or independent Git object; see [Recovery](RECOVERY.md). Use the same existing vault record across related workspaces rather than creating per-workspace copies. |
| `archive` | Map from an exact relative path to `{"sha256":"…","justification":"…","adjudicate":true}`. The optional `adjudicate` defaults to `false`: retaining exact bytes does not by itself resolve `UNKNOWN`. Set it only to record an explicit owner decision that those bytes are required. It supplies `RETAIN` for a previously unadjudicated record only after exact bytes are retained; it cannot override a model label. Choose exact archival or documentary disposition, not both. |
| `historical_gaps` | At most 32 local notes. Missing historical results or replay artifacts are limitations, not automatic retirement blockers. |
| `operational_blockers` | At most 32 local notes. Cite a **present material** operational or recovery dependency, not a missing old log. |
| `operational_dependencies_reviewed` | Legacy field accepted only to preserve config/receipt compatibility; it does not clear dependencies. `retirement-check` requires a separately pinned controller review ([Operations](OPERATIONS.md)). An empty `operational_blockers` list is not clearance. |
| `reference_authorities` | Optional object containing `directories` (immediate files only), `files` (explicit authority files), and `relocations` (original relative path to `{ "path": "…", "persistent_root": "…", "sha256": "…" }`). Authority and persistent paths are absolute local paths. The config is bound to the batch; only `retirement-check` reads these authorities. See [Operations](OPERATIONS.md) for scope and limits. |
| `reported_findings` | At most 32 locally curated claims. Displayed as reported; not upgraded to verified findings. |
| `review_sized` | `true` applies the tighter individual-review cap. |
| `acknowledge_filters` | Set `true` only after reviewing inventory filters and confirming nothing essential is lost from caches, fixture directories, or logs. Default false. Recognition of a generated artifact never authorizes retirement by itself. `.git` directories and gitdir pointers are classified as `vcs` (never `generated`) and cannot be cleared by `acknowledge_filters`. |
| `acknowledge_no_reference_authorities` | Set `true` only after manually checking operational entrypoints (shell profiles, schedulers, IDE/MCP configs, service definitions) when `reference_authorities` is empty. `retirement-check` otherwise fails closed because an empty authority set scans nothing. Default false. |
| `acknowledge_no_prior_holds` | Set `true` only after confirming no prior held receipts or unresolved preservation holds exist for this workspace when neither `prior_holds` nor `dependency-review/2` declares any holds. `retirement-check` otherwise fails closed with `PRIOR_HOLDS_UNACKNOWLEDGED`. Default false (omitted from serialization so existing config hashes stay unchanged when absent). Never suppresses declared holds or their hash-bound resolution requirements. |
| `profiles` | Optional ecosystem profiles for artifact recognition only: `rust`, `c`, `cpp`, `python`, `javascript`, `typescript`, `go`. Profiles add known generated directories/files to the inventory `generated` bucket; they never authorize retirement and never replace `acknowledge_filters` or the evidence gate. Default empty (universal core only). `rust` adds the compiler-cache marker described below. `go` adds no rules: there is no verified workspace-local Go output signature here, and source, vendored code and ordinary binaries may be unique. `c`/`cpp` and `javascript`/`typescript` share rule sets. |
| `repositories` | Optional map from discovered repository path (`"."` or slash-separated relative path, at most 64) to verified VCS coverage: `{"kind":"git_mirror","git_dir":"<abs>","commit":"<HEAD oid>"}` (standalone traversable mirror with a ref under `refs/*` reaching `commit`) or `{"kind":"object_store_archive","archive":"<abs .zip>","sha256":"<64-hex>"}` (exact byte-verified ZIP of `HEAD`, `packed-refs`, `refs/**`, and `objects/**`, capped at 20 MiB). A repository whose `HEAD` is already reachable from a ref in a verified `preserved` Git mirror is covered automatically. Omitting this field keeps historical config hashes unchanged. |
| `prior_holds` | Optional array (at most 32) recording earlier held receipts for this workspace: `{"hold_id":"…","receipt_path":"<abs>","receipt_sha256":"<64-hex>","reason":"…"}`. Unresolved prior holds keep `batch` at `REVIEW_REQUIRED` and fail `retirement-check` (`UNRESOLVED_PRESERVATION_HOLD`). Omitting this field keeps historical config hashes unchanged. |
| `hold_resolutions` | Optional array (at most 32) providing explicit, hash-bound resolution of declared `prior_holds`: `{"hold_id":"…","prior_receipt_sha256":"<64-hex>","evidence_path":"<abs>","evidence_sha256":"<64-hex>","rationale":"…"}`. Both the prior held receipt and the external resolution evidence file must lie outside every retiring source and writable output and match their pinned digests. Omitting this field keeps historical config hashes unchanged. |

### Cargo inventory and batch limits

`target`, `cargo-target`, `fingerprint` and `.fingerprint` are not evidence by themselves. A cache root `R` must be **below** the workspace root. Marker names and layout matches are case-sensitive. Inventory accepts either of these plain files directly in `R`:

- Any profile, including the default: `CACHEDIR.TAG` of at most **4 KiB**, starting at byte zero with the exact [standard 43-byte signature](https://bford.info/cachedir/spec.html). No newline is required. The size cap is WED policy, not part of the signature standard.
- Only with `rust`: `.rustc_info.json` of at most 64 KiB, containing duplicate-free JSON with an unsigned integer `rustc_fingerprint` and object-valued `outputs` and `successes`.

Missing, malformed, oversized, linked or unreadable markers do not establish a cache. Normal inventory issues still apply. A valid marker is itself `generated`. For other files WED checks the layout relative to the nearest marked root, not every descendant directory. The base is `R/` or `R/<triple>/` with **one** recognized Rust target component (for example `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin` or `wasm32-unknown-unknown`). Only the `debug` and `release` directories are recognized - Cargo's default mappings for dev, test, release and bench. Custom profiles (for example `cargo build --profile dev-opt` writing `target/dev-opt/`) are ordinary candidates. WED uses a built-in target-name pattern, not the local compiler. It recognizes these outputs:

- Directly in `debug/` or `release/` under the base, or directly in their `deps/` or `examples/`: `.rlib`, `.rmeta`, `.exe`, `.pdb`, `.dll`, `.dylib`, `.so`, `.d`, `.wasm`, `.o`, `.obj`, `.a`, `.lib`, `.exp` and extensionless files with ELF or thin Mach-O magic. The profile directory also admits `.cargo-lock`, `.cargo-build-lock` and `.cargo-artifact-lock`.
- Under those profiles, `.fingerprint/<unit>/` admits `invoked.timestamp` and Cargo fingerprint names (such as `dep-lib-demo` and `lib-demo.json`). `build/<unit>/` admits the same binary and dependency outputs as `deps/`, plus `output`, `root-output`, `stderr` and `invoked.timestamp`; its `out/` tree admits the listed suffixes plus `.rs` and `.bin`. A unit name must end in `-` and 16 hex digits. The `incremental/` tree admits `.o`, `.obj`, `.bin`, `.lock` and `.bc`.
- At the base, `doc/` trees admit `.html`, `.js`, `.css`, `.svg`, `.woff2`, `.png` and `.ico`; `package/` admits direct `.crate` archives; `tmp/` trees admit `.tmp`, `.bin` and the listed compiled/dependency suffixes.

Inventory lists these files with `generated_by` (`cachedir_tag` or `rustc_info`) instead of hashing them. Other files follow ordinary rules: `R/notes.md`, `R/debug/deps/notes.md`, `R/debug/sub/x.rlib`, unknown layouts and extensionless text remain candidates unless another filter applies. Review filtered paths before acknowledging them: markers and file shapes do not prove regenerability. A change in classification or provenance changes the snapshot; preserve incompatible outputs and start a new reviewed run.

**Behavior change:** ordinary files under an unmarked `target/` are now hashed candidates. Explicit `share`, `archive` and `analysis_include` selections can now see them, subject to the same authorization, digest and privacy checks. Nothing is selected automatically. `unit-check` also sees undeclared candidates there as extras, which can block completeness under `forbid_candidates`.

Inventory still counts filtered entries toward **200,000 entries** per workspace and limits initial fingerprinting to **40 GiB** of logical bytes. `batch` allows **4,096 records per workspace** (equal SHA-256 digests share a record; unhashed candidates count separately) and an **8 MiB `MANIFEST.json`** per workspace. Duplicate origins still occupy manifest space. Exceeding a limit fails closed: the command errors rather than truncating evidence or returning `REVIEW_REQUIRED` for the overflow; one oversized workspace can stop a batch.

### Explicit selections

`archive` accepts candidate files and individually named, digest-pinned verification logs (compute the raw SHA-256 separately; normal inventory still does not hash logs). Selected logs do not become eligible for `share`. Generated/cache and fixture directories, blocked archive formats, databases, binaries, and files beyond the unchanged 20 MiB aggregate raw cap require separate preservation if material. An explicitly justified ZIP is stored as one opaque member, never recursively extracted. Review raw material for sensitive data before selecting it; keep outputs private.

`share`, justifications, and owner notes are not interchangeable. Do not approve excerpts from private, confidential, or unreviewed files, even if they would pass pattern checks. Pattern checking reduces accidental disclosure; it is not a general secret/PII detector. Only an explicit reviewed excerpt may leave the machine. A redaction violation aborts before its packet is transmitted. Local artifacts contain paths/hashes and may contain exact originals; they are not approved for upload by default.

### Preservation durability, VCS coverage, and reason codes

- **VCS discovery and coverage (`vcs` bucket, `UNCOVERED_VCS_REPOSITORY`)**: Every `.git` directory or `.git` gitdir pointer file is classified under filter `vcs` (never `generated`) and recorded in `inventory.repositories`. A `.git` file is resolved strictly within the workspace root without following symlinks, NTFS junctions, `..` escapes, UNC/device prefixes, or external `commondir` pointers; pointers escaping the workspace are recorded as `EXTERNAL_GITDIR` (`commit: null`) and fail closed. Before retirement can be authorized, every discovered repository must have verified coverage: either an independently retained, standalone, traversable Git mirror with a ref under `refs/*` reaching the repository's `HEAD` commit, or a byte-verified exact `object_store_archive` ZIP of its local object store. Absence of coverage fails closed with `UNCOVERED_VCS_REPOSITORY` and can never be cleared by `acknowledge_filters`.
- **Mirror traversability and ref reachability (`MIRROR_NOT_TRAVERSABLE`, `PRESERVED_OBJECT_MISSING`, `UNREACHABLE_PRESERVED_OBJECT`)**: `batch` and `retirement-check` verify that every declared standalone Git mirror passes ref-graph traversal (`git rev-list --objects --glob=refs/*`) and that every declared commit and blob is reachable from at least one ref under `refs/*` (detached `HEAD` alone is not a durable ref). A broken ref graph fails with `MIRROR_NOT_TRAVERSABLE`; an object absent from the mirror fails with `PRESERVED_OBJECT_MISSING`; an object present only as an unreferenced/loose object fails with `UNREACHABLE_PRESERVED_OBJECT`. The CLI verifies read-only and never creates or invents refs or commits.
- **No silent hold supersession (`UNRESOLVED_PRESERVATION_HOLD`, `PRIOR_HOLDS_UNACKNOWLEDGED`)**: A receipt with `recommendation != READY_FOR_OWNER_REVIEW`, non-empty `issues`, a `MANIFEST.json` containing non-empty `blocking_findings` or `inventory_issues`, an incomplete multi-workspace batch (any root in `.run.json` missing its completion receipt), or an unresolved prior hold in `prior_holds` or `dependency-review/2` (`prior_holds`) cannot pass `retirement-check`. Resolution must be explicit, recorded in the receipt (`resolved_holds`), and hash-bound to an external resolution evidence file. When neither config nor `dependency-review/2` declares any `prior_holds`, `retirement-check` fails closed with `PRIOR_HOLDS_UNACKNOWLEDGED` unless `acknowledge_no_prior_holds` is explicitly set `true`; setting `acknowledge_no_prior_holds` never suppresses declared holds or their resolution requirements.
- **Durable recovery inputs and missing receipts (`MISSING_COMPLETION_RECEIPT`)**: Retain `.receipts/<workspace-id>.json`, `<workspace-id>/MANIFEST.json`, and any `ESSENTIAL.zip` / mirrors named in `batch` (`receipt`) and `retirement-check` (`recovery_inputs`). If `.receipts/` or `.receipts/<id>.json` is absent, `recover list|verify|restore` fails closed with `MISSING_COMPLETION_RECEIPT`. When only a pinned `MANIFEST.json` survives, `recover manifest-list|manifest-verify|manifest-restore` verifies and restores exact preserved bytes against recorded SHA-256 digests without fabricating a receipt (`receipt_present: false`).
- **Schema compatibility and migration**: New optional fields on `Workspace` (`repositories`, `prior_holds`, `hold_resolutions`, `acknowledge_no_prior_holds`), `Receipt` (`verified_repositories`, `resolved_holds`), `git::Commit` (`gitdir`), and `dependency-review/2` (`prior_holds`) default to empty/false and are omitted when unset so existing configs, receipts, and frozen benchmarks stay compatible. **Migration note:** a pre-candidate output store cannot be resumed for a workspace with Git coverage (or resolved holds) because completion receipts now bind `verified_repositories` and `resolved_holds` (`completed repository preservation reference changed`); preserve the prior output store and start a new reviewed run in a fresh empty output directory.

### Security boundary notes

- Git queries run with sanitized `GIT_*` environment variables, disabled protocols (`GIT_ALLOW_PROTOCOL=""`), no lazy fetches, no replace objects, and no optional locks.
- `.git` pointer files and `commondir` pointers never traverse symlinks/junctions, UNC/device paths, or paths outside the workspace root.
- External mirrors, object-store archives, prior held receipts, and hold-resolution evidence files must lie outside every retiring source and writable output directory, are read through bounded `files::` helpers, and never modify source or mirror state.

## Offline regression gate

`regression --corpus DIR` uses a local, read-only synthetic tree, not a provider config. Run the three directories under `fixtures/evidence/` separately. Require `critical` (6 cases, 8 workspace paths, 3 unique, 2 exact-copy controls) and `holdout` (4 cases, 5 paths, 2 unique, 1 exact-copy control) to exit 0. `negative` (5 cases, 8 paths, 2 unique, 2 exact-copy controls) must exit 1 **for the expected failures**: an omitted log, a false REDUNDANT, an unresolved pair without preservation and a correct REDUNDANT citing the wrong document. Exit 2 is invalid input or execution failure, never a successful negative control. The integration tests check these distinctions.

The offline corpus report also publishes `preservation_blockers` (empty array `[]` when clear) and fails the release gate (exit 1, `pass: false`) whenever an unmirrored repository (`UNCOVERED_VCS_REPOSITORY`), an unreachable/missing/non-traversable Git mirror object (`UNREACHABLE_PRESERVED_OBJECT`, `PRESERVED_OBJECT_MISSING`, `MIRROR_NOT_TRAVERSABLE`), or an unresolved prior hold (`UNRESOLVED_PRESERVATION_HOLD`) is present. Optional `evidence-corpus/1` keys `repositories`, `prior_holds`, `policy.*.kind = "git"`, and `cases.*.expected_git` support synthetic incident-regression fixtures while keeping existing corpora unchanged.

### Measurements and interpretation

All regression reports include `redundant`. A true positive is a REDUNDANT prediction on a REDUNDANT case; a false positive is REDUNDANT on RETAIN or UNKNOWN. A false negative is any gold REDUNDANT not predicted REDUNDANT. `precision` = TP / `predicted` (TP + FP); `recall` = TP / `expected` (TP + FN). Zero denominator means JSON `null` (undefined), **not** 1. `abstentions` counts explicit UNKNOWN labels, including correct ones; `abstention_rate` divides by all expected cases, not just surviving records. Missing corpus outputs are separate `missing_predictions`, never abstentions or dropped cases. A correct label with bad evidence still counts for label agreement but fails the gate.

- `inventory`: `omitted` / `expected` counts declared workspace paths without the expected inventory hash, including filtered and unhashed paths. Copies count separately here. `omitted_paths` names them.
- `unique_evidence`: `preserved` / `expected` counts gold RETAIN cases with an actual verified archive member at the declared path. The archive is built in memory and read back, not retained as a backup. UNKNOWN must also be preserved but is not in this denominator.
- `exact_copies`: `verified` / `expected` counts REDUNDANT controls with the right label, inventory duplicate links, batch origins and verified independent vault file at the expected reference with the source SHA-256. A local pair alone proves no preservation. A pinned documentary claim may be valid input to batch but is not exact-copy evidence here.

The corpus requires every case's expected label, complete inventory and origins, and the specified proof. No false REDUNDANT, omissions, unpreserved evidence or missed controls are allowed. All REDUNDANT cases in this schema are designated controls. This tests the offline planner, not semantic inference, package publication or retirement eligibility.

### Corpus layout and holdout policy

Each directory contains `corpus.json` (`schema`: `evidence-corpus/1`), `workspace/` and a sibling `vault/`. See [critical](fixtures/evidence/critical/corpus.json). Use LF bytes and slash-separated relative paths. Each tree is limited to 4,096 entries and 8 MiB total file bytes; the JSON is bounded separately at 8 MiB. Use plain files, no links, aliases or `.git`. The gate checks the complete file sets and hashes before inventory. Missing files, undeclared files, duplicate IDs, dangling references, unknown fields and malformed inputs fail validation rather than changing a denominator.

- `cases` is the oracle, keyed by first workspace path in lexical order. One case per distinct `sha256`, with `decision` and optional sorted `copies` paths. Include at least one RETAIN and one REDUNDANT. Each REDUNDANT must declare copies and an `expected_ref` naming an exact match in `references` (vault path to SHA-256). Other labels have no expected vault reference.
- `policy` has exactly the same case keys, but supplies only the candidate actions: `{"kind":"archive","adjudicate":true}` for exact retention, `false` for unadjudicated archival, `{"kind":"vault","reference":"run.txt"}` for a pinned representation claim, or `{"kind":"none"}` for no action. Normal batch bounds apply. The planner does not receive gold decisions or expected reference IDs.
- Freeze trees, policies and outcomes before evaluating changes. Develop against `critical` and negative controls, not `holdout`. Report the holdout separately; if a failure guides tuning, move that case to development and replace it with an independently labeled layout before the next evaluation. These public synthetic cases are regression controls, not a population estimate.

### Historical comparator

The frozen 28-label, 3-observation benchmark still requires every label match and every observation PRESENT. `--offline` intentionally abstains (exit 1). `--predictions` requires complete, duplicate-free case and blocker maps. `inventory` and `unique_evidence` are `null` here: no workspace was measured. `--live` retains the unchanged `frozen-classification/1` classifier artifact and digest binding. New `REGRESSION.json` files add `redundant`, `inventory` and `unique_evidence`. Replay accepts the complete prior shape or complete extended result after recomputation, reports the extended metrics and never upgrades an old file in place. Use the new binary for new receipts.

## Retained size

File allocation, not logical length or hypothetical free-space gain, is measured. Default aim is **strictly below 1%** of original allocation and below these indicative package ceilings. The lower end of each range is guidance, never a quota to fill.

| Original allocated | Indicative retained |
|---|---|
| 10–20 GiB | 10–20 MiB cap; larger inputs remain capped at 20 MiB |
| 3–10 GiB | 3–10 MiB cap, scaled |
| 1–3 GiB | up to 5 MiB |
| 200 MiB–1 GiB | up to 1 MiB |
| Individual/small review | at most 100 KiB, preferably 10 KiB or less when sufficient |
| Fully redundant | zero package, completion receipt only |

Allocation missing or a zero denominator produces a null percentage. Receipts report package and receipt allocation separately; shared batch metadata is separate again. Size exceptions request review, not discarding evidence or compressing a whole repository.
