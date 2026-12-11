# Providers

Decision, generation, and optional analysis routes are independently configured. No stage discovers models, follows redirects, uses environment proxies, or silently falls back. The implementation itself does not authorize any live provider calls.

| Stage / backend | Endpoint / request | Authentication and policy |
|---|---|---|
| Decision `openrouter` | `POST https://openrouter.ai/api/alpha/decisions`, default `perplexity/pplx-decider-v1.3:free`. Single model, bounded text state, typed `choice` questions keyed by case ID. | `OPENROUTER_API_KEY`. `provider.data_collection=deny`, `allow_fallbacks=false` and a zero prompt/completion/request/image price filter. No generation reasoning control for typed decisions. |
| Decision `subq` | Configuration retained for `subq-snap-1.3` (the code default; `decision.model` overrides it) at `POST https://api.subq.ai/v1/systemone`. | `SUBQ_API_KEY`. Requires an explicit positive `decision.max_call_microusd` and batch `limits.max_spend_microusd`. Official retention: inputs/outputs deleted within 60 days, or not stored under organization ZDR; no per-request retention control. Billing is input tokens only; check SubQ's current rate for the selected model. |
| Decision `compatible` | `POST {base_url}/chat/completions` with a strict JSON-object chat contract; the reply must carry exactly one answer per requested ID with `type: choice` and an allowed `choice`. | Same transport rules as generation `compatible`: literal loopback needs no ceiling or key, a key over plaintext loopback needs `acknowledge_plaintext_loopback_key: true`, and HTTPS remote endpoints need an explicit positive `max_call_microusd`. Optional `max_output_tokens`, `temperature` (0–2) and `reasoning_effort`. Answers pass the same typed parser as the Decisions backends; malformed, extra or duplicate answers fail closed. |
| Generation `openrouter` | `POST https://openrouter.ai/api/v1/chat/completions`, default `nvidia/nemotron-3.5-lightning:free`. Non-streaming JSON, capped output. | `OPENROUTER_API_KEY`. `data_collection=deny` and `allow_fallbacks=false` are always sent. A zero ceiling requires a `:free` model and zero price filter; a positive `generation.max_call_microusd` admits a paid model and sets the matching price ceiling. `reasoning.enabled=false` with `exclude=true` by default; only when required, explicitly set `minimum_reasoning:true` to request the minimum and exclude reasoning. |
| Generation `compatible` | `POST {base_url}/chat/completions`, exact explicitly configured model. The service must return non-streaming JSON content with `finish_reason: stop`. | Literal loopback may run with no ceiling and no key; a key over plaintext loopback is admitted only with `acknowledge_plaintext_loopback_key: true`. HTTPS remote endpoints require an explicit positive `max_call_microusd` and optional `key_env`. Plaintext HTTP is admitted only for literal loopback. Hosted compatible routes need operator-verified retention terms. |

For a keyless local generator use `"generation":{"backend":"compatible","base_url":"http://127.0.0.1:8000/v1","model":"model-id"}`. Use only a trusted local service that performs inference locally, not a proxy to a billable service. No fallback is attempted.

`decision.legacy_contract` (OpenRouter only, default `false`) selects the legacy typed Decisions request/response shape and omits the Decisions-specific provider preferences. Keep it unset unless a legacy endpoint requires it.

## Long-context (XL) analysis on SubQ Savant

`analysis.generation` is an ordinary generation route; `examples/savant-analysis.json` is a complete single-provider configuration for the verified route:

```json
"analysis": {
  "generation": {"backend": "compatible", "base_url": "https://api.subq.ai/v1", "model": "subq-savant-1.4", "key_env": "SUBQ_API_KEY", "max_call_microusd": 200000, "reasoning_effort": "low"},
  "max_output_tokens": 32768,
  "timeout_seconds": 600
}
```

The HTTPS compatible-route rules above apply (explicit positive per-call ceiling and batch spend fence). Documents listed in `analysis_include` are sent whole, so both the path and content gates run before dispatch; SubQ's published retention terms apply to this endpoint. Check SubQ's current model catalog and pricing for the exact model ID. The analysis is advisory: it never feeds the retirement gate, and a cited hypothesis is not proof.

Compatible route `max_output_tokens`, when set, is validated in `1..=4,000,000`; `reasoning_effort` is an optional 1–32 character ASCII identifier (`[A-Za-z0-9_-]`) sent unchanged. Endpoint support and model token limits remain provider-specific. Advisory [analysis](CONFIG.md#optional-cohort-analysis) uses `analysis.max_output_tokens`, not the nested route's generation budget. OpenRouter analysis sends the route's data-collection, no-fallback, and price preferences; it does not use the ordinary generation reasoning controls or output schema. Compatible analysis sends the configured `reasoning_effort` if present.

Decision and ordinary generation HTTP response bodies remain capped at 256 KiB. Analysis HTTP 200 bodies, including the envelope and any returned reasoning text, are capped at `min(8 MiB, 256 KiB + 16 × analysis.max_output_tokens bytes)`. This is a bounded reader allowance, not a conversion from tokens to bytes or a promised response capacity. An unreadable or oversized body fails closed without exposing raw provider text; malformed JSON is diagnosed separately. The call remains journaled even when usage could not be read.

Paid routes are admitted only with an explicit per-call ceiling no larger than the batch ceiling. Before each attempt the journal reserves its ceiling; a new attempt is rejected if the sum of reserved ceilings or the cumulative reported charge would exceed `max_spend_microusd`. A provider-reported charge above the route ceiling fences the batch. Unknown cost is `null` with `UNKNOWN`, never imputed zero: the reservation bounds local dispatch but is not a provider-side billing guarantee. This is local budget enforcement, not an independently imposed provider limit. Review account settings and current terms before using a real paid endpoint.

The decision endpoint (SubQ Snap when configured) is the only source of `RETAIN`, `REDUNDANT`, and `UNKNOWN` classifications. The generation endpoint receives sanitized evidence, allowed reference IDs, and the authoritative case labels as read-only context to justify the actual classifications. It must not return label fields. Its response has `records` with exactly `id`, `note`, `sources`, and optional `groups` with exactly `cases`, `finding`. Rust matches each record to its authoritative ID and copies the label. Missing, extra or duplicate IDs, foreign references, unknown fields (including decision-like fields), duplicate JSON keys, malformed or truncated replies fail closed. Notes and findings are bounded single-line text. A standalone label word in the text, matched ASCII-case-insensitively with Unicode alphanumeric characters and `_` treated as word characters, must agree with the authoritative label. Groups must be disjoint and contain only `RETAIN` cases. A model rationale alone cannot authorize omission; the token check is not a general semantic verifier. The frozen benchmark tests historical/operational observations separately from retirement readiness.

Audit controls are not universal retention guarantees. Review account settings and current terms before using a real endpoint. Only send sanitized, explicitly reviewed facts. Both configured authentication values are excluded from decoded outbound fields before serialization and dispatch, not just from the body sent to their own stage. Keep response-body errors, raw prompts and credentials out of logs.

Groups are optional proposals. Rust filters each proposal independently, keeps all validated individual records, and reports incomplete consolidation with stable reason codes and known affected case IDs only. Invalid proposal content is not retained. A malformed response envelope or invalid individual record still fails closed.

Protocol references: [OpenRouter Decisions](https://openrouter.ai/docs/api/api-reference/alphadecisions/submit-a-decisions-request), [OpenRouter routing preferences](https://openrouter.ai/docs/guides/routing/provider-selection), [SubQ Decisions API](https://docs.subq.ai/endpoints/decisions-api/), [SubQ data retention](https://docs.subq.ai/using-the-api/data-retention/).
