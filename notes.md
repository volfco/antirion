# Notes — Antirion (workspace)

## State (2026-12-14)
- Local `main` == upstream/main + 27 commits after the adversarial review (`ADVERSARIAL-REVIEW.md`, HEAD `a73e508`), per user decision 2026-12-13. `ADVERSARIAL-REVIEW.md` remains untracked (user choice).
- Adversarial-review residual batches 1–6 are committed: `7114a0b` (headroom/YAML/singleton/traversal), `0f46173` (exports, change actions, SSO origins, CLI DNS pinning), `24c9770` (price scaling overflow, status-aware charging, usage credit, `fail_closed` default), `d95feb9` (guardrail normalization, decode-then-scan secrets, unextracted fields, window holdback, fail-closed request schema), `0374044` (idempotency fencing + replay authorization fingerprint, read-only content gate, one-human-per-email, fail-closed governance, console sinks), `ae262ae` (last open schema node closed; SSO entry-point throttle; picker denylist widened; `TrustClass::Credential` boundary documented and table-tested).
- Batch 7 committed (`9b4667e`): pricing-import prune of unlisted models; test gaps closed (cache tenant isolation, reservation crash/replay, OIDC success+tamper, egress connect/resolve/redirect); `admin_stack` red fixed at its root cause in `merge_apply` (see below). Valve/PG gated tests unchanged (report-only).
- Independent review over batches 1–7 done: no P0; two P1 fixes and P2 tradeoffs landed in the close-out commit (see decisions.md 2026-12-14 review entry).
- Verified landed overall: all CRITICAL items C-01…C-07, the authN/authZ hardening batch, the egress/MCP/PG/SMTP hardening batch, and residual batches 1–6. Regression tests landed with each batch.

## Task list (todo tool)
1. Reconcile process gaps (done)
2. Money/limits lifecycle + settlement coverage (done in batches 3 and earlier rounds)
3. Store durability + split-brain writes (done in earlier rounds; `put_record_once` closed, see Open verification)
4. Replay wedge + CDC cursor (done)
5. Dialect checked arithmetic + missing-usage honesty (done)
6. Router eligibility predicate (done)
7. Guardrails + scrubbing (done, batches 4 and earlier)
8. Config/startup + redaction footguns (done, batch 6 item 29/30 dispositions)
9. Admin + console (done, batch 5; batch 7 fixed the `merge_apply` drop behind the `admin_stack` red)
10. Streaming/realtime/wasm/concurrency (done)
11. Auth/egress/SSRF tails (done: OIDC `email_verified`, SSO throttle, CLI DNS pinning, SigV4, Debug redaction; raw-URI passthrough guarded in batch 1)
12. High-value tests from x-tests gaps (done in batch 7 at feasible levels; Valkey/PG differential proptests remain env-gated by design)
13. Close out (done: independent review over batches 1–7, P1/P2 fixes, docs current; push pending user decision)

## Open verification items
- `put_record_once` (R1 vs R2 conflict): **cleared**. Code read showed two autocommit statements but the delete only expires stale rows, so the replay claim was not reopenable; the realtime batch then made both dialects a single statement/transaction anyway.
- `x-admin-routes` tail: **cleared** by verification (batch "Admin/console verification closed"): `config:diff` carries only redacted before/after values; `/status` and `/openapi.json` need no scope mutation; no exposure confirmed.
- `x-accounting`/`x-xcrash` tails: corroborate settlement/ledger findings already fixed; no separate open action. Carried as corroboration only.

## Carried residuals (not open findings)
- Review-accepted tradeoffs: no-config non-loopback nodes build `localhost` links (config-file deploys without `public_origin` refuse to start); picker drops `key`-segment headers (loses exotic routing matches, falls back); explicit window-mode secrets defs need `holdback_chars` ≥ 8192 (load error says so); throttle counts stay per-node (documented at `ConsoleState::throttle`).
- SCIM/`me.rs` email-uniqueness bypass from batch 5's first pass: **closed** in the same commit (`0374044` follow-up edits) — `email_taken` is shared by resources, `me.rs` and `scim/users.rs`.
- Fireworks inference `/models` live response shape unverified (`todo.md`).
- `docs/admin-workspace` alignment for the Admin visibility flag (duplicate tier template node `Member`) from the router batch.
- SSO entry-point throttle counts are per-node (`throttle_client` is synchronous); accepted limit, documented at `ConsoleState::throttle`.

## User decisions (2026-12-13)
- Order: highest impact first. Commit and push per batch to upstream/main. Subagents for work and independent reviews. Process gaps included (decisions.md entries, notes.md, continue.md); review file itself stays untracked.

## Hypotheses vs verified
- Verified (code-read + tests): C-01…C-07, authN/authZ batch, egress/MCP/PG/SMTP batch, console cached-tokens view, residual batches 1–6, batch 7 (below).
- Item disposition summary (residual items 1–34, by batch): batch 1 — headroom panic, YAML depth/alias, observability singleton nesting, model-id and passthrough dot segments (fixed). Batch 2 — CSV formula prefix, change actions run-before-mark, pricing-import `config:apply` gate, loopback-only Host origin + startup origin requirement, OIDC `email_verified`, SAML browser binding cookie, CLI DNS pinning (fixed). Batch 3 — price scaling overflow at load, status-aware USD charging, serving-attempt usage credit, `fail_closed` unspecified-outage default (fixed). Batch 4 — guardrail normalization and encoded-secret scan, unextracted fields, normalized window holdback, `json_schema` missing-schema fail-closed, Chat stream reasoning de-duplication (fixed). Batch 5 — idempotency fencing, read-only `logs:read_content` refusal, email uniqueness (generic CRUD + SSO provision), `cache_flush_all` permission name, malformed `change_control` fail-closed, console quoting/`safeHref`/token scrubbing (fixed); item 28 (change-request DELETE scope) verified obsolete, no code change. Batch 6 — item 29 closed in the schema (`scorer` `additionalProperties: false`) not the validator; items 30/31 verified no-change; SSO public entry points throttled; picker `credential_shaped` widened; item 34 `TrustClass::Credential` boundary documented + table-tested, no rule change. Batch 7 — pricing prune (fixed); test gaps B1–B4 (added, see below); B5 gated proptests (no change, gating reported); `admin_stack` red (fixed at root cause, below). No residual item remains open except the carried residuals above.
- Batch 7 (2026-12-14, uncommitted on `ae262ae`): `pricing_import::plan` now prunes importer-recorded `pricing.models` entries for models a provider no longer lists, only while the entry still equals the recorded canon (operator edits win; a hand-deleted entry's record stays, so relisting does not resurrect it); `refresh` applies whenever a listing succeeded, priced or not. Tests: `a_recorded_entry_for_an_unlisted_model_is_pruned`, `an_operator_edited_entry_is_never_pruned`. Test gaps: B1 cache tenant isolation at key derivation + memory store (`tenant_scope_separates_keys`, `an_entry_is_no_hit_under_another_tenants_key`); B2 reservation crash replay — `Flaky` applies `admit_attempt` then returns `TimedOut`, engine retry replays Held, hold counted once (`an_attempt_applied_before_a_timeout_replays_held_on_retry`); B3 OIDC success/tamper against a signing Ed25519 mock IdP added to `sso_failures.rs` (valid token → session + provisioned user; attacker-signed token → 401, no session; new dev-dependency `aws-lc-rs`, already in the workspace lockfile graph); B4 egress — pinned loopback connect + peer check and metadata refusal in `connect.rs`, literal-host resolve in `resolve.rs`, redirect-to-metadata returned-not-followed at the client in `lib.rs` (the connector denial is the follow-path predicate, unit-tested). B5: Valkey tests early-return unless `ANTIRION_TEST_VALKEY_URL`/`_CLUSTER_URL` is set; PG tests skip unless `ANTIRION_TEST_POSTGRES_URL` (and `_TLS_URL`) is set; no proptests exist in either crate — unchanged by design. `admin_stack` root cause: `merge_apply` lifted `observability.alerts` out of singleton settings (batch 1 made `alerts` a nested key of the `observability` singleton), found no len-2 collection `[observability, alerts]`, and dropped the subtree — so `snap.alerts` was empty and `hook:rotate_secret` 404ed. Fix in `changes.rs`: nested subtrees with no len-2 collection stay in the settings and are restored after `set_singleton`; regression test `an_apply_keeps_nested_subtrees_no_len2_collection_owns`. `admin_stack` passes (1 test, all 9 operations).
- Not yet verified: `statement_timeout` 57014 site was resolved in the store-facts batch (not an outage); object ownership key resolved by the scoped `project` parameter + test. Remaining unverified tails are the carried residuals above.
