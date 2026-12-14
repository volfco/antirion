# Notes — Antirion (workspace)

## State (2026-12-13)
- Local `main` == upstream/main + 27 commits after the adversarial review (`ADVERSARIAL-REVIEW.md`, HEAD `a73e508`). 25 review-fix commits + 2 reconciling/release commits; all pushed per user decision (2026-12-13).
- `ADVERSARIAL-REVIEW.md` remains untracked (user choice).
- Verified landed: all CRITICAL items C-01…C-07, the authN/authZ hardening batch, the egress/MCP/PG/SMTP hardening batch. Regression tests landed with them.
- Task order for the remaining findings: highest impact first (user decision, 2026-12-13).
- Batch 1 of adversarial-review residuals (2026-12-14, uncommitted on `e9b9991`): headroom panic, YAML depth/alias order, observability singleton, model-id and passthrough dot segments. See `decisions.md` 2026-12-14 entry. Tests: `antirion-providers`, `antirion-config`, `antirion-pipeline` pass.
- Batch 2 of adversarial-review residuals (2026-12-14, uncommitted on `7114a0b`): CSV formula prefix, run-before-applied change actions, `config:apply` gate on price import, loopback-only Host origin plus startup origin requirement, OIDC `email_verified`, SAML browser binding cookie, CLI DNS pinning. See `decisions.md` batch-2 entry; tests in `crates/antirion-admin`, `crates/antirion` and `change_request_action_retry.rs`.

## Task list (todo tool)
1. Reconcile process gaps (done: console drawer test+decisions commit, decisions.md entries 2026-12-13)
2. Money/limits lifecycle + settlement coverage ← current
3. Store durability + split-brain writes
4. Replay wedge + CDC cursor
5. Dialect checked arithmetic + missing-usage honesty
6. Router eligibility predicate
7. Guardrails + scrubbing
8. Config/startup + redaction footguns
9. Admin + console
10. Streaming/realtime/wasm/concurrency
11. Auth/egress/SSRF tails (OIDC email_verified, SSO throttle, CLI DNS-rebinding, /models import poisoning, SigV4, Debug redaction, raw URI passthrough)
12. High-value tests from x-tests gaps
13. Close out (docs, push per batch, independent review of the full delta)

## Open verification items
- `put_record_once`: R1 said two autocommit statements; R2 x-concurrency said single-job DELETE+INSERT. R2 note in review wins by method (code read), but not re-read yet — verify before fixing (`crates/antirion-runtime/src/once.rs:15` region).
- `x-admin-routes` tail unverified: authn-only `/status`, `/openapi.json`; `config:diff` redaction hinges on old-snapshot secret paths.
- `x-accounting`/`x-xcrash` tails corroborate settlement/ledger findings rather than new ones.

## User decisions (2026-12-13)
- Order: highest impact first. Commit and push per batch to upstream/main. Subagents for work and independent reviews. Process gaps included (decisions.md entries, notes.md, continue.md); review file itself stays untracked.

## Hypotheses vs verified
- Verified (code-read + tests): C-01…C-07, authN/authZ batch, egress/MCP/PG/SMTP batch, console cached-tokens view.
- Verified by absence of fix commit only: every other item in ADVERSARIAL-REVIEW.md is open.
- Not yet verified: `statement_timeout` 57014 classification site (`crates/antirion-store/src/lib.rs:89`), object ownership key (`objects.rs`), spool/erasure paths, change-control DELETE default-tenant path, idempotency replay paths, CLI login DNS-rebinding (`crates/antirion/src/login.rs`).
- Batch 3 of adversarial-review residuals (2026-12-14, uncommitted on `0f46173`): price scaling-overflow load rejection (incl. merged prices), status-aware USD charging (no zero charge for consumed priced work; deferred bound always present), serving-attempt usage credit at reask/tool-loop sites, `fail_closed` as the one unspecified store-outage default (schema + tests updated). See `decisions.md` batch-3 entry. Tests: `antirion-limits` (152), `antirion-pipeline` (139), `settlement_overflow` + `request_accounting` pass.
- Batch 4 of adversarial-review residuals (2026-12-14, uncommitted on `24c9770`): guardrail normalization (format-strip + NFKC in `spans_in`, spans mapped to the original), secrets decode-then-scan (bounded base64/hex, `_B64`/`_HEX` labels, token length counted in `window_len`), unextracted fields (Anthropic document/thinking, Gemini code parts, Converse input reasoning), window holdback measured in normalized code points (plain split-pattern leak: none; format-padded leak: found and fixed), `json_schema` missing-request-schema fail-closed (`Err` -> failing `Error`, no configured-schema fallback), Chat stream reasoning de-duplication (duplicate Think found and fixed, either-or). See `decisions.md` batch-4 entry. Tests: `antirion-guardrails`, `antirion-dialects`, `antirion-mcp` (see batch report for counts and any pre-existing failures).
- Batch 5 of adversarial-review residuals (2026-12-14, uncommitted on `d95feb9`): idempotency fencing token with conditional done/release writes (`swap_record_expiry`/`delete_record_if_body` in `antirion-store`) plus a replay authorization fingerprint; read-only principals never allow `logs:read_content`; email uniqueness at generic users CRUD and SSO provision (409 `already_exists`); `cache_flush_all` needs `cache:admin`; malformed `change_control` rules govern fail-closed; console shell-quoting of the CLI organization, `safeHref` allowlist for stored runbook/card/trace URLs, token scrubbing after consumption. Item 28 (change-request DELETE) verified obsolete, no code change. See `decisions.md` batch-5 entry. Tests: `antirion-admin` (102), `antirion-identity` (68), `antirion-store` (54), new `user_email_uniqueness` integration test, console targeted suites (42 + 115) and typecheck pass. Pre-existing failure, unchanged at HEAD: `admin_stack` (`POST /alerts/webhooks/hook:rotate_secret` 404). Residuals found while auditing: SCIM user create/replace/patch and the own-account email change (`me.rs`) also write user emails without the uniqueness rule — not widened in this batch.
- Batch 6 of adversarial-review residuals (2026-12-14, uncommitted on `0374044`): item 29 closed in the schema not the validator (flip broke 11/91 tests; probe showed only `scorer` was open — now `additionalProperties: false` plus a levels test); SSO public entry points throttled per client peer (OIDC login/callback, SAML login/ACS; per-node map documented as accepted limit); picker `credential_shaped` widened (`key`/`apikey` segments, `passwd`/`passphrase`); `TrustClass::Credential` boundary documented and table-tested, no rule change. Items 30/31 verified no-change (startup-secret error already names pointer+guidance; every writer is on the task tracker). See `decisions.md` batch-6 entry.
