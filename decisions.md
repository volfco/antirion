# Decision log

## 2026 — Playground attachments: inline base64, per chat turn

- **Scope (minor)**: Console playground sends files (images, PDF/text documents, WAV/MP3 audio) attached to a chat turn, on the Chat Completions, Messages and Responses endpoints.
- **Choices considered**: (a) inline base64 in the request body, like the speech/transcription tabs; (b) upload via the gateway's `/v1/files` and send file ids; (c) no size limits beyond the admin API's body cap.
- **Decision**: (a), with per-turn attachments kept in the composer and sent inline; per-file and per-request byte limits that default to 5 MiB / 10 MiB and are configurable at console build time (`NEXT_PUBLIC_PLAYGROUND_MAX_ATTACHMENT_BYTES`, `NEXT_PUBLIC_PLAYGROUND_MAX_ATTACHMENT_TOTAL_BYTES`); audio offered only on Chat Completions (Messages and Responses have no audio part in this gateway's dialects); anything the form cannot represent losslessly (remote URLs, foreign file ids, attachments on other endpoints) keeps the request in JSON mode, exactly as before.
- **Reasoning**: (a) needs no new endpoint, no lifecycle management of uploaded files, and works uniformly across the three chat dialects the gateway already translates (`image_url`/`file`/`input_audio`, Anthropic `image`/`document`, Responses `input_image`/`input_file`). The gateway's Files API is provider-dependent for chat use and would double the state to reason about. (b) remains the right shape if attachments need to be shared or reused; (c) was rejected because the admin API body cap (`admin.api.max_document`, 10 MiB default) and the request-log content cap (1 MiB) would turn oversized attaches into confusing server rejections or silent truncation. Logs store attachments inline and are truncated at the stored-body cap, as with any large body.

## 2026-12-10 — Upstream model prices: imported into `pricing.models`, on a cron schedule

- **Scope (major)**: `feat-playground-attachments` fast-forwarded into `main` (local only, no push); then, on `main`, automatic import of the prices providers return with their model lists (`/api/v1/models` and siblings), with scheduled refresh.
- **Choices considered**: storage/precedence — (a) ephemeral in-memory layer like `catalog.remote` (rejected by operator: must survive restart and be visible/editable); (b) persist per-deployment `price` (rejected: clobbers manual deployment prices, misses models without deployments); (c) persist into `pricing.models["<provider_type>/<model>"]` (chosen). Schedule — duration interval like `catalog.remote.refresh` vs five-field cron (chosen: cron, reusing `antirion-config`'s parser; default `0 3 * * *` when enabled without one). Parsers — OpenAI-family only vs every listing type (chosen: every listing, but only documented field shapes: `pricing.prompt/completion` per-token ×10⁶, `pricing.input/output` and `*_tokens` per-1M; field names decide the unit, unknown shapes price nothing).
- **Decision**: `pricing.upstream_import {enabled (default off), schedule, models}` in `antirion-limits` settings + config schema. `antirion-runtime::pricing_import` refreshes at startup, on schedule matches, and opportunistically on provider list/test, writing `pricing.models` as one system-audited mutation; imported prices sit below `deployments.<d>.price` and above the catalog. Provenance: each written price's canonical JSON is recorded under `pricing.upstream_import.models`; the importer updates a key only while it still holds its recorded value, so hand-set/hand-edited entries are never overwritten and deleting an imported entry opts that model out (until its record is removed); token rates over $100k/1M (a field read with the wrong unit) are refused. Failures keep last-good prices and retry after 15 min. Admin model views show the provider price with `price_source: upstream`.
- **Reasoning**: (c) is the only store that already prices calls with the wanted precedence and survives restarts without a new table; the provenance record makes overwriting safe without a side database. Known limits: keys are per provider *type*, so two same-type providers pricing one model differently share a key (earliest provider name wins per refresh; per-instance prices belong in `deployments.<d>.price`); prices of models a provider stops listing stay until removed by hand; the console has a Prices toggle + schedule field for it (merge-patch saves preserve the block).

## 2026-12-11 — Chat answers always carry their cost and cached-token count

- **Scope (minor)**: Chat Completions, Messages and Responses answers (complete and streamed) return the call's price in `usage.cost`/`cost_details` whenever the call is priced, plus the provider-reported cached-token count in the dialect's native usage field.
- **Choices considered**: (a) keep everything behind `pricing.report_in_body` (rejected by operator for chat: the ability existed but was off by default and undiscoverable); (b) always on for the three chat dialects, `report_in_body` still governing legacy Completions/Embeddings (chosen); (c) always on everywhere and deprecate the setting (rejected: embeddings/completions clients did not ask for body mutation).
- **Decision**: `account/inbody.rs` reports when the endpoint is a chat dialect regardless of the setting; the streaming gate in `streamed.rs` mirrors it by endpoint dialect (the costed relay is unchanged). Cached counts: both usage normalizers (dialects decode and `antirion-limits`) now also read DeepSeek's `prompt_cache_hit_tokens`, a bare `cached_tokens`, and `cache_read_input_tokens` on OpenAI-shaped usage as cache-read tokens, behind the documented nested fields.
- **Reasoning**: (b) puts price+cached where chat clients already look (native usage fields, synthesized in translation, passthrough-preserved same-dialect) without changing non-chat contracts. Recognizing the extra fields also fixes accounting for those providers: cache hits were previously billed as plain input tokens. Known limit: a same-dialect passthrough answer with no `usage` object at all still gets no cost (nowhere to put it), and streaming coverage is unit-tested at the relay/gate, not end-to-end against a streaming mock. Two inherited exceptions, both pre-existing under `report_in_body`: a stream synthesized from a complete upstream JSON reply sends its initial Chat frames before settlement, so that usage carries no cost; and cache hits replay the stored answer — non-streaming hits carry no cost, streamed hits carry the original call's cost while the hit is charged 0. A legacy Completions request served as Chat (`completions_as_chat`) follows the setting in both paths, never the always-on widening.

## 2026-12-12 — Reasoning-off is sent or reported; cache aliases fill the native field on passthrough answers

- **Scope (minor)**: Translated cells (reasoning controls) and same-dialect chat answers (complete and streamed) whose provider reports cache hits under a vendor field name.
- **Choices considered**: (a) only document that operators must declare `reasoning_efforts` including "none" (rejected: the bundled defaults made every deployment drop an explicit off with no warning, and providers that default to reasoning on — DeepSeek, xAI, gpt-5 — all accept "none"); (b) always emit "none" regardless of the declared list (rejected: a hand-declared list is the operator's statement of what the provider accepts, e.g. a model that rejects "none" must not start failing); (c) add "none" to the type-default effort lists, and report an off that still cannot be sent as `dropped` in every encoder (chosen; strict translation then refuses it instead of silently reasoning). Profile budgets (`thinking` omitted = off for `budget`-control Anthropic targets) unchanged: omission is exact there.
- **Decision**: `reasoning_efforts` defaults to `["none", "low", "medium", "high"]` (`antirion-providers` caps + `Target::defaults`); `xlate/encode/reason.rs` and Converse encoding warn `dropped` for an explicit off they cannot express. `account/inbody::fill_cached` (also used by the streamed cost relay) writes the alias count into the dialect-native cached-token field when the provider reported no native count, on complete and streamed same-dialect answers, priced or not.
- **Reasoning**: An agent report showed reasoning staying on for `none` and for provider-specific off switches, with cache-read at 0 every turn: probes confirmed every off path encoded to nothing with no warning under default targets, and passthrough answers kept DeepSeek-style `prompt_cache_hit_tokens` out of the standard `prompt_tokens_details.cached_tokens` clients read (accounting already read the alias since `d8183cc`). Known limits: deployments that declare their own effort list without "none" still cannot turn reasoning off (now reported, and refused under `on_lossy: reject`); `reasoning_control` still defaults to `none` for non-OpenAI-family types, so Anthropic/Gemini reasoning controls need the capability declared per deployment/catalog as before; unknown provider-specific fields still follow `translation.forward_unknown_fields` (default off, warned as `unknown=`).

## 2026-12-12 — Request view: cached input tokens show their share of input

- **Scope (minor)**: Console request drawer (`log-drawer.tsx`) Usage section.
- **Choices considered**: (a) bare percentage only; (b) `value · pct of input` (chosen); (c) separate fact row.
- **Decision**: Cached input tokens render as `50 · 25% of input` via `formatPercent(input_cache_read / input, 1)`; shown only when `input` is non-null/non-zero.
- **Reasoning**: `input_cache_read` is a subset of `input` (`crates/antirion-limits/src/usage.rs`), and the model usage view already phrases the same ratio as "prompt cache X% of input". Reusing `formatPercent` keeps rounding consistent; no new fact row keeps the drawer compact.

## 2026-12-13 — Guardrail divert re-checks model allow-list and lifecycle

- **Scope (major)** (`7356b27`, `crates/antirion-pipeline/src/infer/mod.rs`)
- **Choices considered**: (a) leave divert target unchecked (rejected: a key restricted to model A could be diverted to unallowed model B); (b) re-run `model_allowed` and lifecycle for the divert target (chosen).
- **Decision**: Divert branch re-checks the target against the key's levels and model lifecycle; fail closed.
- **Reasoning**: The review found admission ran before the divert replaced the target. Regression test `guardrail_divert` proves an unallowed target is refused.

## 2026-12-13 — config:apply is gated on the derived source, not a query parameter

- **Scope (major)** (`5dd7e78`, `crates/antirion-admin/src/{document,applylock}.rs`)
- **Choices considered**: (a) trust `?source=` (rejected: any `config:apply` holder could claim `source=console` and skip dual control); (b) derive the source server-side from the route/principal and gate on it (chosen).
- **Decision**: Governance gate fires on the server-derived source only.
- **Reasoning**: The bypass was caller-chosen input used as a privilege decision. Test `change_control_apply` covers it.

## 2026-12-13 — Generic users CRUD runs the role-binding grant rules

- **Scope (major)** (`160b0ab`, `crates/antirion-admin/src/resources.rs`)
- **Choices considered**: (a) strip `role_bindings` from generic user specs (rejected: breaks first-class field writers); (b) run the same `may_grant`/`bindable_at`/own-binding checks as `role_bindings.rs` (chosen).
- **Decision**: Shared grant validation for embedded bindings on the generic path.
- **Reasoning**: The dedicated handlers enforced grant rules; the generic CRUD did not, so `users:update` could self-grant a higher role. Test `users_bindings_guard` covers it.

## 2026-12-13 — Own-account mutations require a non-read-only principal and permission

- **Scope (major)** (`279053a`, `crates/antirion-admin/src/{me,mfa.rs}`)
- **Choices considered**: (a) keep identity+human-only `own_user()` (rejected: read-only personal tokens could mint tokens, change password, delete factors); (b) gate each mutating handler on `!read_only` and an explicit permission (chosen).
- **Decision**: `own_user`/`personal()` paths check `read_only` as well.
- **Reasoning**: Read APIs may be exposed to automation; write scope must stay minimal. Test `read_only_token_writes` covers it.

## 2026-12-13 — Client-forged operator marks are stripped at stage entry

- **Scope (minor)** (`dac1e84`, `crates/antirion-guardrails/src/runner/mod.rs`)
- **Choices considered**: (a) strip at ingress only (rejected: covers input but not provider-supplied marks at output); (b) strip marks when a guardrail stage starts, both input and output (chosen).
- **Decision**: `run_stage` strips marks on entry; transforms re-insert during the stage. Tests in `runner/mod.rs` cover forged-mark blocking and transform-inserted marks.
- **Reasoning**: The mark was a body-JSON handshake; forging it exempted segments from input guardrails.

## 2026-12-13 — Ledger amounts are validated at write; PG sums never read as zero

- **Scope (major)** (`b8a80fc`, `crates/antirion-store/src/{ledger,pg/ops,pg/schema}.rs`)
- **Choices considered**: (a) cast `(b->>'amount')::numeric` inline and keep `unwrap_or(0)` on read (rejected: one bad line aborted batches, decimal sums silently read as 0); (b) validate at write and compare as numeric end-to-end (chosen).
- **Decision**: Write refuses non-integer amounts with the offending line; read parses strictly.
- **Reasoning**: Money paths must fail closed; a zeroed sum hides unspent budget.

## 2026-12-13 — Settlement money failures charge the reservation, never $0

- **Scope (major)** (`1ef7a84`, `crates/antirion-limits/src/{cost,price}.rs`, `crates/antirion-pipeline/src/account/*`)
- **Choices considered**: (a) keep `Err → $0` and `Dec::ZERO` for missing rates with `Exact` status (rejected: unpriced or overflowing usage was billed as exact-zero); (b) missing rate = Approximate, overflow = reservation charge (marked estimated), tier threshold required (chosen).
- **Decision**: Three fail-open variants closed. Tests: missing-rate unit tests, tier-threshold rejection, end-to-end settlement with a lying upstream.
- **Reasoning**: Admission bounds were fail-closed; settlement was fail-open. Parity restores the invariant that no realizable charge exceeds the reservation.

## 2026-12-13 — AuthN/AuthZ hardening batch

- **Scope (major)** (`ee80740`, `7c7c836`, `bdefe05`, `1e95410`, `4ddcca9`, `e9e4e35`, `4cb62d7`, `d88443b`, `6821a72`, `1ca7928`, `17e5346`)
- **Decision**: JWT mappings without claims are rejected; alg whitelist always applies; float time claims that saturate are malformed; outage grace covers only snapshot kids; external-authz cache keys the whole subject; malformed `expires_at` is a config error; bootstrap tokens need ≥32 characters; wrong second factors lock the account with CAS-safe counters; the throttle map is bounded under key rotation; production peppers need 32 bytes; capability flags fail closed; the picker never receives credential headers.
- **Reasoning**: Empty-claims catch-all mappings, never-verified kids passing during outages, and cache keys ignoring subject inputs all authenticated the wrong identity or decision; the rest harden the same trust boundaries. Tests in `mfa_lockout.rs` and `settlement_overflow.rs`-adjacent suites; JWT/Pepper/caps unit tests.

## 2026-12-13 — Egress, MCP, PG TLS and SMTP hardening batch

- **Scope (major)** (`d3d0c24`, `a79351f`, `18fb88f`, `6d96e6f`, `9d85fcb`, `1ba23a6`, `121c3bb`)
- **Decision**: Credential-class URLs reach metadata addrs via always-denied rules; MCP SSE events must stay on the server's origin; `token_url` is https-only off loopback with `expires_in` clamped; OpenAPI request URLs cannot change origin or traverse; registry realms must be https off loopback; PostgreSQL verifies certificates by default; SMTP refuses AUTH over plaintext off resolved loopback.
- **Reasoning**: These were credential-bearing requests that could be steered to metadata endpoints or internal hosts, or intercepted by MITM; each fix keeps the request inside operator-declared trust boundaries.

## 2026-12-13 — Money and limits: bounds, degradations and shadow charging reworked

- **Scope (major)** (`crates/antirion-limits/src/{cost,estimate,plan,engine,degraded,shadow}.rs`)
- **Choices considered** (per finding): worst_case — max-rate single ceil vs per-class ceil vs tier-aware elementwise max with nUSD-per-class cushions (chosen: max across ALL tiers for each class, `n` nonzero classes cushioning nUSD; bound ≥ any split's realizable charge without multiplicative over-reservation); `degrade()` — mutations before error vs two-phase (chosen two-phase: compute into locals, mutate the reservation only when the attempt is admitted); `admit_attempt()` timeout — fall straight to degrade vs one retry mirroring `open_with_attempt` (chosen retry once within the request deadline); local-share budgets — trust stale synced remainder vs cap at quota/node_count (chosen cap: `min(synced, quota/m)` reads fresh-or-conservative); shadow charges — fixed `Rule::Budget` vs the budget's own counting rule (chosen `BudgetDecl::rule(quota, now)` — rolling budgets charge rolling counters); end_user — `Some` values containing `/` break project scoping (chosen: `/` is refused everywhere; digit-wrapping IDs hash to `sha256:<hex>`); concurrency admission — 1 slot vs `hedge` slots (chosen hedge: a hedged request keeps hedge attempts outstanding).
- **Decision**: All six findings fixed; tests updated to the tightened semantics (x-test micro-dollar cushion is part of `usd_rho` now).
- **Reasoning**: The review required admission bounds ≥ any realizable charge and refused attempts not to be charged; the prior tests assumed the old family of loose bounds.

## 2026-12-13 — Settlement coverage: fan-out siblings, auxiliary guardrail Model calls, batch order

- **Scope (major)** (`crates/antirion-pipeline/src/{fanout,internal,guardsvc,external,guard,batches}.rs`)
- **Choices considered**: fan-out partial-failure paths — record usage via `pending_error_usage` on failure (chosen: charge cumulative sibling usage through `failed_partial` on every partial-failure return); off-request Model calls of guardrails (moderation, judge, embed/chat classifier) — settle as auxiliary ledger lines with purpose `guardrail` (chosen: ledger lines 700+ per request, off the request path, carrying `ShadowFacts`; used existing `charge_line` machinery with `Purpose::Guardrail`); batch — persist `settled=true` before vs after usage extraction (chosen after: a failed output fetch leaves the batch unsettled so it is retried; the single-winner swap still arbitrates exactly-once between concurrent pollers).
- **Decision**: All three findings fixed. The full guardrail classifier call now writes an auxiliary line (test `request_accounting` shows `cache_embedding` purposes).
- **Reasoning**: Every attempt that generated tokens must settle, and a crash must not permanently lose batch usage.

## 2026-12-13 — Integration expectations follow the settlement fail-closed semantics

- **Scope (minor)** (`crates/antirion/tests/request_accounting.rs`)
- The review-fix round made a missing `per_request` rate produce `Approximate` rather than silent zero; the accounting fixture priced chat/embed deployments without `per_request`, which broke two `Exact` expectations. Added `"per_request": "0"` to both fixture deployments instead of weakening the assertion.
- **Reasoning**: The fail-closed semantics are wanted; the fixture prices a complete call.

## 2026-12-14 — Replay dead-letter, atomic tallies and put-back recovery

- **Scope (major)** (`crates/antirion-limits/src/degraded.rs`, `engine.rs`, `overlay.rs`; `crates/antirion-store/src/budgets.rs`; `crates/antirion-runtime/src/{budgets/overage,cluster/probe}.rs`)
- **Choices considered**: replay wedge — push_front forever vs attempt bump and dead-letter (chosen: `ReplayEntry{tries}`, MAX_TRIES=10, dead-letter counts, warn, drain continues); tallies — per-row additive statements vs one statement per batch (chosen single statement: all-or-nothing; retry re-applies safely) plus `Overlay::put_back` so a failed flush re-feeds the next refresh instead of dropping counts; probe logs dead-letter drops.
- **Reasoning**: Money/counts must never silently lose or double-charge; the wedge blocked every later settlement for the process lifetime.

## 2026-12-14 — Ledger mirror follows a tuple cursor

- **Scope (major)** (`crates/antirion-store/src/{lib,pg/ops,pg/tests}.rs`, `crates/antirion-runtime/src/cluster/replicate.rs`, `crates/antirion-limits/...` n/a)
- **Choices considered**: bare `inserted_at > cursor` vs `(inserted_at, request_id, line) > (cursor)` row comparison (chosen cursor tuple: rows sharing a store timestamp are no longer skipped between reads; the ordered rows are the exact primary key of `ledger_lines`); `LedgerCursor` re-exported from the store crate; replicate overlap re-reads unchanged and can re-use idempotent `fetch_missing`.
- **Reasoning**: rows with equal `inserted_at` in the same commit order persisted after the cursor could be permanently skipped; the mirror must never lose lines.

## 2026-12-14 — Organization deletion re-drives stuck DELETING rows; erasure is idempotent every refresh

- **Scope (major)** (`crates/antirion-runtime/src/operations/deletion.rs`)
- **Choices considered**: one-shot claim vs schema-version stamp + refresh re-drive (chosen: schedule stamps `deleting_at_us` when claimed; a `deleting` schedule stuck past 120s is re-driven idempotently — `mutate` returns `Ok` when the org is already absent; delete is CAS-protected; failure returns the schedule to scheduled/failed); tenant erasure re-run every refresh instead of only on first sight (chosen: a node restarted with a pre-deletion spool cannot resurrect the tenant's lines; `erase_ledger(admitted_us < T)` is idempotent).
- **Reasoning**: a crash between CAS and state write left a deletion DELETING forever; a node boot past the erasure had no in-memory record of it while its spool still queued old lines.

## 2026-12-14 — Spool only claims lines durable when the batch fully wrote

- **Scope (major)** (`crates/antirion-runtime/src/spool.rs`)
- **Choices considered**: advance `spooled_below` always vs only when the batch wrote completely (chosen: advance only when nothing dropped — a full/dropped batch keeps the window's lines outstanding; a warning was already emitted with counters for the admin view).
- **Reasoning**: dropped rows are not durable; the window must not forget them.

## 2026-12-14 — Independent review fixes: settlement tightening and fan-out accounting

- **Scope (major)** (`crates/antirion-limits/src/{cost,weights}.rs`, `crates/antirion-pipeline/src/reqlog/usage.rs`, `outcome/error.rs`, `batches.rs`)
- **Choices considered**: worst_case unit-component gap — +1 nUSD cushion when anything unit priced (chosen); incurred classes — add `InputCacheRead` to always-incurred input (chosen); fan-out sibling usage — merge reported-usage fieldwise into `pending_error_usage` instead of overwriting (chosen `reqlog::Usage::add`); batch exactly-once — keep CAS-before-settle vs settle-then-CAS (chosen settle-then-CAS: ledger append is idempotent, so a retry over-charges at most; a crash before the CAS no longer strands settled=true forever).
- **Note**: a second independent review had been authorized; its 30-minute run timed out, so a resumed child produced the findings; the pipeline executor verified tests itself.
- **Reasoning**: the ledger and the budgets are the money boundary; silent loss dominates over-charge here.

## 2026-12-14 — Store facts: statement_timeout is not an outage; rollups and erasure converge

- **Scope (major)** (`crates/antirion-store/src/{lib,pg/logs,chlogs,objects}.rs`)
- **Choices considered**: 57014 in `08|53|57` class match vs specific stateclass match (chosen: `08`/`53` connection+resources and `57P01-03` operator interventions → outage; `57014` statement_timeout → not outage, server answers); pg rollup read-modify-write vs `SELECT ... FOR UPDATE` on the merge transaction (chosen FOR UPDATE; sqlite serialization unchanged); ClickHouse read-then-insert vs verify-and-retry update with fresh version CAS (chosen bounded 3-attempt converge loop); object_by_upstream cross-project ambiguity (chosen: `project` parameter scoped by callers; new test asserts other project's object never returns).
- **Resolution of the review conflict**: `put_record_once` is two autocommit statements, but the delete only expires stale rows; the delete ordering does not reopen the replay claim — no change. R1 finding verified as not exploitable as described (review note #REFUTED/DOWNGRADED kept).
- **Reasoning**: fat/mismatch `statement_timeout` errors spuriously took the counter store out of use; merges and scoped object lookups are money paths under concurrency.

## 2026-12-14 — Dialect correctness: arithmetic, refusals, and stale Gemini signatures

- **Scope (major)** (`Cargo.toml`, `crates/antirion-dialects/src/xlate/{replay,stream/responses}.rs`, `xlate/tests.rs`, `xlate/resp/mod.rs`)
- **Choices considered**: overflow behaviour of dialect arithmetic — release nowrap vs `overflow-checks` per package (chosen per package, matching the antirion-limits precedent); missing usage with absent upstream numbers — default-zero `Exact` vs estimated completion (chosen estimated: input = `E_in`, status `Estimated`, per settle.rs `completed`); stale Gemini signature carry-over — consume per call only vs clear at end of turn (chosen clear at stream end: a pending signature belongs to that answer's own calls); wrong refusal framing on Responses streams — output_text deltas vs refusal parts (chosen refusal parts + `refusal` part type; refusal texts now surface as `response.refusal.delta` end to end).
- **Note**: stale `dec_openai.rs` reasoning-duplication and `stream/mod.rs` multi-choice tool-merge claims refer to files that no longer exist as reviewed; the current decode paths were verified to hold either-or field handling and single-index tool bookkeeping.
- **Reasoning**: An indirect routing of untrusted arithmetic to clients would leak stale signatures across requests and price refusal work as ordinary output text.

## 2026-12-14 — Router eligibility: tier member gate, canary rollback wins, dry-runs are inert

- **Scope (major)** (caller/sponsor access `Filters::member_gate`; `prefer`, `plan/bandit_order`, sticky arm; `RoutingState` stats eviction; `decide.rs` dry path)
- **Choices considered**: tier models vs member bypass — gate per-request in `Filters::check` (chosen: single runtime predicate marking `Forbidden` ancestors — applies to every picker branch with one check, incl. `prefer`); sticky/canary rollback — fall through to the regular order with the candidate at weight 0 (chosen — simplest overlap removal semantics); Thompson+canary rollback — drop the candidate from arms when `weight == 0` (chosen — outcome proofs gate only the rollback signal); dry-run calibration — pass `sel.dry` into `Ahead` and skip window writes iff dry (chosen — one-liners at `decide.rs:409`); unbounded `RoutingState.stats` — cap at 4096, evict idle entries oldest first, inflight excluded from eviction candidates (chosen — no new dependencies; bounded by constant).
- **Reasoning**: Partially gated previews bleed across principals through tier inline trees; a rollback that never stops the pinned or bandit arm is no rollback. Eviction without inflight protection would break in-progress accounting.
- **Residuals**: `docs/admin-workspace` alignment (duplicate tier template node `Member`) for Admin visibility flag unchanged.

## 2026-12-14 — Guardrails/scrubbing hardening (inputs, outputs, detector coverage)

- **Scope (major)** (`crates/antirion-guardrails` run stages, `segments`, `secrets`, `pii`, `webhook`, `mcpguard.rs`; `crates/antirion-mcp/src/when.rs`)
- **Choices made**: PEM private-key search bounded to `PEM_BODY_MAX` (quadratic gone); scrub compile errors are `expect("hard-coded pattern")` — fail closed loudly; webhook `body_mode` without body answers `failure("body-mode webhook has no body to inspect")`; JsonSchema/ToolPermission/webhook-body fail-closed the same way; `when` rules with an unparseable condition never match; JSON keys are inspected as segments (Content kind); tool-definition redaction writeback splits by newline when either side changed; MCP output contents inspect all string leaves (image/annotations/uri) and inputs inspect `resources/read` URIs; PII accepts international `+`  phones + lowercase IBAN; detector set gains `github_pat` and `slack_app_token`; PEM pointers bound.
- **Explicitly not changed**: client BYOK static-key scrubbing is already registered through `Attempt::acquired`; streaming window holdback contract treated as correct (tests cover release windows); global NFKC/zero-width normalization deferred (fragmented per-detector; notes gap); Anthropic `documents`/`thinking`, Gemini `executableCode` bodies deferred — path of structured tracked in `notes.md`.
- **Reasoning**: Pass- silent on missing scope drops the chain the owner gated. Detector misses are denylist breaches, not false alarms.

## 2026-12-14 — Config/startup + leak hygiene

- **Scope (major)** (`crates/antirion` startup paths, `sealer()`, `static_view` paths, `antirion-config` redact/emit, `antirion-providers` SigV4 + Debug)
- **Resolved**: Static view errors fail at boot outside of `test_mode`; the no-config/load path keeps its old warning-only `unwrap_or_default` behavior in tests but `antirion-config` source path and emitter now document how leaks avoid them; `sealer()` propagates file-read IO errors (only `NotFound` degrades); `to_yaml` has a redaction contract doc; `config schema` now carries `x-secret` in published entry `schema.json:422` note; `redact()` replaces **containers recursively**, not just String leaves; `sigv4 percent_decode` does not treat `+` as space (RFC 3986 literal `+`); `Debug` of `UpstreamAuth`, `ProviderRt`, `ProviderKey`, `Token` prints method/counts only, never token values.
- **C-113 clarification** (startup expansion of `${store:...}`): `resolved_string` now reports which pointer failed and points the operator at `${env:}`/`${file:}` for startup-read fields. The full external secret-store resolution happens during snapshot build; that stage was left intact.
- **Deferred**: per-writer flush budgets in `antirion/src/startup.rs` flush uses the shared task-tracker deadline; drain boundaries otherwise correct. Gated on follow-up per-writer budgets if needed.
- **Reasoning**: Config errors that silently degrade security parameters are exactly the lane persisting unverified content into a customer's deployment.

## 2026-12-14 — Admin/console verification closed as prior-commit correct behavior

- **C-02** `config:apply` dual-control/governed: source remains caller-labeled but grants no exemption (change_control governs from the candidate document); fixed tests confirm.
- **C-03** Generic users CRUD `bindings`: `users_bindings_guard` re-checks `may_grant`/`bindable_at`/not-own; fixed earlier.
- **C-04** Read-only personal tokens: `require_writable`/`call.method != GET` gates all own-mutable paths (`me.rs:70, patch, tokens, change_password`, `mfa.rs handle`).
- **x-admin-routes** `config:diff` redaction hinges on `change_control::provide` — the `/config:diff` response carries only `base_generation`, `changes` (`op` + redacted `path`/`before`/`after` via `render_changes`) and `static_ignored`. No secret material travels. `include_diffs` defaults true and is bounded to those redacted values.
- **/status /openapi.json** require no scope mutation; no exposure confirmed.
- **Reasoning**: No change this batch — verification plus missing test fixture repair only (`deleting_at_us: None`).

## 2026-12-14 — Realtime & Wasm hardening; store crash window closed

- **Scope (major)** (`once.rs` commit-safety, realtime WS caps, wasm fuel)
- **`put_record_once`**: both PG dialect statements moved into one single SQL CTE statement (`WITH expired AS (DELETE), written AS (INSERT ON CONFLICT DO NOTHING RETURNING 1) SELECT EXISTS (...)`); SQLite dialect wrapped in `BEGIN / ... / COMMIT|ROLLBACK` on the worker thread (single locker). Crash between the two statements is gone.
- **Realtime**: upstream client had unbounded message size — both client and upstream bounded at the request's configured `security.max_body` (client WS already had it). Idle session timeout added using `self.rt.statics.http.idle`, closed with 1008; drained `Ended::Stopped`. WS frames arrive at 1008 with proper code `Away=1001`.
- **Wasm**: `consume_fuel(true)` + per-call `store.set_fuel` to `max_duration_ms * 2^20` (with 2^20 floor). Epoch interruption retained as secondary ticker backstop. Memory limits unchanged.
- **Streamer**: `[]`-peek bounded to 64 KiB of whitespace.

## 2026-12-14 — Adversarial residuals batch 1: panic, depth, singleton, traversal

- **Scope (minor)** (`crates/antirion-providers/src/{headroom,url,passthrough}.rs`, `crates/antirion-config/src/{yaml,model}.rs`, `crates/antirion-pipeline/src/{infer/model,realtime,passthrough}.rs`)
- **Choices considered**: passthrough rejection — providers `BuildError` only vs pipeline 400 only vs both (chosen: both; the pipeline answers 400 before admission, the providers layer refuses direct callers); passthrough timeout — egress policy vs named constant (chosen: named constant `PASSTHROUGH_RESPONSE_TIMEOUT`; neither `ProviderRt` nor `EgressPolicy` exposes a timeout, and the pipeline mount timers bound the head and the stream); YAML alias size — size the borrowed anchor vs recorded anchor-size map (chosen: recorded map; it counts before the clone and holds no borrow).
- **Decision**: `headroom::duration` uses a finite check and `Duration::try_from_secs_f64`, so `inf`/huge upstream values return `None`, not a panic. YAML `Builder::node`/`mapping` carry a depth parameter with cap 128; aliases are counted from the anchor-size map before cloning. The `observability` singleton declares `nested: &["alerts"]`, so replacing its settings keeps `alerts.rules`/`alerts/channels`. `segment` and the Workers AI path encode a bare `.`/`..`; pipeline ingress (`requested_model`, realtime `?model=`) rejects dot and empty model segments and keeps plain `/` names such as `@cf/meta/...` and `models/...`. Passthrough paths with a dot segment (percent-encoded dots included) are refused in the pipeline (400) and in `DeploymentRt::passthrough_request` (`BuildError::InvalidUrl`).
- **Reasoning**: Each bound sits at the layer that already has the error type and the value in hand. Upstream headers, config text and client paths are not trusted input; a panic, a stack overflow, a dropped collection or a traversed URL are all reachable from them.

## 2026-12-14 — Adversarial residuals batch 2: exports, change actions, SSO origins and bindings

- **Scope (major)** (`crates/antirion-admin/src/{export,change_requests,provider_check,oidc,saml}.rs`, `crates/antirion/src/{startup,login}.rs`)
- **Choices considered**: configured origin — request Host only vs startup refusal off loopback plus loopback-only Host fallback (chosen); SAML browser binding — server-side pending only vs the OIDC binding cookie reused (chosen); price import on a listing — the listing permission vs `config:apply` (chosen); action marking — mark applied first vs run first (chosen); CLI connect — name resolution inside connect vs resolve once and connect to pinned addresses (chosen).
- **Decision**: CSV text cells that start (after leading whitespace) with `=`, `+`, `-` or `@` get an apostrophe prefix before quoting (`export.rs::field`). A dual-control action runs first; only success marks its request `applied`; failure leaves it `approved` and writes a failed audit entry (`change_requests.rs::apply`). `GET /providers/{name}/models` imports prices only when the caller holds `config:apply` at gateway scope, and logs the skip otherwise (`provider_check.rs::import_allowed`). `own_origin()` uses the configured origin, else a loopback Host only, else `http://localhost`; startup refuses a non-loopback admin listener without a configured origin outside test mode and in cluster formation (`oidc.rs::own_origin`, `startup.rs::require_public_origin`). OIDC sign-in requires `email_verified == true` (`oidc.rs::email_verified`). SAML login sets the OIDC binding cookie for its request id, the ACS requires it for a solicited response, and settling the ACS clears it (`saml.rs::login`, `saml.rs::answering`). The CLI resolves the admin host once and tries each pinned address in order (`login.rs::resolve_host`).
- **Reasoning**: Each item is a caller- or upstream-controlled value used as a trust decision: spreadsheet formulas, a premature `applied` mark, a read that writes config, a Host that steers emailed secrets, an unverified email claim, a response replayable into another browser, and a second DNS answer at connect time. The fix sits where the value is consumed, with the error and audit paths that already exist there.

## 2026-12-14 — Adversarial residuals batch 3: money scaling, zero-charge paths, usage credit, failure posture

- **Scope (minor)** (`crates/antirion-limits/src/{price,catalog,settings,check,decl}.rs`, `crates/antirion-pipeline/src/account/{settle,deferred}.rs`, `reqlog/mod.rs`, `infer/mod.rs`, `attempt.rs`, `schema/antirion-config.schema.json`)
- **Choices considered**: scaled-rate overflow — typed error from `for_call` (signature is used by settlement, recost and tests; refused) vs load-time validation in `Price::parse` plus merged-price validation in `effective_price` (chosen); unbilled priced calls — charge `i128::MAX` everywhere (refused: too destructive where a hold exists) vs charge the reservation hold / deferred worst-case bound, with status distinguishing `unpriced` (chosen); usage credit — `attempts.last_mut()` vs the serving attempt (`usage_credit_index`, chosen; exact span is credited by hedge tails and is not carried to the infer layer); unspecified store-outage posture — keep limits `local_share` and budgets `fail_closed` (refused) vs one `fail_closed` default with `local_share` as explicit opt-in (chosen).
- **Decision**: `Price::parse` rejects a token rate whose service-tier, batch, or combined scaling overflows u128 (`PriceError::ScaleOverflow`; `check.rs` names the price object), and `effective_price` drops a merged price that fails the same validation, so the saturating fallback in `scaled`/`for_call` is unreachable for loaded prices. Settlement charges USD holds through `usd_amount(billed, status, hold)`: `unpriced` with no billed cost charges 0 explicitly; any other `None` charges the reservation hold (money ceiling when no hold exists, matching the deferred worst-case fallback) and warns; the billed sum no longer collapses to unknown when an overflowed call follows the one that took the hold. Deferred settlement always carries its worst-case bound on overflow (the `billed=None` arm is gone). Reask and tool-loop iterations credit record usage to the serving attempt, not the last attempt entry; streaming hedge losers remain unrecoverable by construction and this is now stated at the `detached` site in `attempt.rs`. `LimitsSettings` default `on_store_unavailable` is `FailClosed`, matching budgets; tests and the published schema default updated, explicit `local_share` unchanged.
- **Reasoning**: A saturated maximum rate and a zero charge for consumed tokens are the same defect in opposite directions: arithmetic failure must become a load error or an explicit bound charge, never a silent number. One unspecified failure posture removes a decision an operator did not know they had made; opting into local sharing stays available where it is wanted.

## 2026-12-14 — Adversarial residuals batch 4: normalization, encoded secrets, unextracted fields, window holdback, request-schema fail-closed

- **Scope (minor)** (`crates/antirion-guardrails/src/{normalize,secrets,segments,window,structured}.rs`, `runner/{conclude,mod}.rs`, `crates/antirion-dialects/src/xlate/stream/dec_openai.rs`)
- **Choices considered**: normalization point — per-detector handling vs the single `spans_in` entry (chosen: `spans_in`, so keyword/regex/PII/secrets and the streaming window all match on the same normalized copy; spans map back to original byte ranges for evidence and redaction); NFKC source — hand-rolled fullwidth fold vs the workspace `unicode-normalization` crate (chosen: the crate; it is already a workspace dependency at 0.1, now a direct dependency of `antirion-guardrails` at the same version, with `base64` likewise already in the workspace); encoded-secret scan scope — all detectors vs secrets only (chosen: secrets only, one decode level, at most 64 candidates and 4 KiB decoded per candidate); streaming holdback for encoded matches — keep the detector-only bound (refused: an encoded token prefix could pass the release point before the secret inside it is readable) vs count the longest considered token in `window_len` (chosen: 8192 hex characters; auto mode therefore buffers a bounded-detector secrets guardrail at the default 256 holdback, and explicit window mode needs a holdback that large — the default detector set already includes the unbounded JWT detector and already buffers); missing request schema — pass (refused) vs error (chosen); mirrored reasoning fields — emit both (refused) vs either-or preferring `reasoning_content` (chosen, matching the non-stream decoder).
- **Decision**: In-process detectors match on a normalized copy (U+200B..U+200F, U+FEFF, U+00AD and U+2060 stripped, NFKC applied, canonical ordering and composition tracked per character so a span maps to the original range that produced it; ASCII and already-NFKC text take an identity fast path). The secrets detector additionally decodes bounded base64 tokens (standard and URL alphabets) and hex tokens and runs the same detector patterns on the decoded text; a hit spans the whole encoded token with label `<DETECTOR>_B64` or `<DETECTOR>_HEX`, so the detail notes the encoded form and the category stays the inner match's. Segment extraction now covers Anthropic `document` text sources (and `text/plain` base64 documents, decoded; binary documents are skipped) and Anthropic `thinking` history blocks as Reasoning (`redacted_thinking` data is ciphertext, not text, and is skipped), Gemini `executableCode` (Content in output, the surrounding kind in input) and `codeExecutionResult` (Tool) parts in both directions, and Converse input `reasoningContent/reasoningText`. `json_schema` with `use_request_schema: true` returns `Err` when the request schema is absent or unusable, with no fallback to a configured schema; the existing conclude path already maps `Err` to a failing `Error` verdict, which was verified and is now covered by a stage-level test. The window release point measures the holdback in normalized code points. Chat stream decoding emits one Think event for mirrored `reasoning_content`/`reasoning` fields.
- **Verification notes (corrections to earlier entries)**: the streaming test found no leak for a plain pattern split across deltas at the default holdback, but did find a leak when format-character padding inside a partial match pushed it past a raw-code-point holdback; the normalized-code-point release point closes that. The earlier "either-or verified" note for `dec_openai.rs` was wrong: the loop emitted a Think event per field, so a delta carrying the same text in both fields duplicated the reasoning; the either-or fix and its regression test now make that note true.
- **Reasoning**: A detector that reads only one spelling of a word, one encoding of a secret, or one dialect's text fields is a denylist with holes an attacker chooses. Normalizing once at the matching entry, decoding bounded candidates in the secrets path, extracting every text-bearing field, and failing closed on a missing schema close the holes at the layer that already owns the decision; measuring the streaming holdback in the same code points that matching sees keeps the release guarantee true for the normalized text.
