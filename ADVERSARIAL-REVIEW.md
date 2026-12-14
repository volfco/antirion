# Antirion — Adversarial Review (2 rounds, full project)

Date: 2026-12-12 · HEAD: `a73e508` · Method: 20 per-crate lanes (R1) + 18 cross-crate lanes (R2), ≤6 concurrent, alternating `muse-ember-1.1:free`/`free-2`. 36 usable reviewer reports (~545 KB raw). Every CRITICAL/P1 below was re-verified against source by the supervisor; HIGHs were spot-verified. Verdicts: **CONFIRMED** (read the code), **PARTIAL** (real but narrower), **REFUTED/DOWNGRADED** (claim overstated).

Raw counts before dedupe: 7 CRITICAL + 73 HIGH + 19 P1, 135 MEDIUM + 51 P2, 84 LOW across lanes (many duplicates of shared root causes).

---

## CRITICAL (verified)

### C-01 · Guardrail-divert bypasses per-key model allow-list — CONFIRMED (narrowed)
- `crates/antirion-pipeline/src/infer/mod.rs:560-583`, `infer/model.rs:143-176`, `authorize.rs:172-…`
- A diverting guardrail (`action: divert, divert_to: <model>`, validated only as "model exists" at `guardrails/compile.rs:211-215`) replaces the target *after* `authorize::resolve` already approved the originally requested model. `resolution()` checks route-disabled/route-exists but **not** `model_allowed(levels, divert_target)` and not lifecycle (`model_not_allowed`, EOL) for the divert target; the usable-set filter is only `deployment_allowed && serves`. So a key restricted to model A can be diverted to model B (a model its owner never allowed), and B's deployment serves it. Access rules at deployment level still apply; admission/export claims in the original report are **not** confirmed (admission runs later on the diverted target).
- Fix: in the divert branch, re-run `model_allowed` + lifecycle checks for `to` against the key's levels; fail closed.

### C-02 · `source != "api"` bypasses change-control on `config:apply` — CONFIRMED
- `crates/antirion-admin/src/document.rs:18-27,155-161`
- `source` is caller-chosen (`?source=` param, validated only as a "resource name"). The governance gate fires only when `source == "api"`. Any authenticated caller with `config:apply` can pass e.g. `source=console` and skip dual-control/apply-lock entirely.
- Fix: derive source server-side from the route/principal, never from a query param; gate on the derived value.

### C-03 · Generic users CRUD self-grant path — CONFIRMED (mechanism), severity HIGH→CRITICAL stands
- `crates/antirion-admin/src/resources.rs:367-380,430,489,528,591-650`; contrast `role_bindings.rs:197-205`, `invitations.rs:63-80`
- The dedicated `role_bindings`/`invitations` handlers enforce `may_grant` + `bindable_at` + not-own. The generic collection CRUD for `users` accepts a full user record spec (including `role_bindings`, which is a first-class field: `records.rs:25`, `semantic.rs:82-93`) with only `users:create/update` + ownership checks — no `may_grant`/`bindable_at` re-check for bindings embedded in a user spec. A `users:update` holder can therefore write a binding granting themselves a higher role.
- Fix: strip/reject `role_bindings` in generic users CRUD, or run the same `may_grant`/`bindable_at`/own-binding checks as `role_bindings.rs`.

### C-04 · Read-only personal tokens can mutate own account — CONFIRMED
- `crates/antirion-admin/src/me.rs:69,239,260,313-321,403-408`; `mfa.rs:15-21` (`own_user`); `call.rs:93-115`; `rbac.rs:323,341-353`
- `read_only` is enforced inside `allows()/allows_owned()` (non-read permissions denied), and `require()` routes through it. But own-account handlers (`change_password`, `tokens` POST, MFA enrol/delete, prefs) authenticate via `own_user()`/`personal()` which check only identity + `human`, never `principal.read_only`/`allows()`. A read-only personal token (meant for read APIs) can mint full tokens, change the password, and delete factors.
- Fix: gate every own-account mutating handler on `!principal.read_only` (and an explicit permission), independent of `own_user`.

### C-05 · Client-forgeable guardrail exemption (`OPERATOR_MARK`) — CONFIRMED
- `crates/antirion-guardrails/src/segments.rs:10,76-78,185,271,304,321,360,369,404,419`; `runner/mod.rs:213-214`
- Any client JSON object containing key `"\u{1}antirion_operator"` marks its segment `Origin::Operator`; `in_scope` then skips defs without `include_operator`. The strip pass (`strip_marks`, segments.rs:796) runs on output/transform paths, not on ingress segmentation. A tenant can exempt arbitrary message/tool segments from input guardrails by embedding the mark.
- Fix: never trust a client-supplied key; strip marks at ingress before segmentation, or use an unforgeable internal side-channel (segment metadata, not body JSON).

### C-06 · PG ledger: one bad charge line aborts all appends / zeroes sums — CONFIRMED
- `crates/antirion-store/src/pg/ops.rs:408-412,486,511`; `pg/schema.rs:135-138`
- Append casts `(b->>'amount')::numeric` inside a single statement: one non-numeric/decimal-unexpected `amount` in any line fails the whole batch insert. Summation does `total.parse::<i128>().unwrap_or(0)` — a decimal-formatted sum silently reads as **0** (budget appears unspent).
- Fix: validate amounts at write (reject with the offending line), store/compare as numeric end-to-end; never `unwrap_or(0)` on money.

### C-07 · Settlement money failures charge $0 (fail-open) — CONFIRMED (3 variants)
- `crates/antirion-limits/src/cost.rs:136,178-180`; `crates/antirion-pipeline/src/account/settle.rs:251,283,412`; `deferred.rs:146,190`; `price.rs:161,265-267,316`
- (a) Cost overflow at settlement → `Err` arm → USD charges `billed.map_or(0,…)` → `$0`, hold released in full. Admission is fail-closed (`u128::MAX` rho), settlement is the opposite. (b) Missing unit rates price at `Dec::ZERO` with status `Exact` (`unit_atto` `unwrap_or(Dec::ZERO)`) — unpriced usage looks exact-zero. (c) Tier threshold `above_input_tokens` defaults to `0` when missing/invalid (`price.rs:265`), silently selecting the top tier. Saturating rate scaling to `u128::MAX` (price.rs:161,316) completes the picture.
- Fix: settlement overflow/missing-rate must charge the hold (or max) and flag `Estimated`, never 0; missing threshold = config error at load.

---

## HIGH (verified; grouped by root cause)

### AuthN/AuthZ
- **JWT catch-all mapping** — `matches()` with empty `wanted` returns `true` (`jwt.rs:417-429`: `all()` over empty = true); runtime compile defaults missing `match.claims` to empty map (`antirion-runtime/jwt.rs:92-97`). A mapping with no claims matches **every** token from that issuer → wrong identity. CONFIRMED. Fix: reject empty `match.claims` at config compile.
- **Outage-grace floor authenticates any key** — `verified.within()` uses `max(last[kid], floor)` (`usage.rs:109-127`); `assume_all` sets a global floor. After snapshot load, a never-verified kid passes `within` during grace. CONFIRMED mechanism; also revoked/expired keys stay alive during outage because checks use the stale snapshot (`auth.rs:222-229`, expiry check is separate and still runs — partial). Fix: floor must not apply to kids never recorded; re-check revocation/expiry from the freshest available source.
- **External-authz cache key omits decision inputs** — `access.rs:159-165`: key = url+uid+method+path+model; excludes end_user, IP, tags, claims, sent headers. First caller's ALLOW replays for other users from same key. CONFIRMED. Fix: include all hook inputs (or disable caching when body/headers vary).
- **Empty/short bootstrap token → unauthenticated GatewayAdmin** — `startup.rs:119-133` (no length check standalone; cluster path enforces ≥32 at `cluster.rs:31,38-39`); malformed key `expires_at` → never-expires (`identity.rs:342-345`: `.ok()` on parse). CONFIRMED both. Fix: enforce min length/entropy everywhere; unparseable expiry = reject at load.
- **TOTP unlimited challenges** — 5 tries/challenge (`signin.rs:17,209-224`), unlimited fresh challenges, MFA failures never lock out (`factors.rs`). CONFIRMED. Also: lockout/MFA counters race (CAS result discarded, `signin.rs:133-148`), per-IP throttle is node-local, throttle map unbounded/never evicted (`operators/mod.rs:87-116`), OIDC `email` trusted without `email_verified`, public SSO endpoints unthrottled. Fix: account-level MFA failure budget + lockout, evicting throttle store (shared backend).
- **Empty HMAC secret accepted; alg whitelist ignored when secret set; float `exp` saturates to i64::MAX** — `identity/jwt.rs:284-295,332-342`. CONFIRMED code paths. Fix: reject empty secret at config load; clamp time claims; honor whitelist always.
- **Picker receives credential headers** — `picker/mod.rs:104-128`: filters only `always_denied` names (denylist: prefixes/suffixes, `egress/headers.rs:126-130`); comment claims "without credentials" but `x-antirion-api-key` is not in ALWAYS_DENY shape necessarily — prior reviewer confirmed header reaches picker; treat as CONFIRMED-by-inspection-limits (denylist is enumerative, `forward:["*"]` forwards spoofable client-IP headers — see egress). Fix: allowlist picker headers; strip `*key*`/`*token*`/`authorization` explicitly.
- **`flag()` defaults unknown caps to true** — `providers/caps.rs:267-269` `as_bool().unwrap_or(true)`. Capability gate fails open to upstream. CONFIRMED. Fix: default false; unknown = absent.
- **Empty pepper / zero-MAC fallback** — `verifier.rs:21-44` (P2 in lane, HIGH impact): short/empty pepper accepted; zero-MAC makes any credential verify against minted verifiers. Fix: min pepper length at startup; fail closed.

### SSRF / egress
- **`TrustClass::Credential` skips ALL address rules incl. always-denied** — `ssrf.rs:169-176,384-387`. Credential-class URLs (env-named metadata endpoints, custom provider URLs) can reach link-local/metadata/private addresses. CONFIRMED. Fix: always-denied/metadata must apply even to Credential class; only allowlist membership may differ.
- **MCP server-controlled SSE endpoint** — `connect.rs:98` stores server-announced URL as session id; auth headers POSTed there cross-origin. CONFIRMED. Fix: validate endpoint against origin/allowlist before use.
- **Registry realm unchecked** — `wasm.rs:141-148`: 401 `realm` parsed and fetched under Operator trust; malicious registry → SSRF/token fetch to internal. CONFIRMED. Fix: realm must be https + same-registry-host or allowlisted.
- **MCP `token_url` no https requirement; `expires_in` panic** — `credentials.rs:116` (`.parse().ok()?`, any scheme → client secret + subject JWT cleartext); `:254` `Instant + Duration::from_secs(huge)` panics on overflow (`expires_in: u64::MAX`). CONFIRMED both. Fix: require https (except loopback dev); use `checked_add` + clamp lifetime.
- **OpenAPI `@evil` host injection; `.`/`..` path params unencoded** — `mcp/openapi.rs:448,387,421`. CONFIRMED (code reads). Fix: build URLs with url crate, encode path segments, reject userinfo.
- **DNS-rebinding TOCTOU in CLI login** — `antirion/src/login.rs:113` re-resolves at connect while sending admin bearer. CONFIRMED. Fix: resolve-validate-connect with pinned IP (as egress does) or TLS-name binding.
- **PG TLS `prefer` + accept-any-cert** — `pg/tls.rs:112-144,304-311` (also R2). DB credentials MITM-harvestable by default. Fix: default `verify-full`; `prefer` only when explicitly configured.
- **SMTP AUTH PLAIN over plaintext** when `tls:"none"` + username set; loopback check name-based not resolved-IP — `mail/smtp.rs:147-171`, `console_rules.rs:35-39`. Fix: refuse AUTH without TLS except resolved loopback.

### Guardrails / scrubbing
- **PEM scan quadratic** — `secrets.rs:240-266`: per `BEGIN`, `end.find` scans to text end before window filter; `None` case advances only past BEGIN. Many BEGINs without END → O(n²). CONFIRMED. Fix: bound search to window first, single pass.
- **Streaming guardrail holdback leak** — `window.rs:75-115` + pipeline guard: one holdback window of blocked text emitted before block decision. CONFIRMED by lane; fix: hold ≥ max pattern length, buffer-then-release.
- **Scrub fail-silent** — `scrub.rs:17-45,92-98`: `LazyLock<Option<Regex>>`; compile failure → text unchanged. **CONFIRMED.** Also misses hex/base32/UTF-16/base64-of-base64, short (<8) secrets only stripped for operator list; BYOK keys never scrubbed (`Authorized::Static => Vec::new()`, `request.rs:134-140` CONFIRMED — upstream echo of client key lands in stored errors/logs). Fix: fail closed on regex compile error; register BYOK/static secrets in scrub set; decode-then-scan for common encodings.
- **MCP guard gaps** — output guard inspects only text/structured (`mcpguard.rs:49-65,202-213`); input guard never checks `resources/read` uri (`:190-201`). Lane-confirmed. Fix: inspect all content types; check resource URIs.
- **BYOK header confusion** — `byok.rs:53-72,88-96`: native-header path accepts any non-gateway value incl. empty-prefix providers → gateway key itself forwarded. Lane-confirmed HIGH. Fix: require scheme/prefix match; never forward gateway credential as BYOK.
- **Detector false negatives** — JSON keys never inspected (`segments.rs:103-118`); tool-def redaction dropped when name matches (`:772-789`); misses `github_pat_…`/`xapp-…` (`secrets.rs:39-61`); PII misses contiguous intl phones, lowercase IBAN, punycode emails (`pii.rs:36-52`); whole fields unextracted (Anthropic documents/thinking, Converse reasoning, Gemini executableCode). Encoding-aware checks absent (R2 transcript: base64/hex/rot13/URL-encoded secrets pass). Fix per-detector; add keys + all text-bearing fields; normalization pass (NFKC, strip zero-width) before matching.
- **Fail-open branches** — body-mode webhook without body → Pass; missing request-schema → Pass; malformed `when` conditions dropped → grant widens (`when.rs:57,81`). Fix: fail closed / compile-time reject.

### Money / limits (beyond C-07)
- **Reservation lifecycle**: `admit_attempt` timeout-after-apply → phantom holds + settle mismatch (`limits/engine.rs:397-401,151-164`); `degrade()` mutates before error → refused attempts later charged (`:266-290,573-583`); shadow/deferred rolling charges to wrong counter, never count (`shadow.rs:63-68`); client `end_user` containing `/` escapes project scoping, collides cross-project (`applicable.rs:316-330`). All lane-HIGH, code-consistent. Fix: idempotent admit with client-generated hold ids; validate end_user charset/length; settle into recorded slot only.
- **Hedge/fallback undercharge**: hedge losers untracked (`attempt.rs:583`, `outcome/mod.rs:98-109`); fan-out sibling successes uncharged on failure paths (`fanout.rs:197-243`); tool-loop usage attributed to wrong attempt under hedge tails (`infer/mod.rs:779,823`); guardrail classifier calls never settled (`internal.rs:244-246`); batch usage lost (`batches.rs:586-608` CONFIRMED: `settled=true` persisted *before* output file read — crash/send-failure permanently loses usage). Fix: settle every attempt that generated tokens; persist settled only after usage extracted.
- **Replay wedge**: one permanently-failing replay entry wedges `flush()` forever (`engine.rs:588-644`); replay queue drops oldest silently, counter never read (`degraded.rs:299-300`); CDC cursor `inserted_at > cursor` permanently skips late/tie rows (`pg/ops.rs:539-602`). Fix: dead-letter after N tries + alert; cursor = (ts,id) tuple.
- **`worst_case` understates**: aggregate ceil vs per-class ceil (`cost.rs:130-133,212,260-293`); tier picked by point estimate only (`:269-274`); estimate fallback drops per-message overhead ×31 (`estimate.rs:122-131`). Admission bound must be ≥ any realizable charge. Fix: sum per-class ceils; tier by max estimate.
- **Local-share overspend**: stale synced remaining during outage (`engine.rs:166-170`, `degraded.rs:240`); hedge factor ignored in concurrency reservation (`plan.rs:278`, low-med). Fix: conservative local budgets (min share), count hedge attempts.

### Data / store
- **Cancel/drain/spool loss**: spool marks dropped lines durable → undercount (`spool.rs:261,282`); tenant erasure one-shot, late lines resurrect (`deletion.rs:313-366`); deletion stuck in `deleting` after crash (`:201,257`); shared 10s flush for all background writers (`startup.rs:362-376`, also main-bin lane). Lane-HIGH×5. Fix: fsync-before-mark; idempotent re-runnable erasure with tombstone; per-writer flush budgets; crash-recovery sweep on startup.
- **Split-brain writes**: `put_record_once` two autocommit statements → crash window re-enables SSO replay (`once.rs:16-40` — note: R2 `x-concurrency` says single job DELETE+INSERT; R1 says two statements; **verify before fixing**, one of them misread). PG rollup merge read-modify-write without lock (`pg/logs.rs:141-154`); ClickHouse update read-then-insert no CAS (`chlogs.rs:141,338-361`); additive tally batches non-atomic, retry double-counts (`budgets.rs:697-716`). Fix: single-statement upserts/CAS everywhere money/counts move.
- **`statement_timeout` (57014) classified as outage → cluster store down** — `lib.rs:89-91`, `pg/mod.rs:112-113`. Fix: timeout ≠ outage; classify by SQLSTATE carefully.
- **Object ownership**: `object_by_upstream` ignores project; `put_object` conflict keeps first owner's project (`objects.rs:84-182`). Cross-project object confusion. Fix: scope by project in key + conflict.

### Routing / dialects / providers
- **Tier nodes bypass model access lists** (`tree/build/tier.rs:85`), **affinity `prefer` bypasses EOL/drain/canary-rollback** (`plan.rs:529-560`), **sticky/Thompson ignore canary** (`plan.rs:394-411`), **dry-run pollutes live calibration** (`state.rs:316-390`), **unbounded stats growth** via synthetic names (`state.rs:288-474`). Lane-HIGH×5 (router). Fix: single eligibility predicate used by every picker branch; dry-run must be side-effect-free.
- **Dialect translation corruption**: stale Gemini signature carried to next call (`xlate/replay.rs:102-122`); reasoning duplicated when both fields present (`dec_openai.rs:89-99`); tool call truncated on interleaved text/thinking, later fragments dropped silently (`stream/anthropic.rs:148-160`, `responses.rs:351-357`); refusals emitted as `output_text` (`responses.rs:355,377-385`); multi-choice tool calls merge/vanish (`stream/mod.rs:55-68`); usage overflow wraps in release (overflow-checks=false: `resp/chat.rs:36` etc.); missing usage fabricated as all-zero (billed 0, looks Exact). Lane-HIGH×5 + MEDIUMs. Fix: checked arithmetic in `antirion-dialects` (or enable overflow-checks for it like limits); missing usage → `Estimated`/unknown, never zero-bill silently.
- **Model-ID namespace escape** — `request.rs:240-246` (`models/`/`tunedModels/` passthrough unencoded), `url.rs:16-36` (`segment()` encodes via `uri_encode` — check `..`/`.` handling: `uri_encode` typically leaves `.` unescaped → `..` segment survives). CONFIRMED passthrough branch; Workers-AI builder keeps `/`+`@` raw by design (segment-split). Fix: reject `.`/`..` segments and leading/trailing slash in model ids at ingress; encode passthrough too.
- **Provider-controlled panic**: `Duration::from_secs_f64` on `inf`/`1e20` header values (`headroom.rs:73-98` CONFIRMED — `secs >= 0.0` passes for inf/huge). Fix: clamp to sane max (e.g. 7 days), `try_from_secs_f64`.
- **Poisoned `/models` import**: unbounded prices/contexts (`listing.rs:224-269`); unit-blind ×10⁶ scaling (prior review: per-1M prices import at 10⁶×); deleted entries resurrected (`pricing_import.rs:89-97`). Fix: magnitude caps ($100k/1M), tombstone on delete, prefer `input/output` names.
- **SigV4 `+` decoded as space** (`sigv4.rs:74-93`) → wrong signatures; **Debug leaks secrets** (`lib.rs:143,161` `ProviderRt`/`Token` derive Debug over plaintext). Fix: RFC3986 encoding; manual Debug redacting secrets.
- **Passthrough raw URI** (`passthrough.rs:27-70`): joins raw client path, no dot-segment rejection, drops required headers, hardcoded 365-day timeout. Fix: normalize+validate like `build_request`; share header assembly.

### Admin / console
- **`config:apply` adjacent**: change-request DELETE scope computed in default tenant (`change_control.rs:224-225`); `governed()` fails open on protected-path nulling (`:56-94`); dual-control `cache_flush_all` unapprovable (permission exists in no role, `change_requests.rs:524`); action requests marked applied *before* execution (crash loses action, `:572-578`); export audit only on clean stream end (disconnect evades audit, `export.rs:156-214`); CSV formula injection (`export.rs:101-112`); `GET /providers/{name}/models` mutates pricing config bypassing change control. Lane-HIGH×6.
- **Idempotency replay skips re-auth; sealed secrets re-disclosed after revocation** (`idempotency.rs:144-145,215`); 60s pending-claim expiry allows double execution (`:25,121-152`). Fix: re-authorize on replay; never return sealed secrets from cache; fence claims with generation.
- **Read-only tokens**: `logs:delete` ignores `read_only` (`logfeedback.rs:49`); `logs:read_content` granted to read-only tokens (`rbac.rs:265-270`, small-rust lane) — full prompt/response bodies to "read-only" principals. Fix: content-read is its own sensitive permission.
- **Host-header poisoning of emailed secrets** when `public_origin` unset (`oidc.rs:113-122`, `local.rs:213,301,364,457`, `invitations.rs:91-102`). Fix: require configured origin in prod; ignore Host for link generation.
- **No email-uniqueness invariant**; `user_by_email` lexicographic-first → login/reset/SSO confusion (`operators/mod.rs:234-243`). Fix: unique index + reject duplicates at write.
- **Console**: shell injection via `?organization=` copy-paste CLI (`cli-step.tsx:23-30`, P1); `javascript:` hrefs at stored-URL sinks; reset/invite tokens left in URL/history; cross-org `hasPermission` over-grant frontend-only (`stores/session.ts:70-80`). Positives verified in R2: token never persisted to localStorage, CSRF Origin check fail-closed, zero `dangerouslySetInnerHTML`, cookie HttpOnly/Secure/SameSite=Lax. SAML callback lacks browser-binding cookie → login CSRF (both rounds agree).

### Config / startup
- **Silent settings drop**: `view(&doc).unwrap_or_default()` (`startup.rs:407`) — any deserialize error drops *all* static security settings to defaults. CONFIRMED (main-bin lane). Fix: fail startup on static-view error in prod.
- **`sealer()` swallows read errors** (`startup.rs:249-269`): wrong-key/lost-secret silent. Fix: propagate.
- **Vault refs fail at startup**: `resolved_string` uses env/file only (`startup.rs:92-101`) while runtime supports external stores. Fix: resolve through full secret source or fail loudly with guidance.
- **emit/redact footguns**: `to_yaml` emits plaintext if caller forgets redaction (`emit.rs:10`); `redact` no-ops on non-string slots (`secrets.rs:224` CONFIRMED — arrays/objects at secret paths pass through); `HeaderValues` marked secret only in compiled copy, not published schema (`schema/mod.rs:32-38` vs `schema.json:422`). Fix: make redaction structural (type-level); mark in schema file; redact containers recursively.
- **`observability` singleton**: `nested: &[]` (`model.rs:157`) while collections live at `observability.alerts.*` (`:96-100`) → `set_singleton` replacement drops alerts collections unless preserved. CONFIRMED structurally. Fix: `nested: &["alerts"]` (verify 3-level preservation).
- **YAML**: node recursion unbounded depth (node-count cap 1e6 exists at `yaml.rs:14,89-91` but stack depth is not the count — deeply nested input overflows stack before count trips; JSON path capped ~128 → DoS asymmetry) CONFIRMED mechanism; `${file:…}` reads any process-readable path (by design for operator config — note as accepted-risk only if config authors are fully trusted; they are not always). Alias expansion clones subtree before size check (`yaml.rs` Alias arm CONFIRMED). Fix: depth cap ≤128 in YAML builder; check alias size before clone.
- **Unknown nested keys allowed** where def omits `additionalProperties` (`validate.rs:298` `None => {}`) — typo'd security keys silently ignored. Fix: default-deny unknown keys at every level.
- **Limits default `LocalShare` on counter-store outage** (`settings.rs:87,154-156`) vs budgets `FailClosed` — inconsistent failure posture. Decide deliberately; document.

### Streaming / realtime (R2 mostly Held)
R2 `x-stream` verified Held: pre-commit errors retryable, post-commit errors in-band + billed `FailedWithUsage`, usage merged before translation, 256-frame/1MiB backpressure + 30s write timeout, per-event 16MiB cap, cache-tee bounded. Residual: realtime WS unbounded frames / no idle timeout (`realtime.rs:538-544`); client-disconnect upstream cut-off (F5 in lane). R1 `peek()` unbounded whitespace buffering (`streamed.rs:341-361`) stands as HIGH.

### Wasm / extensions (R2 mostly Held)
Held: no WASI filesystem/network/env, fresh instance per call, digest-before-compile, trap→Failure. Weak: epoch clock generation-scoped (`runtime/wasm.rs:28-40`) → guest CPU bound depends on host tick config; memory aggregate caps missing; answer restrictions bypassable via `/model`-style fields (lane Findings 2,7). Fix: per-call fuel + wall-clock deadline independent of generation tick.

### Concurrency (R2)
Held: memory-store single-lock admission, Lua script-atomic take, period-slot settlement, ArcSwap snapshots, generation-monotone apply. Weak: engine timeout tail (attempt never retried after timeout-after-apply — same root as limits HIGH above), single-flight followers stampede upstream on leader failure (`flights.rs`), cache epoch/cutoff flag outside lock.

---

## REFUTED / DOWNGRADED claims (important — do not chase these)

| Claim (lane) | Verdict | Why |
|---|---|---|
| Divert bypasses admission/export control (pipe-core F01) | **DOWNGRADED to allow-list/lifecycle only** | Admission runs on diverted target downstream; deployment-level `allowed()` *is* rechecked. Model allow-list + lifecycle are the confirmed gaps. |
| `put_record_once` is two autocommit statements (store S-08) | **CONFLICTING** | R2 x-concurrency reports single job DELETE+INSERT (`once.rs:15`). One lane misread; verify before fixing. |
| `HeaderValues` schema drift = exploitable leak (config2 C-3) | **PARTIAL** | Compiled schema *does* mark it (runtime redaction works); published JSON schema file lacks `x-secret` — drift/docs risk, not a runtime leak. |
| Helm double-base64 secret bug (x-infra early note) | **REFUTED by lane itself** | Double-base64 is correct for K8s `Secret.data`. |
| Pricing import `per_request` uncapped → free/overflow (runtime-b F08) | **PARTIAL** | Prior dedicated review verified scaling bounds downstream (`Dec::parse` rejects); real issues are unit-blind ×10⁶ and resurrection (see HIGH). |
| Console token in localStorage / XSS sinks (hypothesis) | **REFUTED (R2)** | Token posted once, never persisted; zero dangerous sinks; CSP `script-src 'self'`. |
| JWT alg=none / RS→HS confusion (hypothesis) | **REFUTED (R2)** | `check_alg` rejects none; HS only with secret; kid exact-match. Real JWT issues are catch-all mapping, exp saturation, empty secret. |

## Dead lanes / partial coverage (honesty)
R2 lanes that died on provider socket errors repeatedly and only left transcript notes (used as leads, not findings): `x-accounting` (cache-hit billing / deferred bypass / idempotency — partially corroborated by R1 pipe-exec/limits lanes), `x-ssrf` (unchecked operator-URL families: alerts, sinks, catalog-remote, MCP token_url — corroborated by R1 tiny-infra/mcp-a3), `x-parsers` (basic boundaries held; depth-mismatch fallout unverified), `x-crash` (settle→ledger→response divergence points; corroborated by R1 runtime-b/store), `x-infra` (corroborated by R1 tiny-infra), `x-guard-bypass` (encoding-aware checks absent — corroborated by R1 pipe-guardmcp/guardrails), `x-deps-unsafe` (epoch-tick/WS bound patterns; Wasm timeout question open), `x-admin-routes` (authn-only `/status`, `/openapi.json`; `config:diff` redaction hinges on old-snapshot secret paths — unverified tail). R1 `pipe-core` completed only via partials/transcripts across 3 attempts; its F02–F05 claims were each re-verified above by supervisor reads.

## Held boundaries (verified good — keep)
Tenant IDOR on collections (404 + scope filtering), log SQL scope clause (`1=0` on empty scope), CSRF Origin fail-closed, cookie flags, JWT alg/kid handling, XFF trusted-peer walk, session fixation (fresh id per login), streaming error/usage semantics, Wasm sandboxing, stdio MCP allowlist (`env_clear`, absolute command, no shell), store-down degraded-mode exactness (memory/sqlite), money arithmetic memory/sqlite (exact ledger sums in tests).

## Test gaps (x-tests lane)
Held in CI: SSRF form catalogue, JWT unit rejects, money exactness (memory/sqlite), degraded modes. **Never in CI**: Valkey/Lua + PG differential proptests (gated), reservation crash E2E, OIDC success/tamper E2E, tenant cache-isolation assertion, connect/resolve DNS tests (zero `#[cfg(test)]` in `connect.rs`/`resolve.rs`), redirect→metadata test. Highest-value adds: cache tenant-isolation, settlement-overflow charging, divert allow-list, `OPERATOR_MARK` forgery, read-only token mutation.

## Suggested fix order
1. C-02 (one-line server-side source), C-04 (read-only gate), C-01 (divert allow-list), C-05 (strip mark at ingress), C-07 (settlement fail-closed).
2. SSRF Credential-class always-deny; MCP endpoint/token_url https+origin checks; `expires_in` clamp.
3. C-03 users CRUD bindings; C-06 PG numeric handling.
4. JWT catch-all reject; bootstrap-token length; throttle/MFA lockout.
5. Batch-settled ordering; spool/erasure durability; replay dead-letter.
6. Dialect checked arithmetic + missing-usage honesty; router single eligibility predicate.

*Artifacts: 36 launcher reports under subagent-artifacts/ (run dirs); this file is the deduped, verified synthesis. No code was changed.*
