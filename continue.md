# Continue

## State
- `main` == `upstream/main` + 27 commits after upstream v0.1.2 (tag `a73e508`); all pushed per user decision 2026-12-13. Latest: console cached-token share (`7cc0e3c`) and the adversarial-review fix batches (ledger, settlement, divert, config:apply, users CRUD, read-only tokens, operator marks, authN/authZ, egress/MCP/PG/SMTP).
- `ADVERSARIAL-REVIEW.md` (2026-12-12 review, HEAD `a73e508`) is the work list. CRITICALs C-01…C-07 are closed. High-impact remainder is being worked highest-impact-first; task list in the todo tool; progress in `notes.md`; rationale in `decisions.md` (entries 2026-12-13).
- Console request-log drawer shows cached-token share of input (tested; test counts green as of `7cc0e3c`).
- Known red on main, not gating releases: console lint, cargo-deny advisory, collapsible-`if` clippy warnings in merged code.

## Next
- Work the remaining findings highest-impact-first: money/limits lifecycle + settlement coverage, then store durability + split-brain writes, replay/CDC, dialect arithmetic + missing-usage honesty, router eligibility predicate, guardrails/scrubbing, config/startup, admin/console, streaming/wasm/concurrency, then auth/egress tails and the x-tests gaps (cache tenant isolation, settlement-overflow E2E, reservation-crash E2E, OIDC E2E, DNS tests, redirect→metadata).
- Close out: decisions.md/notes.md/continue.md current, each batch pushed, one independent review over the full delta.
- Verify the conflicting `put_record_once` claim before touching `once.rs` (R1 vs R2 lanes disagree).
