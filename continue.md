# Continue

## State
- `main` == `upstream/main` + 27 commits after upstream v0.1.2 (tag `a73e508`); all pushed per user decision 2026-12-13. Adversarial-review residual batches 1–6 committed (`7114a0b`, `0f46173`, `24c9770`, `d95feb9`, `0374044`, `ae262ae`); batch 7 (pricing prune, test gaps B1–B4, `admin_stack` root-cause fix in `merge_apply`, docs) is uncommitted on `ae262ae` — parent commits.
- `ADVERSARIAL-REVIEW.md` (2026-12-12 review, HEAD `a73e508`) remains the work list and untracked; CRITICALs C-01…C-07 closed, residual items 1–34 dispositioned (see `notes.md`). Task list in the todo tool; rationale in `decisions.md`.
- Console cached-token share (drawer + in-body cost/cache fields) landed and tested.
- Known reds, not gating releases: console lint, cargo-deny advisory, collapsible-`if` clippy warnings in merged code. `admin_stack` is no longer red: batch 7 fixed the `merge_apply` drop of `observability.alerts` that 404ed `hook:rotate_secret`; the test passes at HEAD+batch7.

## Next
- Independent full-delta review over batches 1–7 (one review pass, per close-out plan).
- Close out: parent commits batch 7; verify decisions.md/notes.md/continue.md current (done in batch 7); push per user decision; remove completed items here.
- Carried residuals (recorded, not scheduled): SCIM/`me.rs` email-uniqueness bypass; Fireworks live `/models` shape check (`todo.md`); `docs/admin-workspace` tier-template alignment.
