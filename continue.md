# Continue

## State
- `main` == `upstream/main` at `5f8d16c` (pushed 2026-12-14). Adversarial-review batches 1–7 plus close-out are pushed. All CRITICALs C-01…C-07 closed; residual items 1–34 dispositioned (see `notes.md`).
- `ADVERSARIAL-REVIEW.md` (2026-12-12 review, HEAD `a73e508`) remains untracked; see `notes.md` "Remaining work" for the verified close-out list.
- Console cached-token share (drawer + in-body cost/cache fields) landed and tested.

## Next
- Carried residuals (recorded, not scheduled): Fireworks live `/models` shape check (`todo.md`); review-accepted tradeoffs in `notes.md`.
- Pre-existing test reds (confirmed on baseline, not introduced by lint fixes): `logged_responses` streaming-capability failures; one console settings-defaults/alerts test file. Fix when scheduled.
