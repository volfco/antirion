# Continue

## State
- `main` tracks `upstream/main` (`volfco/antirion`) — the `origin` fork is dead and unused.
- Latest on `main`: upstream pricing import + console settings + changelog, playground clock
  clippy fix, repo-wide `cargo fmt`, a console lint/format cleanup (`pnpm lint`,
  `format:check` and all 954 console tests green; `cargo fmt --all -- --check` clean), and
  chat answers always carrying `usage.cost` + cached-token counts (`d8183cc`).
- **v0.1.2 released** (tag at `a73e508`): reasoning-off is sent or reported dropped, vendor
  cache aliases fill the native usage field, dev-image workflow fixed. Images:
  `ghcr.io/volfco/antirion:v0.1.2` (multi-arch, via `release.yml`) and Docker Hub copy via
  `publish.yml`. Homelab runs it (`kubernetes2/antirion.yaml`). Known red on main, not gating
  releases: console lint, cargo-deny advisory, collapsible-`if` clippy warnings in merged code.

## Next
- Nothing pending. Follow-ups live in `todo.md` (Fireworks live-shape verification, pruning
  stale imported prices).
