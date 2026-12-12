# Changelog

All notable changes to Antirion are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Fixed

- **An explicit reasoning-off now reaches OpenAI-family providers, and cache counts fill the
  native field.** Translated requests that turned reasoning off (`reasoning_effort: "none"`,
  `thinking: {type: "disabled"}`, or a peer dialect's own switch) were silently dropped when the
  deployment's effort list did not contain "none" — the bundled default list did not — leaving
  the provider's default (often reasoning on) in place. The default list now includes "none",
  and an off that still cannot be sent is reported as a dropped field. Same-dialect answers
  whose provider reports cache hits under a vendor alias (`prompt_cache_hit_tokens`, a bare
  `cached_tokens`) now carry the count in the dialect's native usage field too.

### Added

- **Automatic import of upstream model prices.** Providers that return a price with each model
  of their list (for example OpenRouter's `/api/v1/models`, Together, DeepInfra) now feed
  `pricing.models` when `pricing.upstream_import` is enabled: at startup, on a configured cron
  schedule (default nightly at 03:00 UTC), and whenever a provider is listed or tested in the
  console. Imported prices sit above the built-in catalog and below a deployment's own price;
  prices set by hand are never overwritten. The console's Prices settings gain an import toggle
  and schedule field, and models priced this way are marked "provider price" / `price_source:
  upstream`.
- **Cost and cached tokens on chat answers.** Chat Completions, Messages and Responses answers
  now always include the call's cost (`usage.cost` and `usage.cost_details`) when the call is
  priced, alongside the provider-reported cached-token count in each dialect's native usage
  field — instead of only when `pricing.report_in_body` is on (that setting now governs legacy
  completions and embeddings). Cache hits reported as `prompt_cache_hit_tokens` (DeepSeek) are
  recognized and no longer billed as plain input tokens.
- **Playground attachments.** Files (images, PDF/text documents, WAV/MP3 audio) can be attached
  to a chat turn in the console playground on the Chat Completions, Messages and Responses
  endpoints, sent inline with configurable size limits.
