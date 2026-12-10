# Changelog

All notable changes to Antirion are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- **Automatic import of upstream model prices.** Providers that return a price with each model
  of their list (for example OpenRouter's `/api/v1/models`, Together, DeepInfra) now feed
  `pricing.models` when `pricing.upstream_import` is enabled: at startup, on a configured cron
  schedule (default nightly at 03:00 UTC), and whenever a provider is listed or tested in the
  console. Imported prices sit above the built-in catalog and below a deployment's own price;
  prices set by hand are never overwritten. The console's Prices settings gain an import toggle
  and schedule field, and models priced this way are marked "provider price" / `price_source:
  upstream`.
- **Playground attachments.** Files (images, PDF/text documents, WAV/MP3 audio) can be attached
  to a chat turn in the console playground on the Chat Completions, Messages and Responses
  endpoints, sent inline with configurable size limits.
