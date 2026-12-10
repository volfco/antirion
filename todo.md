# Follow-ups

- Console: settings toggle/schedule field for `pricing.upstream_import`, and an "upstream"
  badge where `price_source` is shown (backend + API already support both).
- Verify Fireworks' inference `/models` response shape live; its pricing fields are not yet
  confirmed against a real response (generic per-1M `pricing{input,output}` reading would
  already pick them up if present).
- Consider pruning `pricing.models` entries the importer wrote for models a provider no
  longer lists (currently kept until removed by hand).
