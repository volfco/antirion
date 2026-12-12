//! The settled cost in the body (`pricing.report_in_body`): a complete OpenAI- or
//! Anthropic-dialect JSON response gets its settled cost as `usage.cost` and `usage.cost_details`
//! (the cost groups), as JSON numbers in USD. Chat dialects (Chat Completions, Messages,
//! Responses) always report it; the other covered endpoints (Completions, Embeddings) only
//! when the setting is on.

use antirion_dialects::{Dialect, Endpoint};
use antirion_limits::cost::CostComponents;
use antirion_limits::money::Nusd;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Response};
use http_body_util::BodyExt;
use serde_json::{Map, Value};

use super::Slot;
use crate::ctx::{Body, full};

/// A USD amount as a JSON number. Amounts carry at most 9 decimals, which a double renders back
/// exactly for any realistic cost.
pub(crate) fn number(n: Nusd) -> Value {
    n.to_usd_string()
        .parse::<f64>()
        .ok()
        .and_then(|f| serde_json::Number::from_f64(f).map(Value::Number))
        .unwrap_or(Value::Null)
}

pub(crate) fn details(c: &CostComponents) -> Value {
    Value::Object(
        c.named()
            .iter()
            .filter(|(_, n)| n.0 != 0)
            .map(|(k, n)| ((*k).to_owned(), number(*n)))
            .collect::<Map<String, Value>>(),
    )
}

fn reports(endpoint: &Endpoint) -> bool {
    matches!(
        endpoint.dialect,
        Dialect::OpenAiChat
            | Dialect::OpenAiCompletions
            | Dialect::OpenAiResponses
            | Dialect::OpenAiEmbeddings
            | Dialect::AnthropicMessages
    )
}

/// Whether the endpoint is a chat dialect, whose responses always carry their cost.
fn is_chat(endpoint: &Endpoint) -> bool {
    matches!(
        endpoint.dialect,
        Dialect::OpenAiChat | Dialect::OpenAiResponses | Dialect::AnthropicMessages
    )
}

/// The first alias count a usage reports, ignoring zeros.
fn alias_count(usage: &Map<String, Value>, names: &[&str]) -> Option<u64> {
    names
        .iter()
        .find_map(|n| usage.get(*n).and_then(Value::as_u64))
        .filter(|n| *n > 0)
}

/// Fills the dialect-native cached-token count from a vendor alias field when the native one is
/// absent: DeepSeek reports `prompt_cache_hit_tokens` beside the totals, others a bare
/// `cached_tokens` or Anthropic's `cache_read_input_tokens` on an OpenAI-shaped usage. A native
/// count the provider did report (even 0) is left alone. Whether anything was filled.
pub(crate) fn fill_cached(usage: &mut Map<String, Value>) -> bool {
    let nested = |usage: &mut Map<String, Value>, details_name: &str, names: &[&str]| -> bool {
        let native = usage
            .get(details_name)
            .and_then(|d| d.get("cached_tokens"))
            .and_then(Value::as_u64);
        if native.is_some() {
            return false;
        }
        let Some(n) = alias_count(usage, names) else {
            return false;
        };
        let details = usage
            .entry(details_name.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !details.is_object() {
            // A null or malformed details value carries no native count; replace it so the
            // alias count has somewhere to go (accounting already bills the alias).
            *details = Value::Object(Map::new());
        }
        match details.as_object_mut() {
            Some(o) => {
                o.insert("cached_tokens".into(), n.into());
                true
            }
            None => false,
        }
    };
    if usage.contains_key("prompt_tokens") || usage.contains_key("prompt_tokens_details") {
        nested(
            usage,
            "prompt_tokens_details",
            &[
                "prompt_cache_hit_tokens",
                "cached_tokens",
                "cache_read_input_tokens",
            ],
        )
    } else if usage.contains_key("input_tokens") || usage.contains_key("input_tokens_details") {
        nested(
            usage,
            "input_tokens_details",
            &["cached_tokens", "cache_read_input_tokens"],
        )
    } else if usage
        .get("cache_read_input_tokens")
        .and_then(Value::as_u64)
        .is_none()
        && let Some(n) = alias_count(usage, &["prompt_cache_hit_tokens", "cached_tokens"])
    {
        usage.insert("cache_read_input_tokens".into(), n.into());
        true
    } else {
        false
    }
}

/// Adds the cost (when priced) and the native cached-token count to the body's `usage` object;
/// `None` when it has no usage object or nothing changed.
fn with_cost(body: &[u8], priced: Option<(Nusd, &CostComponents)>) -> Option<Vec<u8>> {
    let mut v: Value = serde_json::from_slice(body).ok()?;
    let usage = v.get_mut("usage")?.as_object_mut()?;
    let cached = fill_cached(usage);
    let Some((cost, components)) = priced else {
        return cached.then(|| serde_json::to_vec(&v).ok()).flatten();
    };
    usage.insert("cost".into(), number(cost));
    usage.insert("cost_details".into(), details(components));
    serde_json::to_vec(&v).ok()
}

/// The response with its cost in the body, when the endpoint is a chat dialect or the setting
/// asks for it and the response is a complete JSON answer with a `usage` object.
pub(crate) async fn report(
    enabled: bool,
    endpoint: &Endpoint,
    slot: &Slot,
    resp: Response<Body>,
) -> Response<Body> {
    let json = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if !(enabled || is_chat(endpoint)) || !reports(endpoint) || !resp.status().is_success() || !json {
        return resp;
    }
    // Unpriced calls carry no cost, but a provider-reported cache count still belongs in the
    // dialect's native usage field.
    let priced = slot.cost_breakdown();
    let (mut parts, body) = resp.into_parts();
    let Ok(collected) = body.collect().await else {
        return Response::from_parts(parts, crate::ctx::empty());
    };
    let bytes = collected.to_bytes();
    let out = match with_cost(&bytes, priced.as_ref().map(|(c, d)| (*c, d))) {
        Some(edited) => {
            parts
                .headers
                .insert(CONTENT_LENGTH, HeaderValue::from(edited.len()));
            bytes::Bytes::from(edited)
        }
        None => bytes,
    };
    Response::from_parts(parts, full(out))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_cost_goes_into_usage() {
        let c = CostComponents {
            output: Nusd(1_500_000),
            cache_read: Nusd(500_000),
            ..CostComponents::default()
        };
        let body = serde_json::to_vec(&json!({"id": "x", "usage": {"prompt_tokens": 1}})).unwrap();
        let out: Value =
            serde_json::from_slice(&with_cost(&body, Some((Nusd(2_000_000), &c))).unwrap()).unwrap();
        assert_eq!(out["usage"]["cost"], json!(0.002));
        assert_eq!(
            out["usage"]["cost_details"],
            json!({"cache_read": 0.0005, "output": 0.0015})
        );
        assert!(with_cost(br#"{"data": []}"#, Some((Nusd(1), &c))).is_none());
    }

    #[test]
    fn vendor_cache_aliases_fill_the_native_count() {
        // DeepSeek's hit count beside the totals reaches the standard nested field, unpriced too.
        let body = serde_json::to_vec(&json!({"usage": {"prompt_tokens": 120,
            "prompt_cache_hit_tokens": 80, "prompt_cache_miss_tokens": 40}}))
        .unwrap();
        let out: Value = serde_json::from_slice(&with_cost(&body, None).unwrap()).unwrap();
        assert_eq!(out["usage"]["prompt_tokens_details"]["cached_tokens"], 80);
        assert_eq!(out["usage"]["prompt_cache_hit_tokens"], 80, "the alias stays");
        // A native count the provider reported wins, including an explicit 0.
        let body = serde_json::to_vec(&json!({"usage": {"prompt_tokens": 10,
            "prompt_tokens_details": {"cached_tokens": 0}, "prompt_cache_hit_tokens": 7}}))
        .unwrap();
        assert!(with_cost(&body, None).is_none());
        // A null details object is replaced so the alias count still lands.
        let body = serde_json::to_vec(&json!({"usage": {"prompt_tokens": 10,
            "prompt_tokens_details": null, "prompt_cache_hit_tokens": 7}}))
        .unwrap();
        let out: Value = serde_json::from_slice(&with_cost(&body, None).unwrap()).unwrap();
        assert_eq!(out["usage"]["prompt_tokens_details"]["cached_tokens"], 7);
        // Responses shape: a bare cached_tokens fills input_tokens_details.
        let body = serde_json::to_vec(&json!({"usage": {"input_tokens": 10, "cached_tokens": 4}})).unwrap();
        let out: Value = serde_json::from_slice(&with_cost(&body, None).unwrap()).unwrap();
        assert_eq!(out["usage"]["input_tokens_details"]["cached_tokens"], 4);
    }
}
