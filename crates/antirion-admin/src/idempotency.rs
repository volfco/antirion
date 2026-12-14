//! `Idempotency-Key` on Admin API `POST`s: one execution per key and operator within
//! `admin.api.idempotency_ttl`. The first call claims the key in the store (shared by every node),
//! runs, and keeps its status, headers and body sealed with the at-rest key (a created key's
//! plaintext is in it); a repeat with the same request gets that answer again, one with another
//! request 422 `idempotency_key_reused`. A claim whose call never finished (a crashed node) lapses
//! after `PENDING_FOR`, so the key can be used again.
//!
//! Fencing: every claim carries a random token in its pending body. A claim that lapses while its
//! call still runs may be taken over, and the takeover replaces the token; the first call then
//! still answers its own caller, but its compare-and-swap on the pending body fails, so it cannot
//! store its answer over the takeover's (nor release the takeover's claim).
//!
//! Replay authorization: the wrapper runs before any handler's permission check, so a stored
//! answer is replayed only to a principal whose authorization fingerprint (person, read-only
//! flag, bindings) matches the one that produced it. A different credential of the same user
//! whose permissions were revoked or narrowed since gets a refusal, not the sealed body.

use std::future::Future;
use std::time::Duration;

use antirion_store::IdentityRecord;
use axum::body::Body;
use axum::response::Response;
use http::{HeaderName, HeaderValue, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::call::Call;
use crate::error::AdminError;

const KIND: &str = "idempotency";
const HEADER: &str = "idempotency-key";
const DEFAULT_TTL: Duration = Duration::from_secs(24 * 3600);
/// How long a claim holds without an answer.
const PENDING_FOR: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
/// The largest answer kept; Admin API answers to a `POST` are far smaller.
const MAX_KEPT: usize = 64 << 20;
/// Headers of the first answer that a replay does not repeat (the router adds its own).
const NOT_KEPT: &[&str] = &["x-request-id", "set-cookie", "content-length"];

/// The key of a `POST`, when it carries one; a malformed key is refused.
pub(crate) fn key(call: &Call) -> Result<Option<String>, AdminError> {
    if call.method != http::Method::POST {
        return Ok(None);
    }
    let Some(raw) = call.headers.get(HEADER) else {
        return Ok(None);
    };
    match raw.to_str() {
        Ok(k) if valid(k.as_bytes()) => Ok(Some(k.to_owned())),
        _ => Err(AdminError::new(
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
            "Idempotency-Key must be 1 to 255 visible ASCII characters.",
        )),
    }
}

fn valid(raw: &[u8]) -> bool {
    (1..=255).contains(&raw.len()) && raw.iter().all(|b| (0x21..=0x7e).contains(b))
}

fn ttl(call: &Call) -> Duration {
    call.rt
        .statics
        .doc
        .pointer("/admin/api/idempotency_ttl")
        .and_then(Value::as_str)
        .and_then(antirion_config::scalar::parse_duration)
        .unwrap_or(DEFAULT_TTL)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The operator a key belongs to: the user behind the credential, else the credential.
fn operator(call: &Call) -> &str {
    call.principal.user.as_deref().unwrap_or(&call.principal.id)
}

/// What makes two calls the same request: the path, the query and the body.
fn fingerprint(path: &str, query: &[(String, String)], body: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(path.as_bytes());
    for (k, v) in query {
        h.update([0]);
        h.update(k.as_bytes());
        h.update([1]);
        h.update(v.as_bytes());
    }
    h.update([2]);
    h.update(body);
    hex(&h.finalize())
}

fn record_id(call: &Call, key: &str) -> String {
    let mut h = Sha256::new();
    h.update(operator(call).as_bytes());
    h.update([0]);
    h.update(key.as_bytes());
    hex(&h.finalize())
}

fn micros(d: Duration) -> i64 {
    i64::try_from(d.as_micros()).unwrap_or(i64::MAX)
}

/// The pending body of a claim: the fingerprint and this attempt's fencing token.
fn pending_body(fp: &str, token: &str) -> String {
    json!({"state": "pending", "fp": fp, "token": token}).to_string()
}

/// The fencing token a pending (or kept, for provenance) body carries. Production fencing is the
/// body-exact compare-and-swap on the pending record, which subsumes the token check; these two
/// helpers state the claim machine the tests pin.
#[cfg(test)]
fn token_of(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()?
        .get("token")?
        .as_str()
        .map(str::to_owned)
}

/// Whether `body` is still the pending record of the attempt holding `token`.
#[cfg(test)]
fn owns(body: &str, token: &str) -> bool {
    token_of(body).as_deref() == Some(token)
}

/// A hash of who may see a stored answer: the operator, its read-only flag and its binding set.
/// Binding order is not part of a principal's authority, so the descriptors are sorted.
fn fingerprint_auth(person: &str, read_only: bool, descriptors: &[String]) -> String {
    let mut sorted: Vec<&String> = descriptors.iter().collect();
    sorted.sort();
    let mut h = Sha256::new();
    h.update(person.as_bytes());
    h.update([0]);
    h.update(read_only.to_string().as_bytes());
    for d in sorted {
        h.update([1]);
        h.update(d.as_bytes());
    }
    hex(&h.finalize())
}

/// The authorization fingerprint of this call's principal (see the module note on replay).
fn auth_of(call: &Call) -> String {
    let descriptors: Vec<String> = call
        .principal
        .bindings
        .iter()
        .map(|b| {
            let role = match &b.role {
                antirion_identity::rbac::Role::Custom(c) => {
                    format!("{}:{}", c.name, c.permissions.join(","))
                }
                r => r.as_str().to_owned(),
            };
            format!("{role}@{}", b.scope)
        })
        .collect();
    fingerprint_auth(call.principal.person(), call.principal.read_only, &descriptors)
}

fn reused() -> AdminError {
    AdminError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "idempotency_key_reused",
        "This Idempotency-Key was used for a different request.",
    )
}

/// Runs `exec` at most once for the call's key, or answers what the first run answered.
pub(crate) async fn run<F, Fut>(call: &Call, path: &str, key: &str, exec: F) -> Result<Response, AdminError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Response, AdminError>>,
{
    let id = record_id(call, key);
    let fp = fingerprint(path, &call.query, &call.body);
    let store = &call.rt.store;
    let unavailable = |e: antirion_store::StoreError| {
        tracing::warn!(error = %e, "an idempotency record could not be read or written");
        AdminError::store_unavailable()
    };
    let waited_until = tokio::time::Instant::now() + PENDING_FOR;
    loop {
        let now = call.rt.now().0;
        let token = antirion_core::RequestId::generate().as_str().to_owned();
        let pending = pending_body(&fp, &token);
        let claim = IdentityRecord {
            kind: KIND.into(),
            id: id.clone(),
            user: operator(call).to_owned(),
            expires_us: Some(now.saturating_add(micros(PENDING_FOR))),
            body: pending.clone(),
        };
        if store.claim_record(claim, now).await.map_err(unavailable)? {
            if let Err(e) = store.purge_expired(KIND, now).await {
                tracing::debug!(error = %e, "expired idempotency records were not purged");
            }
            return first_run(call, &id, &fp, &pending, &token, exec).await;
        }
        let Some(held) = store.record(KIND, &id).await.map_err(unavailable)? else {
            continue;
        };
        let held: Value = serde_json::from_str(&held.body).unwrap_or(Value::Null);
        if held.get("fp").and_then(Value::as_str) != Some(fp.as_str()) {
            return Err(reused());
        }
        if held.get("state").and_then(Value::as_str) == Some("done") {
            return replay(call, &id, &held);
        }
        if tokio::time::Instant::now() >= waited_until {
            return Err(AdminError::store_unavailable());
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn first_run<F, Fut>(
    call: &Call,
    id: &str,
    fp: &str,
    pending: &str,
    token: &str,
    exec: F,
) -> Result<Response, AdminError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Response, AdminError>>,
{
    let resp = match exec().await {
        Ok(r) => r,
        Err(e) if e.status.is_server_error() || matches!(e.status.as_u16(), 401 | 403) => {
            forget(call, id, pending).await;
            return Err(e);
        }
        Err(e) => e.into_response(&call.request_id),
    };
    if resp.status().is_server_error() {
        forget(call, id, pending).await;
        return Ok(resp);
    }
    let (parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_KEPT).await else {
        forget(call, id, pending).await;
        return Err(AdminError::internal());
    };
    let headers: Vec<Value> = parts
        .headers
        .iter()
        .filter(|(k, _)| !NOT_KEPT.contains(&k.as_str()))
        .filter_map(|(k, v)| Some(json!([k.as_str(), v.to_str().ok()?])))
        .collect();
    let sealed = call.rt.sealer.seal(&location(id), &bytes);
    let now = call.rt.now().0;
    match sealed {
        Ok(body) => {
            let done = json!({"state": "done", "fp": fp, "token": token, "auth": auth_of(call),
                              "status": parts.status.as_u16(), "headers": headers, "body": body})
            .to_string();
            // Fenced completion: the done record replaces this attempt's pending body only. A
            // takeover (the claim lapsed and another call claimed the key) has replaced it, so
            // this call's answer reaches its caller but is not kept for replay.
            match call
                .rt
                .store
                .swap_record_expiry(
                    KIND,
                    id,
                    pending,
                    &done,
                    Some(now.saturating_add(micros(ttl(call)))),
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(
                        "an idempotent claim was taken over; the first answer was not kept for replay"
                    );
                }
                Err(e) => tracing::warn!(error = %e, "an idempotent answer could not be kept"),
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "an idempotent answer could not be sealed");
            forget(call, id, pending).await;
        }
    }
    Ok(Response::from_parts(parts, Body::from(bytes)))
}

fn location(id: &str) -> String {
    format!("{KIND}/{id}")
}

/// Releases a claim whose call should be repeatable (a server error, a refused credential), but
/// only while the claim is still this attempt's: a takeover's claim is never released here.
async fn forget(call: &Call, id: &str, pending: &str) {
    if let Err(e) = call.rt.store.delete_record_if_body(KIND, id, pending).await {
        tracing::warn!(error = %e, "an idempotency claim could not be released");
    }
}

fn replay(call: &Call, id: &str, held: &Value) -> Result<Response, AdminError> {
    // The handler authorized the first call, not this one; replay only to the same authority.
    if held.get("auth").and_then(Value::as_str) != Some(auth_of(call).as_str()) {
        return Err(AdminError::forbidden(
            "this Idempotency-Key's answer belongs to a credential with different permissions",
        ));
    }
    let body = held
        .get("body")
        .and_then(Value::as_str)
        .and_then(|b| call.rt.sealer.open(&location(id), b).ok())
        .ok_or_else(AdminError::internal)?;
    let status = held
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|s| u16::try_from(s).ok())
        .and_then(|s| StatusCode::from_u16(s).ok())
        .ok_or_else(AdminError::internal)?;
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    for pair in held
        .get("headers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(k), Some(v)) = (
            pair.get(0).and_then(Value::as_str),
            pair.get(1).and_then(Value::as_str),
        ) else {
            continue;
        };
        if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            resp.headers_mut().append(k, v);
        }
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_visible_ascii_up_to_255() {
        assert!(valid(b"create-key-1"));
        assert!(valid(&[b'a'; 255]));
        assert!(!valid(&[b'a'; 256]));
        assert!(!valid(b""));
        assert!(!valid(b"with space"));
        assert!(!valid("caf\u{e9}".as_bytes()));
    }

    #[test]
    fn the_same_request_has_the_same_fingerprint() {
        let q = vec![("wait".to_owned(), "1s".to_owned())];
        let a = fingerprint("/admin/v1/keys", &q, b"{}");
        assert_eq!(a, fingerprint("/admin/v1/keys", &q, b"{}"));
        assert_ne!(a, fingerprint("/admin/v1/keys", &q, b"{ }"));
        assert_ne!(a, fingerprint("/admin/v1/keys", &[], b"{}"));
        assert_ne!(a, fingerprint("/admin/v1/routes", &q, b"{}"));
        assert_eq!(hex(&[0, 255, 16]), "00ff10");
    }

    #[test]
    fn a_takeover_replaces_the_fencing_token() {
        let first = pending_body("fp", "tok-a");
        let takeover = pending_body("fp", "tok-b");
        assert!(owns(&first, "tok-a"));
        assert!(
            !owns(&takeover, "tok-a"),
            "the first finisher must not write done"
        );
        assert!(owns(&takeover, "tok-b"));
        assert_eq!(token_of("not json"), None);
        assert_eq!(token_of(&pending_body("fp", "tok-a")).as_deref(), Some("tok-a"));
    }

    #[test]
    fn the_authorization_fingerprint_ignores_binding_order_only() {
        let a = vec!["viewer@organization/acme".to_owned(), "ops@gateway".to_owned()];
        let reordered: Vec<String> = a.iter().rev().cloned().collect();
        assert_eq!(
            fingerprint_auth("ada", false, &a),
            fingerprint_auth("ada", false, &reordered)
        );
        assert_ne!(
            fingerprint_auth("ada", false, &a),
            fingerprint_auth("ada", true, &a)
        );
        assert_ne!(
            fingerprint_auth("ada", false, &a),
            fingerprint_auth("bob", false, &a)
        );
        assert_ne!(
            fingerprint_auth("ada", false, &a),
            fingerprint_auth("ada", false, &["viewer@organization/acme".to_owned()])
        );
    }
}
