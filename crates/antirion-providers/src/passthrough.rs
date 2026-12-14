//! Requests forwarded under an explicit passthrough mount: the client's method, path below the
//! mount, query and body, sent to the provider's base URL with the provider's own credential.

use std::sync::Arc;
use std::time::Duration;

use antirion_egress::{OutboundRequest, Payload, TrustClass};
use http::{HeaderMap, Method, Uri};

use crate::{BuildError, DeploymentRt, UpstreamAuth};

/// Wait for a passthrough answer's head. No timeout is exposed on
/// `ProviderRt` or the egress policy. The pipeline's mount timers bound the
/// head wait and the streamed body against the resilience policy and the
/// client's read timeout, so this bound only stops a stalled egress wait
/// from holding the request for ever; it stays long for streaming mounts.
const PASSTHROUGH_RESPONSE_TIMEOUT: Duration = Duration::from_secs(86_400 * 365);

/// A `.`/`..` segment in `path`, percent-encoded dots included. Such a
/// segment would let the joined URL escape the provider base.
fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|seg| {
        let seg = seg.replace("%2e", ".").replace("%2E", ".");
        matches!(seg.as_str(), "." | "..")
    })
}

/// What a passthrough request forwards.
#[derive(Debug)]
pub struct Forward<'a> {
    pub method: Method,
    /// The path below the mount's prefix (empty or starting with `/`).
    pub path: &'a str,
    /// The client's query string, unchanged.
    pub query: Option<&'a str>,
    pub headers: HeaderMap,
    pub body: Payload,
    pub connect_timeout: Option<Duration>,
}

/// `base` joined with `path`, a leading `/v1` of `path` not repeated when the base already ends in
/// `/v1`, then the base's query and the client's.
fn url(base: &str, path: &str, query: Option<&str>) -> String {
    let (base, base_query) = base.split_once('?').unwrap_or((base, ""));
    let base = base.trim_end_matches('/');
    let path = match path.strip_prefix("/v1") {
        Some(rest) if base.ends_with("/v1") && (rest.is_empty() || rest.starts_with('/')) => rest,
        _ => path,
    };
    let mut out = format!("{base}{path}");
    let queries: Vec<&str> = [base_query, query.unwrap_or_default()]
        .into_iter()
        .filter(|q| !q.is_empty())
        .collect();
    if !queries.is_empty() {
        out.push('?');
        out.push_str(&queries.join("&"));
    }
    out
}

impl DeploymentRt {
    /// The upstream request of a passthrough mount on this deployment's provider: its static key
    /// in the type's key header when it has one; [`DeploymentRt::authorize`] adds a token or a
    /// signature.
    pub fn passthrough_request(&self, f: Forward<'_>) -> Result<OutboundRequest, BuildError> {
        let p = &self.provider;
        if let UpstreamAuth::Unsupported(_) = p.auth {
            return Err(BuildError::Unsupported);
        }
        if has_dot_segment(f.path) {
            return Err(BuildError::InvalidUrl);
        }
        let uri: Uri = url(&self.base()?, f.path, f.query)
            .parse()
            .map_err(|_| BuildError::InvalidUrl)?;
        let mut headers = f.headers;
        for (name, value) in p.headers.iter() {
            headers.insert(name.clone(), value.clone());
        }
        if let UpstreamAuth::Header { name, value } = &p.auth {
            headers.insert(name.clone(), value.clone());
        }
        Ok(OutboundRequest {
            method: f.method,
            uri,
            headers,
            body: f.body,
            response_timeout: PASSTHROUGH_RESPONSE_TIMEOUT,
            connect_timeout: f.connect_timeout,
            fresh_connection: false,
            trust: TrustClass::Operator,
            tls: p.tls.clone(),
            policy: Arc::clone(&p.egress),
            resend_when_closed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{has_dot_segment, url};

    #[test]
    fn dot_segments_are_rejected() {
        for bad in ["/v1/../x", "/./x", "/v1/%2e%2e/x", "/v1/%2E./x", ".."] {
            assert!(has_dot_segment(bad), "{bad}");
        }
        for good in ["", "/v1/files", "/v1/a..b", "/v1/%252e%252e"] {
            assert!(!has_dot_segment(good), "{good}");
        }
    }

    #[test]
    fn a_leading_v1_is_not_repeated() {
        assert_eq!(
            url("http://h/up/v1", "/v1/fake_endpoint", Some("x=1")),
            "http://h/up/v1/fake_endpoint?x=1"
        );
        assert_eq!(url("http://h/up/v1/", "/v1", None), "http://h/up/v1");
        assert_eq!(url("http://h/up", "/v1/files", None), "http://h/up/v1/files");
        assert_eq!(
            url("http://h/up/v1", "/v1beta/x", None),
            "http://h/up/v1/v1beta/x"
        );
        assert_eq!(url("http://h/b?k=1", "/x", Some("y=2")), "http://h/b/x?k=1&y=2");
    }
}
