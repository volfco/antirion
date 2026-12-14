//! Upstream URLs: the base URL's path joined with the operation path, the base query merged with
//! the operation's parameters, and the placeholders filled in.

use crate::sigv4::uri_encode;

/// Substitutes `{name}` placeholders.
pub(crate) fn fill(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = template.to_owned();
    for (k, v) in vars {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

/// The model id as one path segment. A bare `.` or `..` would survive
/// encoding as a dot segment, so its dots are encoded.
pub(crate) fn segment(model: &str) -> String {
    if matches!(model, "." | "..") {
        return "%2E".repeat(model.len());
    }
    uri_encode(model)
}

fn workers_ai_segment(s: &str) -> String {
    if matches!(s, "." | "..") {
        return "%2E".repeat(s.len());
    }
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'@') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Workers AI `POST .../ai/run/{model}`: keep `/` and `@` as Cloudflare routes them; encode other bytes per segment.
pub(crate) fn workers_ai_model_path(model: &str) -> String {
    if model.is_empty() {
        return String::new();
    }
    model
        .split('/')
        .map(workers_ai_segment)
        .collect::<Vec<_>>()
        .join("/")
}

/// `base` (scheme, host, path; its query kept) + `path` + the operation's `query`, which replaces
/// same-named base parameters.
pub(crate) fn join(base: &str, path: &str, query: &[(&str, &str)]) -> String {
    let (base, base_query) = match base.split_once('?') {
        Some((b, q)) => (b, q),
        None => (base, ""),
    };
    let mut url = format!("{}{}", base.trim_end_matches('/'), path);
    let mut params: Vec<String> = base_query
        .split('&')
        .filter(|p| !p.is_empty())
        .filter(|p| {
            let name = p.split('=').next().unwrap_or_default();
            !query.iter().any(|(k, _)| *k == name)
        })
        .map(str::to_owned)
        .collect();
    params.extend(query.iter().map(|(k, v)| format!("{k}={}", uri_encode(v))));
    if !params.is_empty() {
        url.push('?');
        url.push_str(&params.join("&"));
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_paths_and_queries() {
        assert_eq!(
            join("https://h/v1/", "/chat/completions", &[]),
            "https://h/v1/chat/completions"
        );
        assert_eq!(
            join(
                "https://h/x?alt=json&k=1",
                "/m:streamGenerateContent",
                &[("alt", "sse")]
            ),
            "https://h/x/m:streamGenerateContent?k=1&alt=sse"
        );
        assert_eq!(segment("anthropic.claude-v1:0"), "anthropic.claude-v1%3A0");
        assert_eq!(segment("arn:aws:x/y"), "arn%3Aaws%3Ax%2Fy");
        assert_eq!(segment("."), "%2E");
        assert_eq!(segment(".."), "%2E%2E");
        assert_eq!(segment("a..b"), "a..b");
        assert_eq!(workers_ai_model_path(".."), "%2E%2E");
        assert_eq!(workers_ai_model_path("@cf/../x"), "@cf/%2E%2E/x");
        assert_eq!(
            workers_ai_model_path("@cf/cloudflare/clef-flash"),
            "@cf/cloudflare/clef-flash"
        );
        assert_eq!(
            workers_ai_model_path("@cf/meta/llama-3.1-8b-instruct"),
            "@cf/meta/llama-3.1-8b-instruct"
        );
        assert_eq!(
            fill(
                "https://bedrock-runtime.{region}.amazonaws.com",
                &[("region", "eu-west-1")]
            ),
            "https://bedrock-runtime.eu-west-1.amazonaws.com"
        );
    }
}
