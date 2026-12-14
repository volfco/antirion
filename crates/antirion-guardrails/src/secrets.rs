//! Secret detectors: case-sensitive patterns that must not touch a key character on either side,
//! and the PEM private-key block found by its armour lines.

use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use regex::Regex;

use crate::pattern::Span;

/// A credential detector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detector {
    OpenaiKey,
    AnthropicKey,
    AwsAccessKey,
    GithubToken,
    SlackToken,
    GoogleApiKey,
    StripeKey,
    Jwt,
    PemPrivateKey,
    GithubPat,
    SlackAppToken,
}

pub(crate) const ALL: [Detector; 11] = [
    Detector::OpenaiKey,
    Detector::AnthropicKey,
    Detector::AwsAccessKey,
    Detector::GithubToken,
    Detector::SlackToken,
    Detector::GoogleApiKey,
    Detector::StripeKey,
    Detector::Jwt,
    Detector::PemPrivateKey,
    Detector::GithubPat,
    Detector::SlackAppToken,
];

const PEM_BODY_MAX: usize = 16384;

static PATTERNS: LazyLock<Vec<(Detector, Regex)>> = LazyLock::new(|| {
    [
        (Detector::AnthropicKey, r"sk-ant-[A-Za-z0-9_-]{20,200}"),
        (
            Detector::OpenaiKey,
            r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,200}",
        ),
        (Detector::AwsAccessKey, r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
        (Detector::GithubToken, r"gh[pousr]_[A-Za-z0-9]{36,251}"),
        (Detector::GithubPat, r"github_pat_[A-Za-z0-9_]{22,255}"),
        (
            Detector::SlackAppToken,
            r"xapp-[0-9]+-[A-Za-z0-9]{2,20}-[A-Za-z0-9-]{10,100}",
        ),
        (Detector::SlackToken, r"xox[abposr]-[A-Za-z0-9-]{10,250}"),
        (Detector::GoogleApiKey, r"AIza[0-9A-Za-z_-]{35}"),
        (Detector::StripeKey, r"[rs]k_(?:live|test)_[0-9A-Za-z]{16,247}"),
        (
            Detector::Jwt,
            r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,}",
        ),
    ]
    .into_iter()
    .filter_map(|(d, p)| Regex::new(p).ok().map(|r| (d, r)))
    .collect()
});

static PEM_BEGIN: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----").ok());
static PEM_END: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"-----END [A-Z ]{0,20}PRIVATE KEY-----").ok());

fn key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

impl Detector {
    pub(crate) fn parse(s: &str) -> Option<Detector> {
        ALL.into_iter().find(|d| d.name() == s)
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Detector::OpenaiKey => "openai_key",
            Detector::AnthropicKey => "anthropic_key",
            Detector::AwsAccessKey => "aws_access_key",
            Detector::GithubToken => "github_token",
            Detector::SlackToken => "slack_token",
            Detector::GoogleApiKey => "google_api_key",
            Detector::StripeKey => "stripe_key",
            Detector::Jwt => "jwt",
            Detector::PemPrivateKey => "pem_private_key",
            Detector::GithubPat => "github_pat",
            Detector::SlackAppToken => "slack_app_token",
        }
    }

    /// The longest match in code points; `None` for `jwt`, which is unbounded.
    #[must_use]
    pub const fn max_len(self) -> Option<usize> {
        match self {
            Detector::OpenaiKey => Some(213),
            Detector::AnthropicKey => Some(207),
            Detector::AwsAccessKey => Some(20),
            Detector::GithubToken | Detector::SlackToken | Detector::StripeKey => Some(255),
            Detector::GithubPat | Detector::SlackAppToken => Some(255),
            Detector::GoogleApiKey => Some(39),
            Detector::Jwt => None,
            Detector::PemPrivateKey => Some(16448),
        }
    }

    fn span(self, start: usize, end: usize) -> Span {
        Span {
            start,
            end,
            label: self.name().to_ascii_uppercase(),
        }
    }

    /// Every occurrence of this credential in `text`.
    pub(crate) fn spans(self, text: &str) -> Vec<Span> {
        if self == Detector::PemPrivateKey {
            return pem(text).into_iter().map(|(s, e)| self.span(s, e)).collect();
        }
        let Some((_, re)) = PATTERNS.iter().find(|(d, _)| *d == self) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut at = 0;
        while at <= text.len() {
            let Some(m) = re.find_at(text, at) else { break };
            let before = text.get(..m.start()).and_then(|s| s.chars().next_back());
            let after = text.get(m.end()..).and_then(|s| s.chars().next());
            if before.is_some_and(key_char) || after.is_some_and(key_char) {
                at = crate::pattern::next_boundary(text, m.start());
                continue;
            }
            out.push(self.span(m.start(), m.end()));
            at = m.end();
        }
        out
    }
}

/// The settings of a `secrets` guardrail.
#[derive(Clone, Debug, PartialEq)]
pub struct SecretRules {
    pub detectors: Vec<Detector>,
    /// Also detect high-entropy tokens of at least this many bits per character.
    pub min_entropy: Option<f64>,
}

/// The shortest token the entropy detector considers.
const MIN_TOKEN: usize = 20;
/// The label of a match that is a well-formed gateway virtual key.
pub const GATEWAY_KEY: &str = "ANTIRION_KEY";
/// The label of a high-entropy token.
pub const HIGH_ENTROPY: &str = "HIGH_ENTROPY";

/// Decode-then-scan bounds: the shortest encoded token considered, how many candidates one text
/// may present, and the largest decoded text examined.
const ENCODED_MIN_B64: usize = 20;
const ENCODED_MIN_HEX: usize = 32;
const ENCODED_MAX_CANDIDATES: usize = 64;
const ENCODED_MAX_DECODED: usize = 4096;

fn b64_body(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Relabels spans whose matched text is a gateway virtual key.
fn relabel_gateway(text: &str, spans: &mut [Span]) {
    for s in spans.iter_mut() {
        if text.get(s.start..s.end).is_some_and(|m| gateway_kid(m).is_some()) {
            GATEWAY_KEY.clone_into(&mut s.label);
        }
    }
}

fn base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// The Shannon entropy of an ASCII token, in bits per character.
fn entropy(token: &[u8]) -> f64 {
    let mut counts = [0u32; 128];
    for b in token {
        if let Some(c) = counts.get_mut(usize::from(*b)) {
            *c += 1;
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let n = token.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = f64::from(*c) / n;
            -p * p.log2()
        })
        .sum()
}

/// Runs of at least [`MIN_TOKEN`] base64url characters whose entropy reaches `min`.
fn entropic(text: &str, min: f64) -> Vec<Span> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes.get(i).copied().is_some_and(base64url) {
            i += 1;
            continue;
        }
        let start = i;
        while bytes.get(i).copied().is_some_and(base64url) {
            i += 1;
        }
        if let Some(token) = bytes.get(start..i)
            && token.len() >= MIN_TOKEN
            && entropy(token) >= min
        {
            out.push(Span {
                start,
                end: i,
                label: HIGH_ENTROPY.to_owned(),
            });
        }
    }
    out
}

/// The key id of a well-formed gateway virtual key.
#[must_use]
pub fn gateway_kid(matched: &str) -> Option<String> {
    let c = antirion_identity::keyfmt::Credential::parse(matched)?;
    (c.plane() == antirion_identity::keyfmt::Plane::Data).then(|| c.kid().to_owned())
}

impl SecretRules {
    /// Every credential in `text`; a match that is a gateway virtual key is labelled as one.
    /// Bounded encoded candidates are decoded and scanned with the same detectors (see
    /// `encoded_spans`): this decode-then-scan lives in the secrets path only, not in PII.
    #[must_use]
    pub fn spans(&self, text: &str) -> Vec<Span> {
        let mut out = self.detector_spans(text);
        if let Some(min) = self.min_entropy {
            let mut found = entropic(text, min);
            relabel_gateway(text, &mut found);
            out.extend(found);
        }
        out.extend(self.encoded_spans(text));
        out
    }

    /// The configured detectors over one text (no entropy rule, no decoding).
    fn detector_spans(&self, text: &str) -> Vec<Span> {
        let mut out: Vec<Span> = self.detectors.iter().flat_map(|d| d.spans(text)).collect();
        relabel_gateway(text, &mut out);
        out
    }

    /// Decode-then-scan: base64-looking tokens (standard and URL alphabets) and hex tokens are
    /// decoded and the detector patterns run over the decoded text. A hit reports the whole
    /// encoded token in `text`, labelled with the inner detector plus `_B64` or `_HEX`, so the
    /// finding detail notes the encoded form while its category stays the inner match's.
    /// Bounded to [`ENCODED_MAX_CANDIDATES`] candidates and [`ENCODED_MAX_DECODED`] decoded bytes
    /// per candidate; one level of decoding only.
    fn encoded_spans(&self, text: &str) -> Vec<Span> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut candidates = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if !bytes.get(i).copied().is_some_and(b64_body) {
                i += 1;
                continue;
            }
            let start = i;
            while bytes.get(i).copied().is_some_and(b64_body) {
                i += 1;
            }
            let body_end = i;
            while bytes.get(i).copied() == Some(b'=') {
                i += 1;
            }
            let body = bytes.get(start..body_end).unwrap_or_default();
            let whole = i - start;
            let hex = body_end == i && body.iter().all(|b| hex_value(*b).is_some());
            let candidate = (hex && body.len() >= ENCODED_MIN_HEX) || (!hex && whole >= ENCODED_MIN_B64);
            if !candidate {
                continue;
            }
            if candidates >= ENCODED_MAX_CANDIDATES {
                break;
            }
            candidates += 1;
            let decoded = if hex { decode_hex(body) } else { decode_b64(body) };
            let Some(decoded) = decoded.filter(|d| d.len() <= ENCODED_MAX_DECODED) else {
                continue;
            };
            let decoded_text = String::from_utf8_lossy(&decoded);
            let Some(inner) = self
                .detector_spans(&decoded_text)
                .into_iter()
                .min_by_key(|s| (s.start, s.end))
            else {
                continue;
            };
            let suffix = if hex { "_HEX" } else { "_B64" };
            let mut label = inner.label;
            label.push_str(suffix);
            out.push(Span { start, end: i, label });
        }
        out
    }

    /// The longest match in code points; `None` when unbounded. An encoded match spans its whole
    /// token in the original text, and a token may carry up to [`ENCODED_MAX_DECODED`] decoded
    /// bytes before the secret inside it, so the bound is the longest token the scan considers
    /// (hex: two characters per decoded byte). Streaming selection relies on this: a holdback
    /// shorter than it cannot keep an encoded token's prefix unreleased.
    #[must_use]
    pub fn max_len(&self) -> Option<usize> {
        if self.min_entropy.is_some() {
            return None;
        }
        let base = self
            .detectors
            .iter()
            .map(|d| d.max_len())
            .try_fold(0, |m, l| l.map(|l| m.max(l)))?;
        if self.detectors.is_empty() {
            Some(0)
        } else {
            Some(base.max(ENCODED_MAX_DECODED * 2))
        }
    }
}

/// Hex pairs to bytes; `None` for an odd length or a token whose decoded size exceeds the cap.
fn decode_hex(body: &[u8]) -> Option<Vec<u8>> {
    if !body.len().is_multiple_of(2) || body.len() > ENCODED_MAX_DECODED * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() / 2);
    let (pairs, _) = body.as_chunks::<2>();
    for [hi_b, lo_b] in pairs {
        out.push((hex_value(*hi_b)? << 4) | hex_value(*lo_b)?);
    }
    Some(out)
}

/// Base64 (standard or URL alphabet, padding already excluded) to bytes; `None` when the token
/// mixes alphabets, will not decode, or decodes past the cap.
fn decode_b64(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() > (ENCODED_MAX_DECODED + 2) * 4 / 3 {
        return None;
    }
    let standard = body.iter().any(|b| matches!(b, b'+' | b'/'));
    let url = body.iter().any(|b| matches!(b, b'-' | b'_'));
    if standard && url {
        return None;
    }
    if url {
        URL_SAFE_NO_PAD.decode(body).ok()
    } else {
        STANDARD_NO_PAD.decode(body).ok()
    }
}

/// PEM private-key blocks: an armour line, at most 16 KiB of body, the matching end line.
fn pem(text: &str) -> Vec<(usize, usize)> {
    let (Some(begin), Some(end)) = (PEM_BEGIN.as_ref(), PEM_END.as_ref()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(b) = text.get(at..).and_then(|t| begin.find(t)) {
        let start = at + b.start();
        let body_from = at + b.end();
        let window_end = text
            .get(body_from..)
            .map(|t| {
                t.char_indices()
                    .nth(PEM_BODY_MAX)
                    .map_or(text.len(), |(i, _)| body_from + i)
            })
            .unwrap_or(text.len());
        // The end marker is bounded by the window, so the search is one bounded pass per begin.
        let window = text.get(body_from..window_end).unwrap_or("");
        let found = end.find(window).filter(|e| body_from + e.start() <= window_end);
        match found {
            Some(e) => {
                out.push((start, body_from + e.end()));
                at = body_from + e.end();
            }
            None => at = body_from,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fine_grained_pats_and_slack_app_tokens_are_detected() {
        let cases = [
            (Detector::GithubPat, "github_pat_Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3"),
            (
                Detector::SlackAppToken,
                "xapp-1-A12345-1916891221198-49868a25ab3ff6983c56cc9b5fd11122",
            ),
        ];
        for (d, t) in cases {
            let spans = d.spans(t);
            assert_eq!(spans.len(), 1, "{} missed {}", d.name(), t);
        }
    }

    #[test]
    fn detectors_find_their_credentials_within_boundaries() {
        let cases = [
            (Detector::AwsAccessKey, "AKIAIOSFODNN7EXAMPLE"),
            (Detector::OpenaiKey, "sk-proj-Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3"),
            (
                Detector::AnthropicKey,
                "sk-ant-api03-Zx9_Zx9_Zx9_Zx9_Zx9_Zx9_Zx9_Zx9_",
            ),
            (Detector::SlackToken, "xoxb-1234567890-abcdefghij"),
            (Detector::StripeKey, "sk_live_4eC39HqLyjWDarjtT1zdp7dc"),
        ];
        for (d, v) in cases {
            let text = format!("use {v} here");
            let spans = d.spans(&text);
            assert_eq!(spans.len(), 1, "{d:?}");
            assert_eq!(&text[spans[0].start..spans[0].end], v);
        }
        for t in [
            "xAKIAIOSFODNN7EXAMPLE",
            "AKIAIOSFODNN7EXAMPLE_",
            "AKIAIOSFODNN7EXAMPL",
        ] {
            assert!(
                Detector::AwsAccessKey.spans(&format!("k {t} k")).is_empty(),
                "{t}"
            );
        }
    }

    #[test]
    fn high_entropy_tokens_and_gateway_keys_are_found() {
        let rules = SecretRules {
            detectors: vec![Detector::OpenaiKey],
            min_entropy: Some(3.5),
        };
        let text = "token Zq8xK2pW9mN4vB7cR1tY6uJ3 and internationalization_rules ok";
        let spans = rules.spans(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "Zq8xK2pW9mN4vB7cR1tY6uJ3");
        assert_eq!(spans[0].label, HIGH_ENTROPY);
        assert!(entropy(b"aaaaaaaaaaaaaaaaaaaaaaaa") < 0.1);
        let key =
            antirion_identity::keyfmt::Credential::generate(antirion_identity::keyfmt::Plane::Data).unwrap();
        let leak = format!("my key is {} thanks", key.expose());
        let found = rules.spans(&leak);
        assert!(
            !found.is_empty() && found.iter().all(|s| s.label == GATEWAY_KEY),
            "{found:?}"
        );
        assert_eq!(gateway_kid(key.expose()).as_deref(), Some(key.kid()));
        let mut broken = key.expose().to_owned();
        let last = broken.pop().unwrap();
        broken.push(if last == 'x' { 'y' } else { 'x' });
        assert!(gateway_kid(&broken).is_none(), "a wrong checksum is not a key");
    }

    #[test]
    fn encoded_secrets_are_found_by_decoding_bounded_candidates() {
        use base64::engine::general_purpose::STANDARD;

        let openai = SecretRules {
            detectors: vec![Detector::OpenaiKey],
            min_entropy: None,
        };
        let secret = "sk-proj-Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3";
        // Standard and URL-safe base64 of a secret-bearing text; the URL token carries `-`/`_`.
        let payload = format!("?>>{secret}");
        let standard = STANDARD.encode(&payload);
        let url_token = standard.replace('+', "-").replace('/', "_");
        assert!(url_token.contains('-') || url_token.contains('_'), "{url_token}");
        for token in [&standard, &url_token] {
            let text = format!("config: {token} done");
            let spans = openai.spans(&text);
            assert_eq!(spans.len(), 1, "{token}");
            assert_eq!(&text[spans[0].start..spans[0].end], token.as_str());
            assert_eq!(spans[0].label, "OPENAI_KEY_B64");
        }
        // A hex token decodes the same way, with its own suffix.
        let aws = SecretRules {
            detectors: vec![Detector::AwsAccessKey],
            min_entropy: None,
        };
        let hex_token: String = "AKIAIOSFODNN7EXAMPLE"
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        let text = format!("k {hex_token} k");
        let spans = aws.spans(&text);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].label, "AWS_ACCESS_KEY_HEX");
        assert_eq!(&text[spans[0].start..spans[0].end], hex_token.as_str());
        // Harmless encoded text and an over-cap decoded text stay unreported.
        let harmless = STANDARD.encode("hello world, this text carries no credential at all");
        assert!(openai.spans(&format!("x {harmless} y")).is_empty());
        let oversized = STANDARD.encode(format!("{}{secret}", "a".repeat(5000)));
        assert!(openai.spans(&format!("x {oversized} y")).is_empty());
    }

    #[test]
    fn encoded_candidates_are_capped_per_text() {
        use base64::engine::general_purpose::STANDARD;

        let rules = SecretRules {
            detectors: vec![Detector::OpenaiKey],
            min_entropy: None,
        };
        let token = STANDARD.encode("sk-proj-Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3Ab3");
        let text = vec![token.as_str(); 70].join(" ");
        assert_eq!(rules.spans(&text).len(), ENCODED_MAX_CANDIDATES);
    }

    #[test]
    fn encoded_matches_count_toward_the_window_bound() {
        let bounded = SecretRules {
            detectors: vec![Detector::OpenaiKey],
            min_entropy: None,
        };
        assert_eq!(bounded.max_len(), Some(ENCODED_MAX_DECODED * 2));
        let jwt = SecretRules {
            detectors: vec![Detector::Jwt],
            min_entropy: None,
        };
        assert_eq!(jwt.max_len(), None);
        let none = SecretRules {
            detectors: vec![],
            min_entropy: None,
        };
        assert_eq!(none.max_len(), Some(0));
    }

    #[test]
    fn pem_blocks_span_the_armour() {
        let text = "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\nb";
        let spans = Detector::PemPrivateKey.spans(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], &text[2..text.len() - 2]);
    }
}
