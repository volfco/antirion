//! Normalization for detector matching: zero-width/format characters are stripped and Unicode NFKC
//! is applied to a copy of the text, so confusable spellings (fullwidth forms, ligatures, a keyword
//! split by zero-width marks) cannot evade a detector. The original text is never changed: a span
//! found in the normalized copy maps back to the original byte range that produced it, so evidence
//! and redaction still operate on the original. This is the single point through which every
//! in-process detector sees text (`runner::spans_in`); networked checks receive the original text.

use std::borrow::Cow;

use unicode_normalization::IsNormalized;
use unicode_normalization::char::{canonical_combining_class, compose, decompose_compatible};

/// Zero-width and format characters a segment may hide a match behind (U+200B..U+200F, U+FEFF,
/// U+00AD, U+2060).
fn is_format(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{FEFF}' | '\u{00AD}' | '\u{2060}')
}

/// One normalized character and the original byte range that produced it.
#[derive(Clone, Copy, Debug)]
struct Entry {
    /// Byte offset of this character in the normalized text.
    norm_at: usize,
    orig_start: usize,
    orig_end: usize,
}

/// Text prepared for matching, with the map back to the original.
#[derive(Clone, Debug)]
pub(crate) struct Normalized<'a> {
    pub text: Cow<'a, str>,
    entries: Vec<Entry>,
    orig_len: usize,
}

impl Normalized<'_> {
    /// Whether the text needed no change (ASCII, or already NFKC with no format characters).
    pub(crate) fn is_identity(&self) -> bool {
        self.entries.is_empty()
    }

    /// The original byte range covering the normalized range `start..end`. A range touching an
    /// end of the normalized text extends to that end of the original, so a trailing stripped
    /// character cannot make a still-growing match look confirmed.
    pub(crate) fn map_span(&self, start: usize, end: usize) -> (usize, usize) {
        if self.is_identity() {
            return (start, end);
        }
        let norm_len = self.text.len();
        if start >= norm_len {
            return (self.orig_len, self.orig_len);
        }
        let first = self
            .entries
            .iter()
            .find(|e| e.norm_at == start)
            .or_else(|| self.entries.iter().find(|e| e.norm_at > start))
            .map_or(self.orig_len, |e| e.orig_start);
        let orig_start = if start == 0 { 0 } else { first };
        if end <= start {
            return (orig_start, orig_start);
        }
        let orig_end = if end >= norm_len {
            self.orig_len
        } else {
            self.entries
                .iter()
                .rev()
                .find(|e| e.norm_at < end && e.norm_at >= start)
                .map_or(orig_start, |e| e.orig_end)
        };
        (orig_start, orig_end)
    }

    /// The original byte offset of a normalized byte boundary (a character boundary in the
    /// normalized text): used to measure a holdback in normalized code points.
    pub(crate) fn to_original(&self, norm_byte: usize) -> usize {
        if norm_byte == 0 {
            return 0;
        }
        if self.is_identity() {
            return norm_byte.min(self.orig_len);
        }
        if norm_byte >= self.text.len() {
            return self.orig_len;
        }
        self.entries
            .iter()
            .find(|e| e.norm_at == norm_byte)
            .map_or(self.orig_len, |e| e.orig_start)
    }
}

/// `text` ready for matching: the borrowed original when it is already in matching form, else a
/// normalized copy with its map back.
pub(crate) fn normalize(text: &str) -> Normalized<'_> {
    if text.is_ascii()
        || (!text.chars().any(is_format)
            && unicode_normalization::is_nfkc_quick(text.chars()) == IsNormalized::Yes)
    {
        return Normalized {
            text: Cow::Borrowed(text),
            entries: Vec::new(),
            orig_len: text.len(),
        };
    }
    // Compatibility decomposition of every kept character, each inheriting its original range.
    let mut decomposed: Vec<(char, usize, usize)> = Vec::with_capacity(text.len());
    for (at, c) in text.char_indices() {
        if is_format(c) {
            continue;
        }
        let end = at + c.len_utf8();
        decompose_compatible(c, |d| decomposed.push((d, at, end)));
    }
    // Canonical ordering: a combining character bubbles left past higher-class marks, never past
    // a starter (class 0).
    for i in 1..decomposed.len() {
        let mut j = i;
        while j > 0 {
            let prev = decomposed
                .get(j - 1)
                .map_or(0, |(c, _, _)| canonical_combining_class(*c));
            let cur = decomposed
                .get(j)
                .map_or(0, |(c, _, _)| canonical_combining_class(*c));
            if cur == 0 || prev == 0 || prev <= cur {
                break;
            }
            decomposed.swap(j - 1, j);
            j -= 1;
        }
    }
    // Canonical composition: a character that is not blocked from the last starter and composes
    // with it replaces that starter, extending its original range over both characters.
    let mut composed: Vec<(char, usize, usize)> = Vec::with_capacity(decomposed.len());
    for (c, start, end) in decomposed {
        let class = canonical_combining_class(c);
        let starter = composed
            .iter()
            .rposition(|(s, _, _)| canonical_combining_class(*s) == 0);
        let merged = starter.and_then(|at| {
            let blocked = composed.get(at + 1..).is_some_and(|rest| {
                rest.iter().any(|(x, _, _)| {
                    let xc = canonical_combining_class(*x);
                    xc == 0 || xc >= class
                })
            });
            if blocked {
                return None;
            }
            let base = composed.get(at).map_or(c, |(s, _, _)| *s);
            let joined = compose(base, c)?;
            let slot = composed.get_mut(at)?;
            slot.0 = joined;
            slot.2 = end;
            Some(())
        });
        if merged.is_none() {
            composed.push((c, start, end));
        }
    }
    let mut norm_text = String::with_capacity(text.len());
    let mut entries = Vec::with_capacity(composed.len());
    for (c, orig_start, orig_end) in composed {
        entries.push(Entry {
            norm_at: norm_text.len(),
            orig_start,
            orig_end,
        });
        norm_text.push(c);
    }
    Normalized {
        text: Cow::Owned(norm_text),
        entries,
        orig_len: text.len(),
    }
}

#[cfg(test)]
mod tests {
    use unicode_normalization::UnicodeNormalization;

    use super::*;

    #[test]
    fn the_copy_is_nfkc_and_the_map_covers_the_original() {
        for sample in [
            "ｓｋ-ｐｒｏｊ-abc",
            "ﬁle the paperwork",
            "e\u{301}cole",
            "cafe\u{301} and \u{212b}ngstr\u{00f6}m",
            "½ price",
            "\u{1100}\u{1161}\u{11a8} hangul",
            "a\u{331}\u{327}b marks out of order",
        ] {
            let n = normalize(sample);
            let expected: String = sample
                .chars()
                .filter(|c| !is_format(*c))
                .collect::<String>()
                .nfkc()
                .collect();
            assert_eq!(n.text.as_ref(), expected, "{sample:?}");
        }
        // A match in the normalized copy maps to the original range, interior format
        // characters included.
        let text = "say forb\u{200b}idden now";
        let n = normalize(text);
        let at = n.text.find("forbidden").expect("normalized match");
        let (start, end) = n.map_span(at, at + "forbidden".len());
        assert_eq!(&text[start..end], "forb\u{200b}idden");
        // A match at the very end extends over trailing stripped characters.
        let text = "end forb\u{feff}idden\u{200b}";
        let n = normalize(text);
        let at = n.text.find("forbidden").expect("normalized match");
        let (start, end) = n.map_span(at, at + "forbidden".len());
        assert_eq!(&text[start..end], "forb\u{feff}idden\u{200b}");
        // Fullwidth folds to ASCII and maps whole original characters.
        let text = "x\u{ff53}\u{ff4b}\u{ff0d}1y";
        let n = normalize(text);
        assert_eq!(n.text.as_ref(), "xsk-1y");
        assert_eq!(n.map_span(1, 4), (1, "x\u{ff53}\u{ff4b}\u{ff0d}".len()));
    }

    #[test]
    fn plain_ascii_and_normalized_text_are_untouched() {
        for text in ["plain ascii text", "caf\u{00e9} d\u{00e9}j\u{00e0} vu"] {
            let n = normalize(text);
            assert!(n.is_identity(), "{text:?}");
            assert_eq!(n.map_span(2, 5), (2, 5));
            assert_eq!(n.to_original(3), 3);
        }
    }
}
