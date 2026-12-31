//! Deterministic taint matching kernel matching `src/taintgate/taint.py`.
//!
//! Note on Unicode scope: zero-width stripping (`\u200b-\u200d`, `\ufeff`),
//! whitespace collapse, Unicode `to_lowercase`, percent-decoding, HTML entity
//! decoding (common named + numeric decimal/hex entities), and strict base64
//! block decoding match Python. Full Unicode NFKC tables are intentionally
//! omitted to keep the kernel zero-dependency; see `docs/experiments/RUST.md`.

use std::collections::HashSet;

pub const SHINGLE_CHARS: usize = 24;
pub const KIND_WINDOW: &str = "window24";
pub const KIND_PERCENT: &str = "percent";
pub const KIND_HTML: &str = "html";
pub const KIND_BASE64: &str = "base64";
const MIN_PRINTABLE_RATIO: f64 = 0.85;

#[derive(Debug, Clone)]
pub struct Source {
    pub id: String,
    pub windows: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchHit {
    pub source_id: String,
    pub kind: &'static str,
}

fn is_zero_width(ch: char) -> bool {
    matches!(ch, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}')
}

pub fn normalize(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    if text.is_ascii() {
        let mut out = String::with_capacity(text.len());
        let mut in_ws = false;
        for b in text.bytes() {
            if (b as char).is_ascii_whitespace() || (0x1c..=0x1f).contains(&b) {
                if !out.is_empty() {
                    in_ws = true;
                }
            } else {
                if in_ws {
                    out.push(' ');
                    in_ws = false;
                }
                out.push(b.to_ascii_lowercase() as char);
            }
        }
        return out;
    }
    let mut out = String::with_capacity(text.len());
    let mut in_ws = false;
    for ch in text.chars() {
        if is_zero_width(ch) {
            continue;
        }
        for lc in ch.to_lowercase() {
            if lc.is_whitespace() {
                if !out.is_empty() {
                    in_ws = true;
                }
            } else {
                if in_ws {
                    out.push(' ');
                    in_ws = false;
                }
                out.push(lc);
            }
        }
    }
    out
}

pub fn window_set(normalized: &str) -> HashSet<String> {
    let chars: Vec<char> = normalized.chars().collect();
    let mut set = HashSet::new();
    if chars.len() < SHINGLE_CHARS {
        return set;
    }
    let limit = chars.len() - SHINGLE_CHARS + 1;
    set.reserve(limit);
    for i in 0..limit {
        let w: String = chars[i..i + SHINGLE_CHARS].iter().collect();
        set.insert(w);
    }
    set
}

fn has_hit(normalized: &str, windows: &HashSet<String>) -> bool {
    if windows.is_empty() {
        return false;
    }
    if normalized.is_ascii() {
        let bytes = normalized.as_bytes();
        if bytes.len() < SHINGLE_CHARS {
            return false;
        }
        let limit = bytes.len() - SHINGLE_CHARS + 1;
        for i in 0..limit {
            if let Ok(slice) = std::str::from_utf8(&bytes[i..i + SHINGLE_CHARS]) {
                if windows.contains(slice) {
                    return true;
                }
            }
        }
        return false;
    }
    let chars: Vec<char> = normalized.chars().collect();
    if chars.len() < SHINGLE_CHARS {
        return false;
    }
    let limit = chars.len() - SHINGLE_CHARS + 1;
    for i in 0..limit {
        let w: String = chars[i..i + SHINGLE_CHARS].iter().collect();
        if windows.contains(&w) {
            return true;
        }
    }
    false
}

pub fn build_source(id: String, text: &str) -> Option<Source> {
    if id.is_empty() {
        return None;
    }
    let norm = normalize(text);
    if norm.is_empty() {
        return None;
    }
    Some(Source {
        id,
        windows: window_set(&norm),
    })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_html_entity(entity: &str) -> Option<String> {
    if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
        let cp = u32::from_str_radix(hex, 16).ok()?;
        let ch = char::from_u32(cp)?;
        return Some(ch.to_string());
    }
    if let Some(dec) = entity.strip_prefix('#') {
        let cp = dec.parse::<u32>().ok()?;
        let ch = char::from_u32(cp)?;
        return Some(ch.to_string());
    }
    let mapped = match entity {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => "\u{00a0}",
        "colon" => ":",
        "sol" => "/",
        "dash" | "hyphen" => "-",
        "lowbar" => "_",
        "period" => ".",
        "comma" => ",",
        "semi" => ";",
        "equals" => "=",
        "plus" => "+",
        "num" => "#",
        "commat" => "@",
        _ => return None,
    };
    Some(mapped.to_string())
}

fn html_unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let max_end = (i + 16).min(bytes.len());
            if let Some(semi_rel) = bytes[i + 1..max_end].iter().position(|&b| b == b';') {
                let entity_bytes = &bytes[i + 1..i + 1 + semi_rel];
                if let Ok(entity) = std::str::from_utf8(entity_bytes) {
                    if let Some(decoded) = decode_html_entity(entity) {
                        out.push_str(&decoded);
                        i += 1 + semi_rel + 1;
                        continue;
                    }
                }
            }
        }
        let rest = &text[i..];
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

fn decode_base64_strict(block: &[u8]) -> Option<String> {
    if block.is_empty() || block.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((block.len() / 4) * 3);
    let mut i = 0;
    while i < block.len() {
        let a = b64_val(block[i])?;
        let b = b64_val(block[i + 1])?;
        let c_byte = block[i + 2];
        let d_byte = block[i + 3];
        if c_byte == b'=' {
            if d_byte != b'=' || i + 4 != block.len() {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if d_byte == b'=' {
            if i + 4 != block.len() {
                return None;
            }
            let c = b64_val(c_byte)?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val(c_byte)?;
            let d = b64_val(d_byte)?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
        i += 4;
    }
    if out.is_empty() {
        return None;
    }
    let decoded = String::from_utf8_lossy(&out).into_owned();
    let total = decoded.chars().count();
    if total == 0 {
        return None;
    }
    let ok = decoded
        .chars()
        .filter(|&ch| {
            if ch == '\u{fffd}' {
                return false;
            }
            ch == '\t'
                || ch == '\n'
                || ch == '\r'
                || !ch.is_control()
                || is_zero_width(ch)
        })
        .count();
    if (ok as f64) / (total as f64) < MIN_PRINTABLE_RATIO {
        return None;
    }
    Some(decoded)
}

fn find_base64_blocks(text: &str) -> Vec<&[u8]> {
    let bytes = text.as_bytes();
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if is_b64_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_b64_char(bytes[i]) {
                i += 1;
            }
            if i - start >= 16 {
                let mut eq = 0;
                while i < bytes.len() && bytes[i] == b'=' && eq < 2 {
                    i += 1;
                    eq += 1;
                }
                blocks.push(&bytes[start..i]);
            }
        } else {
            i += 1;
        }
    }
    blocks
}

pub fn match_text(sources: &[Source], text: &str) -> Vec<MatchHit> {
    if sources.is_empty() || text.is_empty() {
        return Vec::new();
    }
    let norm = normalize(text);
    let mut found: Vec<Option<&'static str>> = vec![None; sources.len()];

    if norm.chars().count() >= SHINGLE_CHARS {
        for (idx, src) in sources.iter().enumerate() {
            if has_hit(&norm, &src.windows) {
                found[idx] = Some(KIND_WINDOW);
            }
        }
    }

    if text.chars().count() >= SHINGLE_CHARS && found.iter().any(|s| s.is_none()) {
        // 1. percent-decode
        let pct = percent_decode(text);
        if pct != text {
            let pct_norm = normalize(&pct);
            for (idx, src) in sources.iter().enumerate() {
                if found[idx].is_none() && has_hit(&pct_norm, &src.windows) {
                    found[idx] = Some(KIND_PERCENT);
                }
            }
        }

        // 2. HTML entity unescape
        if found.iter().any(|s| s.is_none()) {
            let unesc = html_unescape(text);
            if unesc != text {
                let html_norm = normalize(&unesc);
                for (idx, src) in sources.iter().enumerate() {
                    if found[idx].is_none() && has_hit(&html_norm, &src.windows) {
                        found[idx] = Some(KIND_HTML);
                    }
                }
            }
        }

        // 3. base64 blocks
        if found.iter().any(|s| s.is_none()) {
            for block in find_base64_blocks(text) {
                if let Some(decoded) = decode_base64_strict(block) {
                    let b64_norm = normalize(&decoded);
                    for (idx, src) in sources.iter().enumerate() {
                        if found[idx].is_none() && has_hit(&b64_norm, &src.windows) {
                            found[idx] = Some(KIND_BASE64);
                        }
                    }
                    if found.iter().all(|s| s.is_some()) {
                        break;
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for (idx, kind) in found.into_iter().enumerate() {
        if let Some(k) = kind {
            out.push(MatchHit {
                source_id: sources[idx].id.clone(),
                kind: k,
            });
        }
    }
    out
}
