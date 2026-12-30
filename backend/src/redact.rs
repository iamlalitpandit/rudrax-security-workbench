//! Secret redaction for reports, audit detail and the UI.
//!
//! RudraX stores raw request/response evidence because a pentest needs it, but
//! anything leaving the evidence view (reports, audit log, tool launch detail)
//! passes through here first. The rules are deliberately conservative: it is
//! better to mask a harmless header than to publish a session token.

use serde_json::{Map, Value};

/// Header names whose value is always masked.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "x-csrf-token",
    "x-xsrf-token",
    "api-key",
    "apikey",
    "x-amz-security-token",
    "x-goog-api-key",
    "private-token",
    "x-refresh-token",
];

/// JSON/body field names whose value is always masked.
const SENSITIVE_FIELDS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "client_secret",
    "private_key",
    "session",
    "sessionid",
    "jwt",
    "authorization",
    "totp_secret",
    "recovery_code",
    "value_enc",
    "password_hash",
    "credential",
];

pub fn is_sensitive_header(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.iter().any(|h| *h == n)
}

fn is_sensitive_field(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    SENSITIVE_FIELDS.iter().any(|f| n == *f || n.contains(f))
}

/// Mask a value but keep enough shape for an analyst to tell two tokens apart.
pub fn mask(value: &str) -> String {
    let v = value.trim();
    if v.is_empty() {
        return String::new();
    }
    // Keep the auth scheme visible: "Bearer <redacted:len=…>".
    if let Some((scheme, rest)) = v.split_once(' ') {
        let s = scheme.to_ascii_lowercase();
        if matches!(s.as_str(), "bearer" | "basic" | "digest" | "token" | "negotiate") {
            return format!("{scheme} [redacted:{} chars]", rest.trim().chars().count());
        }
    }
    format!("[redacted:{} chars]", v.chars().count())
}

/// Redact a header map represented as a JSON object.
pub fn redact_headers(headers: &Value) -> Value {
    match headers {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_header(k) {
                    let masked = v.as_str().map(mask).unwrap_or_else(|| "[redacted]".into());
                    out.insert(k.clone(), Value::String(masked));
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Recursively redact a JSON document by field name.
pub fn redact_json(value: &Value) -> Value {
    redact_json_depth(value, 0)
}

fn redact_json_depth(value: &Value, depth: usize) -> Value {
    if depth > 24 {
        return Value::String("[truncated: nesting too deep]".into());
    }
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_field(k) || is_sensitive_header(k) {
                    let masked = match v {
                        Value::String(s) => Value::String(mask(s)),
                        Value::Null => Value::Null,
                        _ => Value::String("[redacted]".into()),
                    };
                    out.insert(k.clone(), masked);
                } else {
                    out.insert(k.clone(), redact_json_depth(v, depth + 1));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items.iter().map(|v| redact_json_depth(v, depth + 1)).collect(),
        ),
        other => other.clone(),
    }
}

/// Redact obvious secrets inside an opaque text body (tool output, raw bodies).
///
/// This is a best-effort pass for report export: it catches `key=value` and
/// `"key": "value"` shapes plus bare JWTs. It is not a guarantee, and the UI
/// says so where raw evidence is shown.
pub fn redact_text(input: &str) -> String {
    use once_cell::sync::Lazy;
    use regex::Regex;

    // A whole header line is masked to end-of-line, because a `key=value`
    // pattern stops at the first space: on `Authorization: Bearer <token>` it
    // would mask only the word `Bearer` and leave the token in the text.
    static HEADER_LINE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r#"(?i)^([ \t]*)(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-session-token|x-csrf-token|x-xsrf-token|x-refresh-token|x-amz-security-token|x-goog-api-key|api-key|apikey|private-token)([ \t]*:[ \t]*)(.+)$"#,
        )
        .expect("static regex")
    });
    static KV: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r#"(?i)\b(password|passwd|secret|token|access_token|refresh_token|api[_-]?key|client_secret|private_key|authorization|cookie)\b(\s*[:=]\s*)("?)([^"&\s,;}]{4,})("?)"#,
        )
        .expect("static regex")
    });
    static JWT: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
            .expect("static regex")
    });

    // Line by line, and exactly one pass per line. Running both patterns over
    // the same text would let the second one re-match the first one's output
    // and mangle the placeholders.
    let mut out = String::with_capacity(input.len() + 32);
    for (i, raw_line) in input.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let (line, cr) = match raw_line.strip_suffix('\r') {
            Some(stripped) => (stripped, true),
            None => (raw_line, false),
        };

        if let Some(c) = HEADER_LINE.captures(line) {
            out.push_str(&c[1]);
            out.push_str(&c[2]);
            out.push_str(&c[3]);
            out.push_str(&mask(&c[4]));
        } else {
            let step = KV.replace_all(line, |c: &regex::Captures| {
                format!(
                    "{}{}{}[redacted:{} chars]{}",
                    &c[1],
                    &c[2],
                    &c[3],
                    c[4].chars().count(),
                    &c[5]
                )
            });
            out.push_str(&JWT.replace_all(&step, "[redacted:jwt]"));
        }

        if cr {
            out.push('\r');
        }
    }
    out
}

/// Escape untrusted tool output for safe inclusion in generated HTML reports.
/// The dashboard itself renders everything as text nodes; this covers the
/// report path where we build HTML ourselves.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '/' => out.push_str("&#x2F;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn headers_are_masked_but_scheme_is_kept() {
        let h = json!({"Authorization": "Bearer abc.def.ghi", "Accept": "application/json"});
        let r = redact_headers(&h);
        assert_eq!(r["Accept"], "application/json");
        assert_eq!(r["Authorization"], "Bearer [redacted:11 chars]");
    }

    #[test]
    fn nested_json_fields_are_masked() {
        let v = json!({"user": {"name": "a", "password": "hunter2"}, "list": [{"api_key": "k12345"}]});
        let r = redact_json(&v);
        assert_eq!(r["user"]["name"], "a");
        assert_eq!(r["user"]["password"], "[redacted:7 chars]");
        assert_eq!(r["list"][0]["api_key"], "[redacted:6 chars]");
    }

    #[test]
    fn text_kv_and_jwt_are_masked() {
        let t = "password=hunter2 and token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij";
        let r = redact_text(t);
        assert!(!r.contains("hunter2"), "{r}");
        assert!(r.contains("[redacted:jwt]") || r.contains("[redacted:"), "{r}");
    }

    #[test]
    fn html_escaping_blocks_script_injection() {
        let out = html_escape("<script>alert(1)</script>");
        assert!(!out.contains('<'));
        assert!(out.contains("&lt;script&gt;"));
    }

    #[test]
    fn empty_values_stay_empty() {
        assert_eq!(mask(""), "");
    }

    #[test]
    fn captured_request_headers_do_not_leak_the_token() {
        // Regression: a `key=value` pattern stops at whitespace, so it masked
        // only the `Bearer` scheme and left the token itself in the text.
        let captured = "GET /x HTTP/1.1\nHost: api.example.com\n\
                        Authorization: Bearer supersecrettoken123\n\
                        Cookie: session=abcdef123456; theme=dark\n";
        let r = redact_text(captured);
        assert!(!r.contains("supersecrettoken123"), "{r}");
        assert!(!r.contains("abcdef123456"), "{r}");
        // Non-sensitive headers survive so the evidence stays readable.
        assert!(r.contains("Host: api.example.com"), "{r}");
        assert!(r.contains("GET /x HTTP/1.1"), "{r}");
        // The scheme stays visible for triage.
        assert!(r.contains("Bearer [redacted:"), "{r}");
    }

    #[test]
    fn header_redaction_is_case_insensitive_and_anchored_per_line() {
        let r = redact_text("authorization: Token deadbeefcafe\nX-Api-Key: k-123456789\n");
        assert!(!r.contains("deadbeefcafe"), "{r}");
        assert!(!r.contains("k-123456789"), "{r}");
    }
}
