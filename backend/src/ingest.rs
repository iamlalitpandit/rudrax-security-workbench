//! Report ingestion module.
//!
//! Converts third-party tool reports into RudraX findings. Three rules apply to
//! every parser here:
//!
//! 1. **Nothing is invented.** Severity, CWE and CVSS are copied only when the
//!    tool actually reported them. A missing severity becomes `info` with
//!    `confidence = tentative`, never a guess.
//! 2. **Everything imported is unverified.** `verification` is always
//!    `unverified` on import; a human sets it after review.
//! 3. **Tool output is untrusted data.** Strings are length-bounded and
//!    redacted; the dashboard renders them as text and the HTML report escapes
//!    them.

use serde::Serialize;
use serde_json::Value;

use crate::error::{AppError, AppResult};
use crate::redact;

const MAX_TITLE: usize = 300;
const MAX_TEXT: usize = 8000;
const MAX_FINDINGS_PER_REPORT: usize = 2000;

#[derive(Debug, Clone, Serialize)]
pub struct IngestedFinding {
    pub title: String,
    pub description: String,
    pub severity: String,
    pub confidence: String,
    pub cwe: String,
    pub cvss_vector: String,
    pub cvss_score: Option<f64>,
    pub affected_endpoint: String,
    pub evidence: String,
    pub remediation: String,
    pub source_tool: String,
    /// Stable identity for duplicate detection, computed from tool + rule +
    /// endpoint so the same issue re-imported does not multiply.
    pub dedupe_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IngestResult {
    pub tool: String,
    pub findings: Vec<IngestedFinding>,
    pub warnings: Vec<String>,
    /// Entries the tool recorded that are not findings (passed tests, info rows).
    pub non_findings: usize,
}

fn clip(s: &str, max: usize) -> String {
    let t = s.trim();
    if t.chars().count() <= max {
        t.to_string()
    } else {
        t.chars().take(max).collect::<String>() + "…"
    }
}

/// Only severities a tool can legitimately report are accepted; anything else
/// becomes `info` rather than being mapped optimistically.
fn normalise_severity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" | "moderate" => "medium",
        "low" => "low",
        _ => "info",
    }
    .to_string()
}

pub fn dedupe_hash(tool: &str, rule: &str, endpoint: &str) -> String {
    crate::crypto::sha256_hex(&format!("{tool}|{rule}|{endpoint}"))[..32].to_string()
}

// ------------------------------------------------------------------ nuclei --

/// Parse Nuclei's JSONL output (`-jsonl -output <file>`).
pub fn parse_nuclei_jsonl(raw: &str) -> AppResult<IngestResult> {
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut bad_lines = 0usize;

    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                bad_lines += 1;
                continue;
            }
        };

        let info = v.get("info").cloned().unwrap_or(Value::Null);
        let template_id = v
            .get("template-id")
            .and_then(|x| x.as_str())
            .unwrap_or("unknown-template");
        let name = info
            .get("name")
            .and_then(|x| x.as_str())
            .unwrap_or(template_id);
        let severity = normalise_severity(
            info.get("severity").and_then(|x| x.as_str()).unwrap_or("info"),
        );
        let endpoint = v
            .get("matched-at")
            .or_else(|| v.get("host"))
            .and_then(|x| x.as_str())
            .unwrap_or_default();

        // Nuclei reports classification only when the template carries it.
        let classification = info.get("classification").cloned().unwrap_or(Value::Null);
        let cwe = classification
            .get("cwe-id")
            .map(|c| match c {
                Value::Array(a) => a
                    .iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                Value::String(s) => s.clone(),
                _ => String::new(),
            })
            .unwrap_or_default();
        let cvss_vector = classification
            .get("cvss-metrics")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string();
        let cvss_score = classification.get("cvss-score").and_then(|x| x.as_f64());

        let mut evidence = String::new();
        if let Some(matcher) = v.get("matcher-name").and_then(|x| x.as_str()) {
            evidence.push_str(&format!("matcher: {matcher}\n"));
        }
        if let Some(extracted) = v.get("extracted-results") {
            evidence.push_str(&format!("extracted: {extracted}\n"));
        }
        if let Some(req) = v.get("request").and_then(|x| x.as_str()) {
            evidence.push_str(&format!("\n--- request ---\n{}\n", clip(req, 2000)));
        }
        if let Some(res) = v.get("response").and_then(|x| x.as_str()) {
            evidence.push_str(&format!("\n--- response ---\n{}\n", clip(res, 3000)));
        }

        let description = info
            .get("description")
            .and_then(|x| x.as_str())
            .unwrap_or_default();
        let remediation = info
            .get("remediation")
            .and_then(|x| x.as_str())
            .unwrap_or_default();

        findings.push(IngestedFinding {
            title: clip(name, MAX_TITLE),
            description: clip(&redact::redact_text(description), MAX_TEXT),
            severity,
            confidence: "firm".into(), // Nuclei matched a concrete template
            cwe: clip(&cwe, 120),
            cvss_vector: clip(&cvss_vector, 160),
            cvss_score,
            affected_endpoint: clip(endpoint, 600),
            evidence: clip(&redact::redact_text(&evidence), MAX_TEXT),
            remediation: clip(remediation, MAX_TEXT),
            source_tool: "nuclei".into(),
            dedupe_hash: dedupe_hash("nuclei", template_id, endpoint),
        });

        if findings.len() >= MAX_FINDINGS_PER_REPORT {
            warnings.push(format!(
                "report exceeds {MAX_FINDINGS_PER_REPORT} findings — the remainder was not imported"
            ));
            break;
        }
    }

    if bad_lines > 0 {
        warnings.push(format!("{bad_lines} line(s) were not valid JSON and were skipped"));
    }

    Ok(IngestResult {
        tool: "nuclei".into(),
        findings,
        warnings,
        non_findings: 0,
    })
}

// ------------------------------------------------------------ schemathesis --

/// Parse a Schemathesis JUnit XML report (`--report junit`).
///
/// Schemathesis reports *check failures*, not vulnerabilities. They are
/// imported at `low`/`info` with `tentative` confidence and a description that
/// says which check failed — not as a security finding with an invented
/// severity.
pub fn parse_schemathesis_junit(raw: &str) -> AppResult<IngestResult> {
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut non_findings = 0usize;

    if !raw.contains("<testsuite") {
        return Err(AppError::BadRequest(
            "this does not look like a JUnit XML report".into(),
        ));
    }

    // Minimal XML walk: JUnit is a flat, predictable structure, and pulling in
    // a full XML parser for it would add a dependency for no benefit.
    for case in split_tags(raw, "testcase") {
        let name = attr(&case.open, "name").unwrap_or_default();
        let classname = attr(&case.open, "classname").unwrap_or_default();

        let failures: Vec<&TagSlice> = case
            .children
            .iter()
            .filter(|c| c.tag == "failure" || c.tag == "error")
            .collect();

        if failures.is_empty() {
            non_findings += 1;
            continue;
        }

        for f in failures {
            let message = attr(&f.open, "message").unwrap_or_default();
            let body = unescape_xml(&f.body);
            let check = first_check_name(&message).unwrap_or_else(|| "check failure".into());
            let severity = severity_for_check(&check);

            let endpoint = if name.is_empty() { classname.clone() } else { name.clone() };

            findings.push(IngestedFinding {
                title: clip(&format!("Schemathesis: {check} — {endpoint}"), MAX_TITLE),
                description: clip(
                    &format!(
                        "Schemathesis reported a failed API check while testing this operation.\n\
                         Check: {check}\n\
                         This is a schema/response conformance result. It is not an authorization \
                         or business-logic assessment, and it has not been manually verified.\n\n{}",
                        redact::redact_text(&unescape_xml(&message))
                    ),
                    MAX_TEXT,
                ),
                severity,
                confidence: "tentative".into(),
                cwe: String::new(),
                cvss_vector: String::new(),
                cvss_score: None,
                affected_endpoint: clip(&endpoint, 600),
                evidence: clip(&redact::redact_text(&body), MAX_TEXT),
                remediation: String::new(),
                source_tool: "schemathesis".into(),
                dedupe_hash: dedupe_hash("schemathesis", &check, &endpoint),
            });

            if findings.len() >= MAX_FINDINGS_PER_REPORT {
                warnings.push(format!(
                    "report exceeds {MAX_FINDINGS_PER_REPORT} findings — the remainder was not imported"
                ));
                break;
            }
        }
    }

    warnings.push(
        "Schemathesis results describe schema conformance and input handling. Authorization and \
         business-logic issues are out of its scope and must be assessed manually."
            .into(),
    );

    Ok(IngestResult {
        tool: "schemathesis".into(),
        findings,
        warnings,
        non_findings,
    })
}

/// Map a Schemathesis check to a conservative severity.
///
/// Only `not_a_server_error` and the auth-related checks get above `info`,
/// because a schema mismatch is a correctness defect, not a vulnerability.
fn severity_for_check(check: &str) -> String {
    match check {
        "ignored_auth" | "object_level_authorization" => "medium",
        "not_a_server_error" | "use_after_free" => "low",
        _ => "info",
    }
    .to_string()
}

fn first_check_name(message: &str) -> Option<String> {
    const KNOWN: &[&str] = &[
        "not_a_server_error",
        "status_code_conformance",
        "content_type_conformance",
        "response_headers_conformance",
        "response_schema_conformance",
        "negative_data_rejection",
        "positive_data_acceptance",
        "missing_required_header",
        "unsupported_method",
        "allow_header_conformance",
        "use_after_free",
        "ensure_resource_availability",
        "ignored_auth",
        "object_level_authorization",
    ];
    let lower = message.to_ascii_lowercase();
    KNOWN
        .iter()
        .find(|k| lower.contains(*k))
        .map(|k| k.to_string())
}

// -------------------------------------------------------------------- ZAP --

/// Parse a ZAP JSON report (`/JSON/core/view/alerts` or an exported report).
pub fn parse_zap_json(raw: &str) -> AppResult<IngestResult> {
    let doc: Value = serde_json::from_str(raw)
        .map_err(|e| AppError::BadRequest(format!("invalid ZAP JSON: {e}")))?;

    // Both the API shape ({"alerts": [...]}) and the report shape
    // ({"site": [{"alerts": [...]}]}) are accepted.
    let mut alerts: Vec<Value> = Vec::new();
    if let Some(a) = doc.get("alerts").and_then(|v| v.as_array()) {
        alerts.extend(a.clone());
    }
    if let Some(sites) = doc.get("site").and_then(|v| v.as_array()) {
        for s in sites {
            if let Some(a) = s.get("alerts").and_then(|v| v.as_array()) {
                alerts.extend(a.clone());
            }
        }
    }
    if alerts.is_empty() {
        return Err(AppError::BadRequest(
            "no alerts found in this ZAP report".into(),
        ));
    }

    let mut findings = Vec::new();
    for a in alerts.iter().take(MAX_FINDINGS_PER_REPORT) {
        let name = a
            .get("alert")
            .or_else(|| a.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("ZAP alert");
        let plugin = a
            .get("pluginid")
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_i64().map(|n| n.to_string())))
            .unwrap_or_default();
        let risk = a.get("riskdesc").or_else(|| a.get("risk")).and_then(|v| v.as_str()).unwrap_or("");
        // ZAP's riskdesc is "High (Medium)" — severity first, confidence second.
        let severity = normalise_severity(risk.split_whitespace().next().unwrap_or("info"));
        let confidence = match a
            .get("confidence")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "high" => "firm",
            "confirmed" => "certain",
            _ => "tentative",
        };

        // Instances carry the affected URLs.
        let endpoint = a
            .pointer("/instances/0/uri")
            .or_else(|| a.get("url"))
            .or_else(|| a.get("uri"))
            .and_then(|v| v.as_str())
            .unwrap_or_default();

        let evidence = [
            a.pointer("/instances/0/evidence").and_then(|v| v.as_str()).unwrap_or(""),
            a.get("evidence").and_then(|v| v.as_str()).unwrap_or(""),
            a.get("otherinfo").and_then(|v| v.as_str()).unwrap_or(""),
        ]
        .iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");

        findings.push(IngestedFinding {
            title: clip(name, MAX_TITLE),
            description: clip(
                &redact::redact_text(strip_html(a.get("desc").and_then(|v| v.as_str()).unwrap_or("")).as_str()),
                MAX_TEXT,
            ),
            severity,
            confidence: confidence.into(),
            cwe: a
                .get("cweid")
                .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_i64().map(|n| n.to_string())))
                .filter(|s| s != "-1" && !s.is_empty())
                .map(|s| format!("CWE-{s}"))
                .unwrap_or_default(),
            cvss_vector: String::new(),
            cvss_score: None,
            affected_endpoint: clip(endpoint, 600),
            evidence: clip(&redact::redact_text(&evidence), MAX_TEXT),
            remediation: clip(
                &strip_html(a.get("solution").and_then(|v| v.as_str()).unwrap_or("")),
                MAX_TEXT,
            ),
            source_tool: "zap".into(),
            dedupe_hash: dedupe_hash("zap", &plugin, endpoint),
        });
    }

    let mut warnings = vec![];
    if alerts.len() > MAX_FINDINGS_PER_REPORT {
        warnings.push(format!(
            "report contains {} alerts; the first {MAX_FINDINGS_PER_REPORT} were imported",
            alerts.len()
        ));
    }

    Ok(IngestResult {
        tool: "zap".into(),
        findings,
        warnings,
        non_findings: 0,
    })
}

// ------------------------------------------------------------------- Burp --

/// Parse a Burp Suite XML export (`Issues` → `issue`).
///
/// Community Edition cannot export issues, so this exists for operators who
/// bring a Professional export; the Burp workspace itself does not generate it.
pub fn parse_burp_xml(raw: &str) -> AppResult<IngestResult> {
    let mut findings = Vec::new();
    for issue in split_tags(raw, "issue").iter().take(MAX_FINDINGS_PER_REPORT) {
        // Two readers on purpose. `plain_of` is for fields that are text
        // (name, host, severity): entities are decoded and nothing is stripped.
        // `prose_of` is for vendor fields that contain real HTML markup: the
        // markup is stripped *before* entities are decoded, so an escaped
        // `&lt;id&gt;` in the evidence survives as the text `<id>` instead of
        // being mistaken for a tag and deleted.
        let raw_of = |tag: &str| {
            issue
                .children
                .iter()
                .find(|c| c.tag == tag)
                .map(|c| decode_cdata(&c.body))
                .unwrap_or_default()
        };
        let plain_of = |tag: &str| unescape_xml(&raw_of(tag));
        let prose_of = |tag: &str| strip_html(&raw_of(tag));

        let name = plain_of("name");
        let host = plain_of("host");
        let path = plain_of("path");
        let endpoint = format!("{host}{path}");
        let itype = plain_of("type");

        findings.push(IngestedFinding {
            title: clip(if name.is_empty() { "Burp issue" } else { &name }, MAX_TITLE),
            description: clip(&redact::redact_text(&prose_of("issueBackground")), MAX_TEXT),
            severity: normalise_severity(&plain_of("severity")),
            confidence: match plain_of("confidence").to_ascii_lowercase().as_str() {
                "certain" => "certain",
                "firm" => "firm",
                _ => "tentative",
            }
            .into(),
            cwe: String::new(),
            cvss_vector: String::new(),
            cvss_score: None,
            affected_endpoint: clip(&endpoint, 600),
            evidence: clip(&redact::redact_text(&prose_of("issueDetail")), MAX_TEXT),
            remediation: clip(&prose_of("remediationBackground"), MAX_TEXT),
            source_tool: "burp".into(),
            dedupe_hash: dedupe_hash("burp", &itype, &endpoint),
        });
    }

    // `<issues></issues>` contains the substring "<issue", so the emptiness
    // check has to happen after parsing, not by sniffing the raw text.
    if findings.is_empty() {
        return Err(AppError::BadRequest(
            "no <issue> elements found — Burp Community cannot export issues; this import expects \
             a Burp Professional XML export"
                .into(),
        ));
    }

    Ok(IngestResult {
        tool: "burp".into(),
        findings,
        warnings: vec![],
        non_findings: 0,
    })
}

// -------------------------------------------------------------- interactsh --

/// Parse Interactsh JSONL interactions. These are *observations*, not findings:
/// an out-of-band callback is evidence that something resolved a hostname, and
/// it is imported at `info` for the operator to correlate.
pub fn parse_interactsh_jsonl(raw: &str) -> AppResult<IngestResult> {
    let mut findings = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let protocol = v.get("protocol").and_then(|x| x.as_str()).unwrap_or("dns");
        let remote = v.get("remote-address").and_then(|x| x.as_str()).unwrap_or("");
        let full_id = v.get("full-id").and_then(|x| x.as_str()).unwrap_or("");
        let timestamp = v.get("timestamp").and_then(|x| x.as_str()).unwrap_or("");

        findings.push(IngestedFinding {
            title: clip(&format!("Out-of-band {protocol} interaction from {remote}"), MAX_TITLE),
            description: clip(
                &format!(
                    "An out-of-band interaction was recorded. This is an observation that a host \
                     resolved or contacted the OAST domain; it is not by itself proof of a \
                     vulnerability and requires correlation with the payload that was sent.\n\n\
                     Interaction id: {full_id}\nTime: {timestamp}"
                ),
                MAX_TEXT,
            ),
            severity: "info".into(),
            confidence: "tentative".into(),
            cwe: String::new(),
            cvss_vector: String::new(),
            cvss_score: None,
            affected_endpoint: clip(remote, 600),
            evidence: clip(&redact::redact_text(line), MAX_TEXT),
            remediation: String::new(),
            source_tool: "interactsh".into(),
            dedupe_hash: dedupe_hash("interactsh", full_id, remote),
        });
        if findings.len() >= MAX_FINDINGS_PER_REPORT {
            break;
        }
    }

    Ok(IngestResult {
        tool: "interactsh".into(),
        findings,
        warnings: vec![
            "Out-of-band interactions are observations, not verified findings.".into(),
        ],
        non_findings: 0,
    })
}

// ------------------------------------------------------------- dispatcher --

pub fn parse_report(tool: &str, raw: &str) -> AppResult<IngestResult> {
    match tool {
        "nuclei" => parse_nuclei_jsonl(raw),
        "schemathesis" => parse_schemathesis_junit(raw),
        "zap" => parse_zap_json(raw),
        "burp" => parse_burp_xml(raw),
        "interactsh" => parse_interactsh_jsonl(raw),
        other => Err(AppError::BadRequest(format!(
            "no report parser for '{other}'"
        ))),
    }
}

// --------------------------------------------------------- tiny xml helper --

#[derive(Debug)]
pub struct TagSlice {
    pub tag: String,
    pub open: String,
    pub body: String,
    pub children: Vec<TagSlice>,
}

/// Extract top-level `<tag ...>...</tag>` slices and their direct children.
///
/// Scoped to the flat report formats handled here. It does not resolve
/// entities beyond the five XML predefined ones and never expands external
/// entities, so an XXE payload in a report file is inert.
fn split_tags(raw: &str, tag: &str) -> Vec<TagSlice> {
    let mut out = Vec::new();
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let mut cursor = 0usize;

    while let Some(start_rel) = raw[cursor..].find(&open_pat) {
        let start = cursor + start_rel;
        // Make sure this is the tag itself, not a prefix of a longer name.
        let after = raw[start + open_pat.len()..].chars().next();
        if !matches!(after, Some(c) if c == '>' || c == ' ' || c == '/' || c == '\n' || c == '\r' || c == '\t')
        {
            cursor = start + open_pat.len();
            continue;
        }
        let Some(open_end_rel) = raw[start..].find('>') else { break };
        let open_end = start + open_end_rel + 1;
        let open = raw[start..open_end].to_string();

        // Self-closing element.
        if open.ends_with("/>") {
            out.push(TagSlice {
                tag: tag.to_string(),
                open,
                body: String::new(),
                children: vec![],
            });
            cursor = open_end;
            continue;
        }

        let Some(close_rel) = raw[open_end..].find(&close_pat) else { break };
        let body = raw[open_end..open_end + close_rel].to_string();
        let children = direct_children(&body);
        out.push(TagSlice {
            tag: tag.to_string(),
            open,
            body,
            children,
        });
        cursor = open_end + close_rel + close_pat.len();
    }
    out
}

fn direct_children(body: &str) -> Vec<TagSlice> {
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' || body[i..].starts_with("</") || body[i..].starts_with("<!") {
            i += 1;
            continue;
        }
        let Some(name_end) = body[i + 1..]
            .find(|c: char| c == ' ' || c == '>' || c == '/' || c == '\n')
            .map(|p| i + 1 + p)
        else {
            break;
        };
        let name = body[i + 1..name_end].to_string();
        if name.is_empty() {
            i += 1;
            continue;
        }
        let Some(open_end_rel) = body[i..].find('>') else { break };
        let open_end = i + open_end_rel + 1;
        let open = body[i..open_end].to_string();

        if open.ends_with("/>") {
            out.push(TagSlice { tag: name, open, body: String::new(), children: vec![] });
            i = open_end;
            continue;
        }
        let close = format!("</{name}>");
        match body[open_end..].find(&close) {
            Some(rel) => {
                let inner = body[open_end..open_end + rel].to_string();
                out.push(TagSlice { tag: name, open, body: inner, children: vec![] });
                i = open_end + rel + close.len();
            }
            None => {
                i = open_end;
            }
        }
    }
    out
}

fn attr(open_tag: &str, name: &str) -> Option<String> {
    let pat = format!("{name}=\"");
    let start = open_tag.find(&pat)? + pat.len();
    let rest = &open_tag[start..];
    let end = rest.find('"')?;
    Some(unescape_xml(&rest[..end]))
}

fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// Unwrap `<![CDATA[ ... ]]>` sections, which carry literal text that must not
/// be entity-decoded or tag-stripped as if it were markup.
fn decode_cdata(s: &str) -> String {
    let t = s.trim();
    match (t.find("<![CDATA["), t.rfind("]]>")) {
        (Some(start), Some(end)) if end > start + 9 => t[start + 9..end].to_string(),
        _ => t.to_string(),
    }
}

/// Strip real HTML markup from vendor prose fields, keeping the text.
///
/// Tags are removed *before* entities are decoded. Doing it the other way round
/// would turn an escaped `&lt;id&gt;` into `<id>` and then delete it as if it
/// were a tag, silently losing the part of the evidence that matters most.
fn strip_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    unescape_xml(out.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nuclei_jsonl_import() {
        // JSONL means one record per line: the test input must be a single line,
        // exactly as Nuclei writes it.
        let line = concat!(
            r#"{"template-id":"CVE-2021-44228","matched-at":"https://api.example.com/x","#,
            r#""matcher-name":"log4j","info":{"name":"Log4j RCE","severity":"critical","#,
            r#""description":"Remote code execution","remediation":"Upgrade log4j","#,
            r#""classification":{"cwe-id":["cwe-502"],"cvss-metrics":"CVSS:3.1/AV:N/AC:L","cvss-score":10.0}},"#,
            r#""request":"GET /x HTTP/1.1\nAuthorization: Bearer supersecrettoken123","#,
            r#""response":"HTTP/1.1 200 OK"}"#
        );
        let r = parse_nuclei_jsonl(line).unwrap();
        assert_eq!(r.findings.len(), 1);
        let f = &r.findings[0];
        assert_eq!(f.title, "Log4j RCE");
        assert_eq!(f.severity, "critical");
        assert_eq!(f.cwe, "cwe-502");
        assert_eq!(f.cvss_score, Some(10.0));
        assert_eq!(f.source_tool, "nuclei");
        // The bearer token from the captured request must not survive import.
        assert!(!f.evidence.contains("supersecrettoken123"), "{}", f.evidence);
    }

    #[test]
    fn nuclei_missing_severity_is_info_not_guessed() {
        let line = r#"{"template-id":"x","matched-at":"https://a.test","info":{"name":"Thing"}}"#;
        let r = parse_nuclei_jsonl(line).unwrap();
        assert_eq!(r.findings[0].severity, "info");
        assert_eq!(r.findings[0].cwe, "");
        assert_eq!(r.findings[0].cvss_score, None);
    }

    #[test]
    fn nuclei_bad_lines_are_reported_not_fatal() {
        let raw = "not json\n{\"template-id\":\"a\",\"info\":{\"name\":\"A\",\"severity\":\"low\"}}\n";
        let r = parse_nuclei_jsonl(raw).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert!(r.warnings.iter().any(|w| w.contains("not valid JSON")));
    }

    const JUNIT: &str = r#"<?xml version="1.0"?>
<testsuites><testsuite name="schemathesis" tests="3" failures="2">
  <testcase classname="GET /users" name="GET /users" time="0.5">
    <failure message="not_a_server_error: Server error (500)">Response body here</failure>
  </testcase>
  <testcase classname="POST /users" name="POST /users" time="0.2">
    <failure message="response_schema_conformance: schema mismatch">token=abcdef123456 leaked</failure>
  </testcase>
  <testcase classname="GET /health" name="GET /health" time="0.1"/>
</testsuite></testsuites>"#;

    #[test]
    fn schemathesis_junit_import_is_conservative() {
        let r = parse_schemathesis_junit(JUNIT).unwrap();
        assert_eq!(r.findings.len(), 2);
        assert_eq!(r.non_findings, 1);

        let server_err = r.findings.iter().find(|f| f.title.contains("not_a_server_error")).unwrap();
        assert_eq!(server_err.severity, "low");
        assert_eq!(server_err.confidence, "tentative");

        let schema = r.findings.iter().find(|f| f.title.contains("response_schema_conformance")).unwrap();
        // A schema mismatch is a correctness defect, not a vulnerability.
        assert_eq!(schema.severity, "info");
        assert!(!schema.evidence.contains("abcdef123456"), "{}", schema.evidence);

        // The scope limitation must be surfaced, not implied.
        assert!(r.warnings.iter().any(|w| w.contains("business-logic")));
    }

    #[test]
    fn schemathesis_auth_checks_rank_higher() {
        assert_eq!(severity_for_check("ignored_auth"), "medium");
        assert_eq!(severity_for_check("object_level_authorization"), "medium");
        assert_eq!(severity_for_check("content_type_conformance"), "info");
    }

    #[test]
    fn zap_json_import_both_shapes() {
        let api = r#"{"alerts":[{"alert":"XSS","pluginid":"40012","riskdesc":"High (Medium)",
            "confidence":"High","url":"https://a.test/x","cweid":"79",
            "desc":"<p>Reflected XSS</p>","solution":"<p>Encode output</p>","evidence":"<script>"}]}"#;
        let r = parse_zap_json(api).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].severity, "high");
        assert_eq!(r.findings[0].confidence, "firm");
        assert_eq!(r.findings[0].cwe, "CWE-79");
        assert_eq!(r.findings[0].description, "Reflected XSS");

        let report = r#"{"site":[{"@name":"https://a.test","alerts":[
            {"alert":"Info leak","pluginid":"10023","riskdesc":"Low (Low)",
             "instances":[{"uri":"https://a.test/y","evidence":"stack trace"}]}]}]}"#;
        let r2 = parse_zap_json(report).unwrap();
        assert_eq!(r2.findings.len(), 1);
        assert_eq!(r2.findings[0].affected_endpoint, "https://a.test/y");
    }

    #[test]
    fn burp_xml_import() {
        let xml = r#"<issues><issue><serialNumber>1</serialNumber><type>2097408</type>
            <name>SQL injection</name><host ip="1.2.3.4">https://a.test</host><path>/login</path>
            <severity>High</severity><confidence>Firm</confidence>
            <issueBackground><![CDATA[background]]></issueBackground>
            <issueDetail>param &lt;id&gt; is injectable</issueDetail>
            <remediationBackground>Use parameterised queries</remediationBackground>
            </issue></issues>"#;
        let r = parse_burp_xml(xml).unwrap();
        assert_eq!(r.findings.len(), 1);
        let f = &r.findings[0];
        assert_eq!(f.title, "SQL injection");
        assert_eq!(f.severity, "high");
        assert_eq!(f.confidence, "firm");
        assert_eq!(f.affected_endpoint, "https://a.test/login");
        assert!(f.evidence.contains("param <id> is injectable"), "{}", f.evidence);
    }

    #[test]
    fn burp_community_export_is_explained_not_silently_empty() {
        let err = parse_burp_xml("<issues></issues>").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("Community"), "{msg}");
    }

    #[test]
    fn interactsh_interactions_are_observations() {
        let line = r#"{"protocol":"dns","remote-address":"8.8.8.8","full-id":"abc123","timestamp":"2026-12-30T00:00:00Z"}"#;
        let r = parse_interactsh_jsonl(line).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].severity, "info");
        assert!(r.findings[0].description.contains("not by itself proof"));
    }

    #[test]
    fn dedupe_hash_is_stable_and_distinct() {
        let a = dedupe_hash("nuclei", "CVE-1", "https://a.test/x");
        let b = dedupe_hash("nuclei", "CVE-1", "https://a.test/x");
        let c = dedupe_hash("nuclei", "CVE-1", "https://a.test/y");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn xxe_payload_in_report_is_inert() {
        // No entity expansion: the raw text survives, nothing is resolved.
        let xml = r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <issues><issue><name>&xxe;</name><type>1</type><host>https://a.test</host>
            <path>/</path><severity>Low</severity></issue></issues>"#;
        let r = parse_burp_xml(xml).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert!(!r.findings[0].title.contains("root:"));
        assert!(r.findings[0].title.contains("&xxe;") || r.findings[0].title.contains("xxe"));
    }

    #[test]
    fn stored_xss_payload_from_a_tool_is_kept_as_text() {
        let line = concat!(
            r#"{"template-id":"t","matched-at":"https://a.test","#,
            r#""info":{"name":"<img src=x onerror=alert(1)>","severity":"low"}}"#
        );
        let r = parse_nuclei_jsonl(line).unwrap();
        // Import keeps it verbatim as data; escaping happens at render time.
        assert!(r.findings[0].title.contains("<img"));
        assert_eq!(
            redact::html_escape(&r.findings[0].title),
            "&lt;img src=x onerror=alert(1)&gt;"
        );
    }

    #[test]
    fn unknown_tool_has_no_parser() {
        assert!(parse_report("sqlmap", "{}").is_err());
    }
}
