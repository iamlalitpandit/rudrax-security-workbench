//! Report generation: JSON, CSV and standalone HTML.
//!
//! Two rules govern every exported document:
//!
//! 1. **Everything is redacted on the way out.** Evidence stored for analysis
//!    may contain live tokens; a report that leaves the box must not.
//! 2. **Untrusted text is escaped, not sanitised-and-hoped.** Tool output and
//!    operator notes are HTML-escaped when the HTML report is built, and the
//!    document carries a restrictive CSP with no scripts at all.
//!
//! The report also states the engagement's authorization reference and the
//! scope that was in force, because a findings list without that context is not
//! useful evidence.

use serde::Serialize;

use crate::db::{now, Pool};
use crate::error::{AppError, AppResult};
use crate::models::Severity;
use crate::redact;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ReportFinding {
    pub id: i64,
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
    pub verification: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportContext {
    pub project_key: String,
    pub project_name: String,
    pub client: String,
    pub generated_at: String,
    pub generated_by: String,
    pub authorization_reference: String,
    pub authorization_valid_until: String,
    pub authorized_methods: Vec<String>,
    pub scope_include: Vec<String>,
    pub scope_exclude: Vec<String>,
    pub counts: SeverityCounts,
    pub total: usize,
    pub unverified: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub context: ReportContext,
    pub findings: Vec<ReportFinding>,
}

/// Collect everything a report needs, with secrets already masked.
pub async fn build(
    pool: &Pool,
    project_id: i64,
    generated_by: &str,
    min_severity: Option<Severity>,
    include_info: bool,
) -> AppResult<Report> {
    let project: Option<(String, String, String)> =
        sqlx::query_as("SELECT key, name, client FROM projects WHERE id = ?")
            .bind(project_id)
            .fetch_optional(pool)
            .await?;
    let (project_key, project_name, client) = project.ok_or(AppError::NotFound)?;

    let auth = crate::scope::authorization_state(pool, project_id).await?;
    let rules = crate::scope::rules(pool, project_id).await?;

    let rows: Vec<ReportFinding> = sqlx::query_as(
        "SELECT id, title, description, severity, confidence, cwe, cvss_vector, cvss_score,
                affected_endpoint, evidence, remediation, source_tool, verification, status,
                created_at
         FROM findings
         WHERE project_id = ? AND status != 'duplicate'
         ORDER BY CASE severity
            WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
            WHEN 'low' THEN 3 ELSE 4 END, id",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;

    let mut counts = SeverityCounts::default();
    let mut findings = Vec::with_capacity(rows.len());
    let mut unverified = 0usize;

    for mut f in rows {
        let sev = Severity::parse(&f.severity);
        match sev {
            Severity::Critical => counts.critical += 1,
            Severity::High => counts.high += 1,
            Severity::Medium => counts.medium += 1,
            Severity::Low => counts.low += 1,
            Severity::Info => counts.info += 1,
        }
        if let Some(min) = min_severity {
            if sev < min {
                continue;
            }
        }
        if !include_info && sev == Severity::Info {
            continue;
        }
        if f.verification != "verified" {
            unverified += 1;
        }

        // Redaction happens here, once, for every output format.
        f.description = redact::redact_text(&f.description);
        f.evidence = redact::redact_text(&f.evidence);
        f.remediation = redact::redact_text(&f.remediation);
        findings.push(f);
    }

    Ok(Report {
        context: ReportContext {
            project_key,
            project_name,
            client,
            generated_at: now(),
            generated_by: generated_by.to_string(),
            authorization_reference: if auth.present {
                auth.reference
            } else {
                "none recorded".into()
            },
            authorization_valid_until: auth.valid_until,
            authorized_methods: auth.methods,
            scope_include: rules
                .iter()
                .filter(|r| r.effect == "include")
                .map(|r| format!("{} {}", r.kind, r.value))
                .collect(),
            scope_exclude: rules
                .iter()
                .filter(|r| r.effect == "exclude")
                .map(|r| format!("{} {}", r.kind, r.value))
                .collect(),
            counts,
            total: findings.len(),
            unverified,
        },
        findings,
    })
}

pub fn to_json(report: &Report) -> AppResult<String> {
    serde_json::to_string_pretty(report).map_err(AppError::internal)
}

/// CSV export. Fields are quoted and embedded quotes doubled, and a value that
/// begins with a formula character is prefixed so a spreadsheet does not
/// execute tool output as a formula.
pub fn to_csv(report: &Report) -> AppResult<String> {
    let mut out = String::new();
    out.push_str(
        "id,severity,confidence,verification,status,title,endpoint,cwe,cvss_score,source_tool,created_at,remediation\n",
    );
    for f in &report.findings {
        let row = [
            f.id.to_string(),
            f.severity.clone(),
            f.confidence.clone(),
            f.verification.clone(),
            f.status.clone(),
            f.title.clone(),
            f.affected_endpoint.clone(),
            f.cwe.clone(),
            f.cvss_score.map(|s| s.to_string()).unwrap_or_default(),
            f.source_tool.clone(),
            f.created_at.clone(),
            f.remediation.clone(),
        ];
        let line: Vec<String> = row.iter().map(|v| csv_field(v)).collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    Ok(out)
}

fn csv_field(value: &str) -> String {
    // A leading =, +, - or @ makes a spreadsheet treat the cell as a formula.
    let guarded = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

/// Standalone HTML report: no external resources, no scripts, strict CSP.
pub fn to_html(report: &Report) -> String {
    let e = redact::html_escape;
    let c = &report.context;

    let mut rows = String::new();
    for f in &report.findings {
        rows.push_str(&format!(
            r#"<tr class="sev-{sev}">
  <td class="num">{id}</td>
  <td><span class="badge b-{sev}">{sev_label}</span></td>
  <td>{conf}</td>
  <td>{verif}</td>
  <td class="title">{title}</td>
  <td class="mono">{endpoint}</td>
  <td>{cwe}</td>
  <td class="num">{score}</td>
  <td>{tool}</td>
</tr>
<tr class="detail sev-{sev}"><td colspan="9">
  <div class="d-block"><strong>Description</strong><pre>{desc}</pre></div>
  <div class="d-block"><strong>Evidence</strong><pre>{evidence}</pre></div>
  <div class="d-block"><strong>Remediation</strong><pre>{rem}</pre></div>
</td></tr>"#,
            sev = e(&f.severity),
            sev_label = e(&f.severity.to_uppercase()),
            id = f.id,
            conf = e(&f.confidence),
            verif = e(&f.verification),
            title = e(&f.title),
            endpoint = e(&f.affected_endpoint),
            cwe = e(&f.cwe),
            score = f
                .cvss_score
                .map(|s| format!("{s:.1}"))
                .unwrap_or_else(|| "—".into()),
            tool = e(&f.source_tool),
            desc = e(if f.description.is_empty() { "—" } else { &f.description }),
            evidence = e(if f.evidence.is_empty() { "—" } else { &f.evidence }),
            rem = e(if f.remediation.is_empty() { "—" } else { &f.remediation }),
        ));
    }

    let scope_list = |items: &[String]| {
        if items.is_empty() {
            "<li class=\"muted\">none recorded</li>".to_string()
        } else {
            items
                .iter()
                .map(|s| format!("<li class=\"mono\">{}</li>", e(s)))
                .collect::<Vec<_>>()
                .join("")
        }
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>RudraX report — {project}</title>
<style>
:root {{
  --bg:#0b0f14; --panel:#131a23; --line:#1f2a37; --text:#e6edf3; --muted:#8b98a5;
  --crit:#ff4d6d; --high:#ff8c42; --med:#ffd166; --low:#4cc9f0; --info:#8b98a5;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text);
  font:14px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }}
.wrap {{ max-width:1200px; margin:0 auto; padding:32px 20px 80px; }}
h1 {{ font-size:24px; margin:0 0 4px; letter-spacing:-0.01em; }}
h2 {{ font-size:15px; text-transform:uppercase; letter-spacing:0.08em;
  color:var(--muted); margin:32px 0 12px; font-weight:600; }}
.sub {{ color:var(--muted); margin:0 0 24px; }}
.panel {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:18px 20px; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:14px; }}
.kv {{ margin:0; }} .kv dt {{ color:var(--muted); font-size:12px; text-transform:uppercase;
  letter-spacing:0.06em; }} .kv dd {{ margin:2px 0 12px; }}
.counts {{ display:flex; gap:10px; flex-wrap:wrap; margin:0 0 8px; }}
.count {{ background:var(--panel); border:1px solid var(--line); border-radius:8px;
  padding:10px 14px; min-width:92px; }}
.count .n {{ font-size:22px; font-weight:650; display:block; }}
.count .l {{ font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; }}
.n-crit {{ color:var(--crit); }} .n-high {{ color:var(--high); }} .n-med {{ color:var(--med); }}
.n-low {{ color:var(--low); }} .n-info {{ color:var(--info); }}
table {{ width:100%; border-collapse:collapse; margin-top:8px; }}
th {{ text-align:left; font-size:11px; text-transform:uppercase; letter-spacing:0.06em;
  color:var(--muted); padding:8px 10px; border-bottom:1px solid var(--line); }}
td {{ padding:10px; border-bottom:1px solid var(--line); vertical-align:top; }}
tr.detail td {{ background:rgba(255,255,255,0.02); }}
.d-block {{ margin-bottom:10px; }}
.d-block strong {{ display:block; font-size:11px; text-transform:uppercase;
  letter-spacing:0.06em; color:var(--muted); margin-bottom:4px; }}
pre {{ margin:0; padding:10px 12px; background:#0d131a; border:1px solid var(--line);
  border-radius:6px; white-space:pre-wrap; word-break:break-word; font-size:12.5px;
  font-family:ui-monospace,SFMono-Regular,Menlo,monospace; max-height:420px; overflow:auto; }}
.mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12.5px; word-break:break-all; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.title {{ font-weight:550; }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px;
  font-weight:650; letter-spacing:0.04em; }}
.b-critical {{ background:rgba(255,77,109,0.15); color:var(--crit); border:1px solid rgba(255,77,109,0.3); }}
.b-high {{ background:rgba(255,140,66,0.15); color:var(--high); border:1px solid rgba(255,140,66,0.3); }}
.b-medium {{ background:rgba(255,209,102,0.13); color:var(--med); border:1px solid rgba(255,209,102,0.3); }}
.b-low {{ background:rgba(76,201,240,0.13); color:var(--low); border:1px solid rgba(76,201,240,0.3); }}
.b-info {{ background:rgba(139,152,165,0.13); color:var(--info); border:1px solid rgba(139,152,165,0.3); }}
ul {{ margin:4px 0 0; padding-left:18px; }} li {{ margin:2px 0; }}
.muted {{ color:var(--muted); }}
.notice {{ border-left:3px solid var(--med); padding:10px 14px; background:rgba(255,209,102,0.07);
  border-radius:0 8px 8px 0; margin:16px 0; }}
.empty {{ padding:40px; text-align:center; color:var(--muted); }}
</style>
</head>
<body><div class="wrap">
<h1>{project} — security assessment findings</h1>
<p class="sub">Project key <span class="mono">{key}</span> · generated {generated} by {by}</p>

<div class="counts">
  <div class="count"><span class="n n-crit">{n_crit}</span><span class="l">Critical</span></div>
  <div class="count"><span class="n n-high">{n_high}</span><span class="l">High</span></div>
  <div class="count"><span class="n n-med">{n_med}</span><span class="l">Medium</span></div>
  <div class="count"><span class="n n-low">{n_low}</span><span class="l">Low</span></div>
  <div class="count"><span class="n n-info">{n_info}</span><span class="l">Info</span></div>
</div>

<div class="notice">
  <strong>{unverified} of {total} findings in this report are not manually verified.</strong>
  Tool-imported findings are recorded exactly as the tool reported them. Severity and
  CVSS values come from the tool, and a finding marked unverified has not been
  confirmed by a human. Secrets are masked in this document.
</div>

<h2>Engagement</h2>
<div class="panel grid">
  <dl class="kv">
    <dt>Client</dt><dd>{client}</dd>
    <dt>Authorization reference</dt><dd class="mono">{auth_ref}</dd>
    <dt>Authorization valid until</dt><dd class="mono">{auth_until}</dd>
  </dl>
  <dl class="kv">
    <dt>Authorized methods</dt><dd>{methods}</dd>
    <dt>Findings in report</dt><dd>{total}</dd>
  </dl>
  <div>
    <dl class="kv"><dt>Scope — included</dt></dl>
    <ul>{scope_in}</ul>
  </div>
  <div>
    <dl class="kv"><dt>Scope — excluded</dt></dl>
    <ul>{scope_ex}</ul>
  </div>
</div>

<h2>Findings</h2>
{table}
</div></body></html>"#,
        project = e(&c.project_name),
        key = e(&c.project_key),
        generated = e(&c.generated_at),
        by = e(&c.generated_by),
        client = e(if c.client.is_empty() { "—" } else { &c.client }),
        auth_ref = e(&c.authorization_reference),
        auth_until = e(if c.authorization_valid_until.is_empty() {
            "—"
        } else {
            &c.authorization_valid_until
        }),
        methods = if c.authorized_methods.is_empty() {
            "<span class=\"muted\">none recorded</span>".to_string()
        } else {
            e(&c.authorized_methods.join(", "))
        },
        scope_in = scope_list(&c.scope_include),
        scope_ex = scope_list(&c.scope_exclude),
        n_crit = c.counts.critical,
        n_high = c.counts.high,
        n_med = c.counts.medium,
        n_low = c.counts.low,
        n_info = c.counts.info,
        total = c.total,
        unverified = c.unverified,
        table = if report.findings.is_empty() {
            "<div class=\"panel empty\">No findings match the selected filters.</div>".to_string()
        } else {
            format!(
                "<table><thead><tr><th class=\"num\">ID</th><th>Severity</th><th>Confidence</th>\
                 <th>Verification</th><th>Title</th><th>Endpoint</th><th>CWE</th>\
                 <th class=\"num\">CVSS</th><th>Source</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(title: &str, severity: &str, evidence: &str) -> ReportFinding {
        ReportFinding {
            id: 1,
            title: title.into(),
            description: "desc".into(),
            severity: severity.into(),
            confidence: "firm".into(),
            cwe: "CWE-79".into(),
            cvss_vector: String::new(),
            cvss_score: Some(6.1),
            affected_endpoint: "https://a.test/x".into(),
            evidence: evidence.into(),
            remediation: "fix it".into(),
            source_tool: "nuclei".into(),
            verification: "unverified".into(),
            status: "open".into(),
            created_at: "2026-12-30T00:00:00Z".into(),
        }
    }

    fn report_with(findings: Vec<ReportFinding>) -> Report {
        Report {
            context: ReportContext {
                project_key: "demo".into(),
                project_name: "Demo".into(),
                client: "ACME".into(),
                generated_at: "2026-12-30T00:00:00Z".into(),
                generated_by: "admin".into(),
                authorization_reference: "ENG-42".into(),
                authorization_valid_until: "2027-01-31T00:00:00Z".into(),
                authorized_methods: vec!["passive".into(), "active_scan".into()],
                scope_include: vec!["wildcard *.a.test".into()],
                scope_exclude: vec!["domain admin.a.test".into()],
                counts: SeverityCounts { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
                total: findings.len(),
                unverified: findings.len(),
                },
            findings,
        }
    }

    #[test]
    fn html_escapes_script_payloads_from_tool_output() {
        let r = report_with(vec![finding(
            "<script>alert('xss')</script>",
            "medium",
            "<img src=x onerror=alert(1)>",
        )]);
        let html = to_html(&r);
        assert!(!html.contains("<script>alert"), "raw script tag survived");
        assert!(!html.contains("onerror=alert(1)>"), "raw event handler survived");
        assert!(html.contains("&lt;script&gt;"));
        // No scripts at all are permitted by the document's own policy.
        assert!(html.contains("default-src 'none'"));
    }

    #[test]
    fn html_states_the_unverified_count() {
        let r = report_with(vec![finding("A finding", "medium", "evidence")]);
        let html = to_html(&r);
        assert!(html.contains("1 of 1 findings in this report are not manually verified"));
        assert!(html.contains("ENG-42"));
        assert!(html.contains("*.a.test"));
    }

    #[test]
    fn csv_neutralises_formula_injection() {
        let r = report_with(vec![finding("=cmd|'/c calc'!A1", "high", "x")]);
        let csv = to_csv(&r).unwrap();
        assert!(csv.contains("\"'=cmd|'/c calc'!A1\""), "{csv}");
        assert!(!csv.contains(",=cmd"), "{csv}");
    }

    #[test]
    fn csv_quotes_are_doubled() {
        let r = report_with(vec![finding("say \"hello\"", "low", "x")]);
        let csv = to_csv(&r).unwrap();
        assert!(csv.contains("\"say \"\"hello\"\"\""), "{csv}");
    }

    #[test]
    fn json_round_trips() {
        let r = report_with(vec![finding("A", "high", "e")]);
        let json = to_json(&r).unwrap();
        let back: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(back["context"]["authorization_reference"], "ENG-42");
        assert_eq!(back["findings"][0]["title"], "A");
    }

    #[test]
    fn empty_report_renders_without_a_table() {
        let html = to_html(&report_with(vec![]));
        assert!(html.contains("No findings match the selected filters"));
        assert!(!html.contains("<tbody>"));
    }
}
