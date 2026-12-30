//! Scope policy module.
//!
//! Every managed network operation (the API workspace's send, a Nuclei or
//! Schemathesis run) is checked here before it leaves the box. The policy
//! **fails closed**: a missing, expired or ambiguous authorization denies the
//! request.
//!
//! Hard denials apply regardless of what an operator put in the include list:
//! cloud metadata endpoints, loopback, link-local and this host's own
//! management services cannot be targeted through RudraX.
//!
//! Important limitation, stated plainly: this governs operations RudraX
//! performs. Burp, ZAP and Caido proxy traffic driven by the operator's own
//! browser is not routed through this check — those tools need network-level
//! isolation of their own. The UI repeats this where it matters.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::db::{parse_ts, Pool};
use crate::error::{AppError, AppResult};

/// Ports on this host that belong to other services and must never be a target.
const PROTECTED_LOCAL_PORTS: &[u16] = &[22, 80, 443, 5901, 6080, 8000, 8081, 8082, 8090, 8765, 8766];

#[derive(Debug, Clone)]
pub struct ScopeDecision {
    pub allowed: bool,
    pub reason: String,
    pub matched_rule: Option<String>,
}

impl ScopeDecision {
    fn deny(reason: impl Into<String>) -> Self {
        Self { allowed: false, reason: reason.into(), matched_rule: None }
    }
    fn allow(rule: String) -> Self {
        Self { allowed: true, reason: "in scope".into(), matched_rule: Some(rule) }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScopeRule {
    pub id: i64,
    pub effect: String,
    pub kind: String,
    pub value: String,
}

/// What the project is allowed to do, independent of the target.
#[derive(Debug, Clone)]
pub struct AuthorizationState {
    pub present: bool,
    pub valid: bool,
    pub reference: String,
    pub methods: Vec<String>,
    pub valid_until: String,
}

impl AuthorizationState {
    pub fn permits(&self, method: &str) -> bool {
        self.valid && self.methods.iter().any(|m| m == method)
    }
}

/// Load the newest authorization record and evaluate its validity window.
pub async fn authorization_state(pool: &Pool, project_id: i64) -> AppResult<AuthorizationState> {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT reference, valid_from, valid_until, methods FROM authorizations
         WHERE project_id = ? ORDER BY id DESC LIMIT 1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?;

    let Some((reference, from, until, methods_json)) = row else {
        return Ok(AuthorizationState {
            present: false,
            valid: false,
            reference: String::new(),
            methods: vec![],
            valid_until: String::new(),
        });
    };

    let now = chrono::Utc::now();
    let from_ok = parse_ts(&from).map(|t| t <= now).unwrap_or(false);
    let until_ok = parse_ts(&until).map(|t| t >= now).unwrap_or(false);
    let methods: Vec<String> = serde_json::from_str(&methods_json).unwrap_or_default();

    Ok(AuthorizationState {
        present: true,
        valid: from_ok && until_ok,
        reference,
        methods,
        valid_until: until,
    })
}

pub async fn rules(pool: &Pool, project_id: i64) -> AppResult<Vec<ScopeRule>> {
    Ok(sqlx::query_as::<_, ScopeRule>(
        "SELECT id, effect, kind, value FROM scope_rules WHERE project_id = ? ORDER BY id",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

// ------------------------------------------------------------ hard denials --

fn is_blocked_ip(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            // 169.254.169.254 and the rest of link-local: cloud metadata.
            if v4.is_link_local() {
                return Some("link-local / cloud metadata range is permanently out of scope");
            }
            if v4.is_loopback() {
                return Some("loopback is permanently out of scope");
            }
            if v4.is_broadcast() || v4.is_multicast() || v4.is_unspecified() {
                return Some("broadcast/multicast/unspecified addresses are not valid targets");
            }
            // Oracle Cloud metadata also answers on 169.254.x; covered above.
            if v4 == Ipv4Addr::new(100, 100, 100, 200) {
                return Some("Alibaba/OCI metadata address is permanently out of scope");
            }
            None
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return Some("loopback/multicast IPv6 is permanently out of scope");
            }
            // fe80::/10 link-local and fd00::/8 unique-local metadata paths.
            let seg = v6.segments();
            if (seg[0] & 0xffc0) == 0xfe80 {
                return Some("IPv6 link-local is permanently out of scope");
            }
            if v6 == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254) {
                return Some("IPv6 cloud metadata address is permanently out of scope");
            }
            None
        }
    }
}

fn is_metadata_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || h.ends_with(".internal") && h.contains("metadata")
}

/// Hostnames that resolve to this workbench's own management surfaces.
fn is_self_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(h.as_str(), "localhost" | "localhost.localdomain" | "ip6-localhost")
        || h.ends_with(".ts.net")
        || h == "toraclet"
}

// ---------------------------------------------------------------- matching --

fn host_matches_rule(host: &str, kind: &str, value: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() {
        return false;
    }
    match kind {
        "domain" => host == value,
        // `*.example.com` covers sub.example.com and example.com itself.
        "wildcard" => {
            let base = value.strip_prefix("*.").unwrap_or(&value);
            host == base || host.ends_with(&format!(".{base}"))
        }
        "ip" => host == value,
        "cidr" => match (host.parse::<IpAddr>(), parse_cidr(&value)) {
            (Ok(ip), Some((net, bits))) => cidr_contains(net, bits, ip),
            _ => false,
        },
        "url" => match url::Url::parse(&value) {
            Ok(u) => u.host_str().map(|h| h.to_ascii_lowercase()) == Some(host),
            Err(_) => false,
        },
        _ => false,
    }
}

fn parse_cidr(value: &str) -> Option<(IpAddr, u8)> {
    let (addr, bits) = value.split_once('/')?;
    let ip: IpAddr = addr.trim().parse().ok()?;
    let bits: u8 = bits.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return None;
    }
    Some((ip, bits))
}

fn cidr_contains(net: IpAddr, bits: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            if bits == 0 {
                return true;
            }
            let mask = u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0);
            (u32::from(n) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            if bits == 0 {
                return true;
            }
            let mask = u128::MAX.checked_shl(128 - bits as u32).unwrap_or(0);
            (u128::from(n) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}

// ------------------------------------------------------------- entry point --

/// Decide whether `target` (a URL or bare host) may be touched for `project_id`
/// using `method` (`passive`, `active_scan`, `fuzzing`, ...).
pub async fn check(
    pool: &Pool,
    project_id: i64,
    target: &str,
    method: &str,
) -> AppResult<ScopeDecision> {
    let auth = authorization_state(pool, project_id).await?;
    if !auth.present {
        return Ok(ScopeDecision::deny(
            "no authorization record for this project — add one before any managed operation",
        ));
    }
    if !auth.valid {
        return Ok(ScopeDecision::deny(format!(
            "authorization '{}' is outside its validity window (valid until {})",
            auth.reference, auth.valid_until
        )));
    }
    if !auth.permits(method) {
        return Ok(ScopeDecision::deny(format!(
            "testing method '{method}' is not among the authorized methods {:?}",
            auth.methods
        )));
    }

    let host = match extract_host(target) {
        Some(h) => h,
        None => return Ok(ScopeDecision::deny("target has no resolvable host component")),
    };

    if let Some(reason) = hard_deny_host(&host, target) {
        return Ok(ScopeDecision::deny(reason));
    }

    let rules = rules(pool, project_id).await?;
    if rules.iter().all(|r| r.effect != "include") {
        return Ok(ScopeDecision::deny(
            "project scope has no include rules — scope is ambiguous, failing closed",
        ));
    }

    // Exclusions win over inclusions.
    for r in rules.iter().filter(|r| r.effect == "exclude") {
        if host_matches_rule(&host, &r.kind, &r.value) {
            return Ok(ScopeDecision::deny(format!(
                "host '{host}' matches exclusion rule {} {}",
                r.kind, r.value
            )));
        }
    }
    for r in rules.iter().filter(|r| r.effect == "include") {
        if host_matches_rule(&host, &r.kind, &r.value) {
            return Ok(ScopeDecision::allow(format!("{} {}", r.kind, r.value)));
        }
    }

    Ok(ScopeDecision::deny(format!(
        "host '{host}' is not covered by any include rule"
    )))
}

/// Host-level denials that no scope rule can override.
pub fn hard_deny_host(host: &str, original_target: &str) -> Option<String> {
    if is_metadata_host(host) {
        return Some(format!("'{host}' is a cloud metadata endpoint and is permanently out of scope"));
    }
    if is_self_host(host) {
        return Some(format!(
            "'{host}' refers to this workbench host; targeting it through RudraX is not permitted"
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if let Some(reason) = is_blocked_ip(ip) {
            return Some(format!("{host}: {reason}"));
        }
        // A private-range address is allowed only if it is not this host's own
        // service port. Internal engagements are legitimate; self-targeting is not.
        if let Ok(u) = url::Url::parse(original_target) {
            if let Some(port) = u.port_or_known_default() {
                let loopbackish = matches!(ip, IpAddr::V4(v) if v.octets()[0] == 127);
                if loopbackish && PROTECTED_LOCAL_PORTS.contains(&port) {
                    return Some(format!(
                        "port {port} on this host belongs to another service and is out of scope"
                    ));
                }
            }
        }
    }
    None
}

/// Pull the host out of a URL, or accept a bare host/IP.
pub fn extract_host(target: &str) -> Option<String> {
    let t = target.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(u) = url::Url::parse(t) {
        if let Some(h) = u.host_str() {
            if !matches!(u.scheme(), "http" | "https") {
                return None;
            }
            return Some(h.to_ascii_lowercase());
        }
    }
    // Bare host form: reject anything with a path/scheme/space.
    if t.contains('/') || t.contains(' ') || t.contains(':') && t.parse::<IpAddr>().is_err() {
        // `host:port` is acceptable; split it.
        if let Some((h, p)) = t.rsplit_once(':') {
            if p.chars().all(|c| c.is_ascii_digit()) && !h.contains('/') && !h.is_empty() {
                return Some(h.to_ascii_lowercase());
            }
        }
        return None;
    }
    Some(t.to_ascii_lowercase())
}

/// Validate a URL the operator asked the server to fetch, including the scheme
/// and port allowlist. Used by the API workspace send path.
pub fn validate_managed_url(raw: &str) -> AppResult<url::Url> {
    // Defence in depth: nothing here reaches a shell (argv goes straight to
    // execve), but a URL carrying shell metacharacters or control bytes is
    // never legitimate in an engagement target, so reject it outright rather
    // than relying on downstream layers.
    if let Some(bad) = raw
        .chars()
        .find(|c| c.is_control() || matches!(c, '`' | '$' | '|' | '\\' | '<' | '>' | '"' | '\'' | ' '))
    {
        return Err(AppError::BadRequest(format!(
            "target URL contains a character that is not allowed: {bad:?}"
        )));
    }
    let u = url::Url::parse(raw).map_err(|e| AppError::BadRequest(format!("invalid URL: {e}")))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(AppError::BadRequest(
            "only http and https URLs can be sent from the API workspace".into(),
        ));
    }
    if u.host_str().is_none() {
        return Err(AppError::BadRequest("URL has no host".into()));
    }
    if u.username() != "" || u.password().is_some() {
        return Err(AppError::BadRequest(
            "credentials in the URL are not accepted; use a stored credential instead".into(),
        ));
    }
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_covers_subdomains_and_apex() {
        assert!(host_matches_rule("api.example.com", "wildcard", "*.example.com"));
        assert!(host_matches_rule("example.com", "wildcard", "*.example.com"));
        assert!(!host_matches_rule("notexample.com", "wildcard", "*.example.com"));
        assert!(!host_matches_rule("example.com.evil.net", "wildcard", "*.example.com"));
    }

    #[test]
    fn exact_domain_does_not_cover_subdomains() {
        assert!(host_matches_rule("example.com", "domain", "example.com"));
        assert!(!host_matches_rule("api.example.com", "domain", "example.com"));
    }

    #[test]
    fn cidr_matching_v4() {
        assert!(host_matches_rule("10.1.2.3", "cidr", "10.1.0.0/16"));
        assert!(!host_matches_rule("10.2.2.3", "cidr", "10.1.0.0/16"));
        assert!(host_matches_rule("192.168.1.9", "cidr", "192.168.1.0/24"));
    }

    #[test]
    fn metadata_and_self_are_hard_denied() {
        assert!(hard_deny_host("169.254.169.254", "http://169.254.169.254/").is_some());
        assert!(hard_deny_host("metadata.google.internal", "http://metadata.google.internal/").is_some());
        assert!(hard_deny_host("localhost", "http://localhost:8765/").is_some());
        assert!(hard_deny_host("toraclet.bengal-edmontosaurus.ts.net", "https://toraclet.bengal-edmontosaurus.ts.net/").is_some());
        assert!(hard_deny_host("127.0.0.1", "http://127.0.0.1:6080/").is_some());
    }

    #[test]
    fn ordinary_target_is_not_hard_denied() {
        assert!(hard_deny_host("api.example.com", "https://api.example.com/v1").is_none());
        assert!(hard_deny_host("10.0.0.5", "http://10.0.0.5:3000/").is_none());
    }

    #[test]
    fn host_extraction() {
        assert_eq!(extract_host("https://API.Example.com/v1/x").as_deref(), Some("api.example.com"));
        assert_eq!(extract_host("example.com").as_deref(), Some("example.com"));
        assert_eq!(extract_host("example.com:8080").as_deref(), Some("example.com"));
        assert_eq!(extract_host("file:///etc/passwd"), None);
        assert_eq!(extract_host(""), None);
    }

    #[test]
    fn managed_url_rejects_non_http_and_embedded_credentials() {
        assert!(validate_managed_url("gopher://x/").is_err());
        assert!(validate_managed_url("http://user:pw@example.com/").is_err());
        assert!(validate_managed_url("https://example.com/v1").is_ok());
    }

    #[test]
    fn authorization_method_gate() {
        let a = AuthorizationState {
            present: true,
            valid: true,
            reference: "ENG-1".into(),
            methods: vec!["passive".into()],
            valid_until: "2027-01-01T00:00:00Z".into(),
        };
        assert!(a.permits("passive"));
        assert!(!a.permits("active_scan"));

        let expired = AuthorizationState { valid: false, ..a };
        assert!(!expired.permits("passive"));
    }
}
