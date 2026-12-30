//! Tool registry and the typed adapter contract.
//!
//! Every integrated third-party tool is represented by an adapter implementing
//! [`ToolAdapter`]. The contract is deliberately narrow:
//!
//! * adapters declare **capabilities**, they do not expose a command channel;
//! * launch arguments are built from typed values inside the adapter, never
//!   from a string the client supplied;
//! * executables and images come from the fixed mappings in [`crate::config`];
//! * nothing in this module spawns a shell.
//!
//! What RudraX implements versus what a vendor UI provides is recorded in
//! [`Capability`] so the dashboard can label it honestly.

pub mod burp;
pub mod caido;
pub mod exec;
pub mod interactsh;
pub mod nuclei;
pub mod schemathesis;
pub mod zap;

use serde::Serialize;
use std::collections::BTreeMap;

use crate::config::Config;
use crate::error::AppResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// RudraX verifies the tool is installed and reports its version.
    VersionDetection,
    /// RudraX polls a health endpoint or process state.
    HealthCheck,
    /// RudraX launches scoped, resource-limited runs through an adapter.
    RestrictedRun,
    /// RudraX ingests the tool's published report format into findings.
    ReportIngestion,
    /// The tool's own web/remote UI is proxied behind the RudraX session gate.
    EmbeddedVendorUi,
    /// The tool keeps its own authentication, which RudraX does not bypass.
    VendorAuthentication,
    /// RudraX can start or stop the workspace (not arbitrary lifecycle control).
    WorkspaceLifecycle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Healthy,
    Degraded,
    Stopped,
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
pub struct ToolHealth {
    pub id: &'static str,
    pub name: &'static str,
    /// Who supplies the user interface: "rudrax" or "vendor".
    pub ui_provider: &'static str,
    pub installed: bool,
    pub version: Option<String>,
    pub state: HealthState,
    pub detail: String,
    pub endpoint: Option<String>,
    pub capabilities: Vec<Capability>,
    pub checked_at: String,
}

/// The typed integration contract every tool adapter implements.
#[allow(async_fn_in_trait)]
pub trait ToolAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    /// "rudrax" when RudraX renders the workspace, "vendor" when the tool's own
    /// interface is embedded.
    fn ui_provider(&self) -> &'static str;
    fn capabilities(&self) -> Vec<Capability>;

    /// Installation verification + version detection + health, in one call so a
    /// status refresh is a single pass per tool.
    async fn health(&self, cfg: &Config) -> ToolHealth;

    /// Validate a run configuration without executing anything. Adapters that
    /// do not support runs return an error.
    fn validate(&self, _cfg: &Config, _req: &RunPlanRequest) -> AppResult<RunPlan> {
        Err(crate::error::AppError::BadRequest(format!(
            "{} does not support RudraX-managed runs",
            self.name()
        )))
    }
}

/// Everything an adapter needs to build a validated run plan.
pub struct RunPlanRequest<'a> {
    pub run_id: i64,
    pub project_id: i64,
    pub target: &'a str,
    pub profile: &'a str,
    /// Absolute path of the run's working directory (created by the caller).
    pub work_dir: &'a std::path::Path,
    /// Optional spec file already written into `work_dir`.
    pub spec_file: Option<&'a str>,
    /// Optional authorization header value, injected as an env var (never argv).
    pub auth_header: Option<(String, String)>,
}

/// A fully-validated, ready-to-spawn container invocation.
///
/// `argv[0]` is always the fixed docker binary from config; every other element
/// is produced by adapter code from typed values. Nothing here passes through a
/// shell.
#[derive(Debug, Clone)]
pub struct RunPlan {
    pub tool: &'static str,
    pub argv: Vec<String>,
    /// Secret values passed via the environment, kept out of argv and the logs.
    pub env: BTreeMap<String, String>,
    /// Files the executor must materialise inside `work_dir` before spawning
    /// (config files, header files). Written with mode 0600.
    pub files: Vec<(String, String)>,
    /// Relative path (inside `work_dir`) where the machine-readable report lands.
    pub report_file: Option<String>,
    pub timeout_secs: u64,
    /// Which authorization method this run requires (`passive`, `active_scan`, ...).
    pub method: &'static str,
    pub description: String,
}

/// The registry: a fixed set of adapters, looked up by id.
pub struct Registry {
    burp: burp::BurpAdapter,
    zap: zap::ZapAdapter,
    caido: caido::CaidoAdapter,
    nuclei: nuclei::NucleiAdapter,
    schemathesis: schemathesis::SchemathesisAdapter,
    interactsh: interactsh::InteractshAdapter,
}

impl Registry {
    pub fn new() -> Self {
        Self {
            burp: burp::BurpAdapter,
            zap: zap::ZapAdapter,
            caido: caido::CaidoAdapter,
            nuclei: nuclei::NucleiAdapter,
            schemathesis: schemathesis::SchemathesisAdapter,
            interactsh: interactsh::InteractshAdapter,
        }
    }

    pub fn ids() -> &'static [&'static str] {
        &["burp", "zap", "caido", "nuclei", "schemathesis", "interactsh"]
    }

    /// Adapters that accept RudraX-managed runs.
    pub fn runnable_ids() -> &'static [&'static str] {
        &["nuclei", "schemathesis", "interactsh"]
    }

    pub async fn health_all(&self, cfg: &Config) -> Vec<ToolHealth> {
        // Sequential on purpose: each check is cheap, and a burst of `docker
        // inspect` calls on 2 OCPUs is worse than doing them in order.
        vec![
            self.burp.health(cfg).await,
            self.zap.health(cfg).await,
            self.caido.health(cfg).await,
            self.nuclei.health(cfg).await,
            self.schemathesis.health(cfg).await,
            self.interactsh.health(cfg).await,
        ]
    }

    pub async fn health_one(&self, cfg: &Config, id: &str) -> Option<ToolHealth> {
        Some(match id {
            "burp" => self.burp.health(cfg).await,
            "zap" => self.zap.health(cfg).await,
            "caido" => self.caido.health(cfg).await,
            "nuclei" => self.nuclei.health(cfg).await,
            "schemathesis" => self.schemathesis.health(cfg).await,
            "interactsh" => self.interactsh.health(cfg).await,
            _ => return None,
        })
    }

    pub fn plan(&self, cfg: &Config, id: &str, req: &RunPlanRequest) -> AppResult<RunPlan> {
        match id {
            "nuclei" => self.nuclei.validate(cfg, req),
            "schemathesis" => self.schemathesis.validate(cfg, req),
            "interactsh" => self.interactsh.validate(cfg, req),
            "burp" => self.burp.validate(cfg, req),
            "zap" => self.zap.validate(cfg, req),
            "caido" => self.caido.validate(cfg, req),
            other => Err(crate::error::AppError::BadRequest(format!(
                "unknown tool '{other}'"
            ))),
        }
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared argument-safety helper: reject anything that is not a plain token.
///
/// Adapters use this for the few places a caller-chosen value becomes part of
/// argv (a template name, a profile id). Values that fail are rejected rather
/// than escaped, because there is no legitimate reason for them.
pub fn validate_token(label: &str, value: &str, max_len: usize) -> AppResult<String> {
    let v = value.trim();
    if v.is_empty() {
        return Err(crate::error::AppError::BadRequest(format!(
            "{label} must not be empty"
        )));
    }
    if v.len() > max_len {
        return Err(crate::error::AppError::BadRequest(format!(
            "{label} exceeds {max_len} characters"
        )));
    }
    let ok = v
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'));
    if !ok || v.contains("..") || v.starts_with('-') || v.starts_with('/') {
        return Err(crate::error::AppError::BadRequest(format!(
            "{label} contains characters that are not allowed"
        )));
    }
    Ok(v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_validation_rejects_injection_shapes() {
        assert!(validate_token("profile", "cves", 32).is_ok());
        assert!(validate_token("profile", "tech-detect", 32).is_ok());
        assert!(validate_token("profile", "a/b.yaml", 64).is_ok());

        assert!(validate_token("profile", "", 32).is_err());
        assert!(validate_token("profile", "a; rm -rf /", 32).is_err());
        assert!(validate_token("profile", "$(whoami)", 32).is_err());
        assert!(validate_token("profile", "`id`", 32).is_err());
        assert!(validate_token("profile", "a|b", 32).is_err());
        assert!(validate_token("profile", "../../etc/passwd", 64).is_err());
        assert!(validate_token("profile", "-oProxyCommand=x", 64).is_err());
        assert!(validate_token("profile", "/etc/shadow", 64).is_err());
        assert!(validate_token("profile", &"x".repeat(80), 32).is_err());
    }

    #[test]
    fn registry_lists_only_implemented_tools() {
        assert_eq!(Registry::ids().len(), 6);
        for id in Registry::runnable_ids() {
            assert!(Registry::ids().contains(id));
        }
    }
}
