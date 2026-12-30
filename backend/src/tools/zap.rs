//! OWASP ZAP adapter.
//!
//! RudraX reuses the existing `owasp-zap` container exactly as it is: its data
//! volume, configuration and API key are untouched. The adapter verifies the
//! container is healthy, reports the ZAP version, and proxies the Webswing GUI
//! behind the RudraX session gate.
//!
//! Boundaries:
//! * The ZAP API on 127.0.0.1:8090 is never exposed publicly. RudraX reads it
//!   server-side only for version and health, and only when an API key is
//!   configured; an unauthenticated scanner API is never proxied to a browser.
//! * RudraX does not start scans through the ZAP API in this release. Scans are
//!   driven by the operator in the Webswing GUI, and their reports are imported
//!   through the Findings import path.

use crate::config::Config;
use crate::tools::exec::probe;
use crate::tools::{Capability, HealthState, ToolAdapter, ToolHealth};

pub struct ZapAdapter;

impl ToolAdapter for ZapAdapter {
    fn id(&self) -> &'static str {
        "zap"
    }
    fn name(&self) -> &'static str {
        "OWASP ZAP"
    }
    fn ui_provider(&self) -> &'static str {
        "vendor"
    }
    fn capabilities(&self) -> Vec<Capability> {
        vec![
            Capability::VersionDetection,
            Capability::HealthCheck,
            Capability::EmbeddedVendorUi,
            Capability::ReportIngestion,
            Capability::VendorAuthentication,
        ]
    }

    async fn health(&self, cfg: &Config) -> ToolHealth {
        let name = &cfg.tools.zap_container;

        // `docker inspect` with a fixed format string: the container name comes
        // from configuration, not from a request.
        let status = probe(
            &cfg.tools.docker_bin,
            &[
                "inspect",
                name,
                "--format",
                "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            ],
            10,
        )
        .await;

        let (running, health_str) = match status.as_deref() {
            Some(s) if s.contains('|') => {
                let (st, hl) = s.split_once('|').unwrap_or(("unknown", "none"));
                (st.trim() == "running", hl.trim().to_string())
            }
            _ => (false, "unknown".into()),
        };

        let version = if running {
            read_version(cfg).await
        } else {
            None
        };

        let state = match (running, health_str.as_str()) {
            (true, "healthy") => HealthState::Healthy,
            (true, "none") => HealthState::Healthy,
            (true, "starting") => HealthState::Degraded,
            (true, _) => HealthState::Degraded,
            (false, _) => HealthState::Stopped,
        };

        ToolHealth {
            id: "zap",
            name: "OWASP ZAP",
            ui_provider: "vendor",
            installed: status.is_some(),
            version,
            state,
            detail: if running {
                format!("container '{name}' running (health: {health_str}); Webswing GUI proxied")
            } else {
                format!("container '{name}' is not running")
            },
            endpoint: Some("/workspace/zap/".into()),
            capabilities: self.capabilities(),
            checked_at: crate::db::now(),
        }
    }
}

/// Read the ZAP version from the container's own metadata.
///
/// The ZAP API is not queried without an API key: an unauthenticated scanner
/// API must not be relied on even locally.
async fn read_version(cfg: &Config) -> Option<String> {
    let out = probe(
        &cfg.tools.docker_bin,
        &[
            "inspect",
            &cfg.tools.zap_container,
            "--format",
            "{{index .Config.Labels \"org.opencontainers.image.version\"}}",
        ],
        10,
    )
    .await?;
    let v = out.trim();
    if v.is_empty() || v == "<no value>" {
        // Fall back to the image tag, which is pinned in the compose file.
        let img = probe(
            &cfg.tools.docker_bin,
            &["inspect", &cfg.tools.zap_container, "--format", "{{.Config.Image}}"],
            10,
        )
        .await?;
        let img = img.trim();
        if img.is_empty() {
            None
        } else {
            Some(img.to_string())
        }
    } else {
        Some(v.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zap_declares_vendor_ui_and_report_ingestion() {
        let caps = ZapAdapter.capabilities();
        assert_eq!(ZapAdapter.ui_provider(), "vendor");
        assert!(caps.contains(&Capability::ReportIngestion));
        assert!(caps.contains(&Capability::VendorAuthentication));
        // RudraX does not drive ZAP scans in this release.
        assert!(!caps.contains(&Capability::RestrictedRun));
    }
}
