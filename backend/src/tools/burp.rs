//! Burp Suite Community Edition adapter.
//!
//! Burp is a native desktop application. RudraX does not drive it: it verifies
//! the installation, reports the version, checks that the isolated X session
//! and noVNC bridge are alive, and proxies the noVNC workspace behind the
//! RudraX session gate.
//!
//! Boundaries, stated plainly:
//! * The remote desktop shows the Burp window on display `:1` owned by an
//!   unprivileged user. It is not a host administration desktop.
//! * Community Edition has no REST API, no project files and no scan automation,
//!   so there is nothing for RudraX to ingest automatically. Findings from Burp
//!   are entered or pasted by the operator.
//! * Burp's proxy traffic does not pass through RudraX's scope policy. The UI
//!   repeats this where the workspace is opened.

use crate::config::Config;
use crate::tools::exec::probe;
use crate::tools::{Capability, HealthState, ToolAdapter, ToolHealth};

pub struct BurpAdapter;

impl ToolAdapter for BurpAdapter {
    fn id(&self) -> &'static str {
        "burp"
    }
    fn name(&self) -> &'static str {
        "Burp Suite Community"
    }
    fn ui_provider(&self) -> &'static str {
        "vendor"
    }
    fn capabilities(&self) -> Vec<Capability> {
        vec![
            Capability::VersionDetection,
            Capability::HealthCheck,
            Capability::EmbeddedVendorUi,
        ]
    }

    async fn health(&self, cfg: &Config) -> ToolHealth {
        let installed = cfg.tools.burp_bin.exists();

        // Version comes from the launcher directory, not by starting the GUI.
        let version = if installed {
            detect_version(&cfg.tools.burp_bin).await
        } else {
            None
        };

        // The workspace is usable only when both the X server and the noVNC
        // bridge are listening.
        let vnc_up = tcp_open(&cfg.tools.vnc_addr).await;
        let novnc_up = match url::Url::parse(&cfg.tools.novnc_url) {
            Ok(u) => {
                let host = u.host_str().unwrap_or("127.0.0.1");
                let port = u.port_or_known_default().unwrap_or(6080);
                tcp_open(&format!("{host}:{port}")).await
            }
            Err(_) => false,
        };
        let burp_running = probe(
            std::path::Path::new("/usr/bin/pgrep"),
            &["-f", "burpsuite.jar"],
            5,
        )
        .await
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

        let (state, detail) = match (installed, vnc_up, novnc_up) {
            (false, _, _) => (
                HealthState::Stopped,
                format!("not installed at {}", cfg.tools.burp_bin.display()),
            ),
            (true, true, true) => (
                if burp_running { HealthState::Healthy } else { HealthState::Degraded },
                if burp_running {
                    "display :1 and noVNC bridge are up; Burp is running".into()
                } else {
                    "display :1 and noVNC bridge are up; Burp is not running — start it from the workspace".into()
                },
            ),
            (true, true, false) => (
                HealthState::Degraded,
                "VNC is listening but the noVNC bridge is down".into(),
            ),
            (true, false, _) => (
                HealthState::Stopped,
                "the isolated X session on display :1 is not running".into(),
            ),
        };

        ToolHealth {
            id: "burp",
            name: "Burp Suite Community",
            ui_provider: "vendor",
            installed,
            version,
            state,
            detail,
            endpoint: Some("/workspace/burp/".into()),
            capabilities: self.capabilities(),
            checked_at: crate::db::now(),
        }
    }
}

/// Read the version from the install4j launcher metadata rather than executing
/// the 225 MB jar, which would take tens of seconds and need a display.
async fn detect_version(bin: &std::path::Path) -> Option<String> {
    let dir = bin.parent()?;
    let mut candidates = vec![dir.join(".install4j/i4jparams.conf")];
    candidates.push(dir.join("BurpSuite.vmoptions"));

    for path in candidates {
        if let Ok(text) = tokio::fs::read_to_string(&path).await {
            if let Some(v) = extract_version(&text) {
                return Some(v);
            }
        }
    }
    // Fall back to the jar's manifest-style name if present.
    let jar = dir.join("burpsuite.jar");
    if jar.exists() {
        return Some("installed (version not reported by launcher metadata)".into());
    }
    None
}

fn extract_version(text: &str) -> Option<String> {
    use once_cell::sync::Lazy;
    use regex::Regex;
    static RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(20\d{2}\.\d+(?:\.\d+)?)").expect("static regex"));
    RE.captures(text).map(|c| c[1].to_string())
}

async fn tcp_open(addr: &str) -> bool {
    match tokio::time::timeout(
        std::time::Duration::from_millis(800),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    {
        Ok(Ok(_)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_extraction_from_launcher_metadata() {
        assert_eq!(extract_version("burpsuite_community_v2026.12.4"), Some("2026.12.4".into()));
        assert_eq!(extract_version("-Dinstall4j.appDir=... 2026.12 ..."), Some("2026.12".into()));
        assert_eq!(extract_version("no version here"), None);
    }

    #[test]
    fn burp_is_vendor_ui_and_has_no_run_capability() {
        let caps = BurpAdapter.capabilities();
        assert_eq!(BurpAdapter.ui_provider(), "vendor");
        assert!(!caps.contains(&Capability::RestrictedRun));
        assert!(!caps.contains(&Capability::ReportIngestion));
        assert!(caps.contains(&Capability::EmbeddedVendorUi));
    }
}
