//! Caido adapter.
//!
//! Caido ships its own browser interface and its own authentication. RudraX
//! reuses the existing `caido.service` systemd unit and proxies the vendor UI
//! behind the RudraX session gate — a second, independent gate in front of
//! Caido's own login, not a replacement for it.
//!
//! Boundaries:
//! * Caido's licensing and sign-in are never bypassed or disabled.
//! * Caido's HTTP proxy listener is a separate concern from its web UI. RudraX
//!   proxies only the UI origin, so the gateway cannot be abused as an open
//!   forward proxy: the vhost passes only the UI paths and the UI WebSocket,
//!   and rejects absolute-form request targets.
//! * Traffic Caido intercepts does not pass through RudraX's scope policy.

use crate::config::Config;
use crate::tools::exec::probe;
use crate::tools::{Capability, HealthState, ToolAdapter, ToolHealth};

pub struct CaidoAdapter;

impl ToolAdapter for CaidoAdapter {
    fn id(&self) -> &'static str {
        "caido"
    }
    fn name(&self) -> &'static str {
        "Caido"
    }
    fn ui_provider(&self) -> &'static str {
        "vendor"
    }
    fn capabilities(&self) -> Vec<Capability> {
        vec![
            Capability::VersionDetection,
            Capability::HealthCheck,
            Capability::EmbeddedVendorUi,
            Capability::VendorAuthentication,
        ]
    }

    async fn health(&self, cfg: &Config) -> ToolHealth {
        let installed = cfg.tools.caido_bin.exists();

        let version = if installed {
            probe(&cfg.tools.caido_bin, &["--version"], 15)
                .await
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };

        // systemd unit state: a read-only property query, no control verbs.
        let unit = probe(
            std::path::Path::new("/usr/bin/systemctl"),
            &["is-active", "caido.service"],
            8,
        )
        .await
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into());

        let listening = match url::Url::parse(&cfg.tools.caido_url) {
            Ok(u) => {
                let host = u.host_str().unwrap_or("127.0.0.1").to_string();
                let port = u.port_or_known_default().unwrap_or(8082);
                tcp_open(&format!("{host}:{port}")).await
            }
            Err(_) => false,
        };

        let (state, detail) = match (installed, unit.as_str(), listening) {
            (false, _, _) => (
                HealthState::Stopped,
                format!("not installed at {}", cfg.tools.caido_bin.display()),
            ),
            (true, "active", true) => (
                HealthState::Healthy,
                format!("caido.service active, UI listening on {}", cfg.tools.caido_url),
            ),
            (true, "active", false) => (
                HealthState::Degraded,
                "caido.service is active but the UI port is not accepting connections".into(),
            ),
            (true, s, _) => (
                HealthState::Stopped,
                format!("caido.service is {s}"),
            ),
        };

        ToolHealth {
            id: "caido",
            name: "Caido",
            ui_provider: "vendor",
            installed,
            version,
            state,
            detail,
            endpoint: Some("/workspace/caido/".into()),
            capabilities: self.capabilities(),
            checked_at: crate::db::now(),
        }
    }
}

async fn tcp_open(addr: &str) -> bool {
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(800),
            tokio::net::TcpStream::connect(addr),
        )
        .await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caido_keeps_vendor_authentication() {
        let caps = CaidoAdapter.capabilities();
        assert!(caps.contains(&Capability::VendorAuthentication));
        assert!(caps.contains(&Capability::EmbeddedVendorUi));
        assert!(!caps.contains(&Capability::RestrictedRun));
        assert_eq!(CaidoAdapter.ui_provider(), "vendor");
    }
}
