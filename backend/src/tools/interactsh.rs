//! Interactsh (OAST) adapter.
//!
//! Out-of-band application security testing registers a DNS/HTTP callback
//! domain with a public interactsh server. That means any payload using it will
//! send the target's interaction data — hostnames, request paths, sometimes
//! response fragments — to a third party.
//!
//! Because of that, OAST is **disabled by default** (`RUDRAX_OAST_ENABLED=0`).
//! When disabled the adapter reports its state honestly and refuses to plan a
//! run. Enabling it is a deliberate configuration change, and the workspace
//! shows what leaves the box.

use std::collections::BTreeMap;

use crate::config::Config;
use crate::error::{AppError, AppResult};
use crate::tools::exec::{container_name_for, hardening_flags, probe};
use crate::tools::{Capability, HealthState, RunPlan, RunPlanRequest, ToolAdapter, ToolHealth};

pub struct InteractshAdapter;

impl ToolAdapter for InteractshAdapter {
    fn id(&self) -> &'static str {
        "interactsh"
    }
    fn name(&self) -> &'static str {
        "Interactsh (OAST)"
    }
    fn ui_provider(&self) -> &'static str {
        "rudrax"
    }
    fn capabilities(&self) -> Vec<Capability> {
        vec![
            Capability::VersionDetection,
            Capability::HealthCheck,
            Capability::RestrictedRun,
            Capability::ReportIngestion,
        ]
    }

    async fn health(&self, cfg: &Config) -> ToolHealth {
        let image = &cfg.tools.interactsh_image;
        let present = probe(
            &cfg.tools.docker_bin,
            &["image", "inspect", image, "--format", "{{.Id}}"],
            10,
        )
        .await
        .filter(|s| s.starts_with("sha256:"));

        let version = if present.is_some() {
            probe(
                &cfg.tools.docker_bin,
                &["run", "--rm", "--network", "none", image, "-version"],
                45,
            )
            .await
            .and_then(|out| {
                out.lines()
                    .find(|l| l.contains("Current Version"))
                    .and_then(|l| l.split(':').nth(1))
                    .map(|v| v.trim().to_string())
            })
        } else {
            None
        };

        let (state, detail) = if !cfg.oast_enabled {
            (
                HealthState::Stopped,
                "OAST is disabled by configuration. Interaction data would be sent to a public \
                 interactsh server, so RudraX keeps this off until an operator enables it \
                 (RUDRAX_OAST_ENABLED=1)."
                    .into(),
            )
        } else if present.is_some() {
            (
                HealthState::Healthy,
                format!("image {image} available; OAST explicitly enabled by configuration"),
            )
        } else {
            (
                HealthState::Stopped,
                format!("image {image} is not present locally"),
            )
        };

        ToolHealth {
            id: "interactsh",
            name: "Interactsh (OAST)",
            ui_provider: "rudrax",
            installed: present.is_some(),
            version,
            state,
            detail,
            endpoint: None,
            capabilities: self.capabilities(),
            checked_at: crate::db::now(),
        }
    }

    fn validate(&self, cfg: &Config, req: &RunPlanRequest) -> AppResult<RunPlan> {
        if !cfg.oast_enabled {
            return Err(AppError::Forbidden(
                "OAST is disabled. Registering an interactsh session transmits target interaction \
                 data to a third-party server; enable RUDRAX_OAST_ENABLED only when the engagement \
                 authorizes it."
                    .into(),
            ));
        }

        let work = req
            .work_dir
            .to_str()
            .ok_or_else(|| AppError::Internal("run directory is not valid UTF-8".into()))?;

        // Session length is bounded so a listener cannot be left open forever.
        let (poll_secs, session_secs) = match req.profile {
            "short" => ("5", 300u64),
            "standard" | "" => ("10", 900),
            "extended" => ("15", 1800),
            other => {
                return Err(AppError::BadRequest(format!(
                    "unknown Interactsh profile '{other}'; choose short, standard or extended"
                )))
            }
        };

        let mut argv: Vec<String> = vec!["run".into()];
        argv.extend(hardening_flags(cfg));
        argv.extend([
            "--name".into(),
            container_name_for(req.run_id),
            "-v".into(),
            format!("{work}:/out"),
            cfg.tools.interactsh_image.clone(),
        ]);
        argv.extend([
            "-json".into(),
            "-o".into(),
            "/out/interactsh.jsonl".into(),
            "-poll-interval".into(),
            poll_secs.into(),
            "-dns-only".into(), // record interactions, do not serve HTTP payloads
            "-no-color".into(),
            "-v".into(),
        ]);

        Ok(RunPlan {
            tool: "interactsh",
            argv,
            env: BTreeMap::new(),
            files: Vec::new(),
            report_file: Some("interactsh.jsonl".into()),
            timeout_secs: session_secs.min(cfg.run_timeout_secs),
            method: "oast",
            description: format!(
                "Interactsh listener ({}): records out-of-band DNS interactions for up to {} s",
                if req.profile.is_empty() { "standard" } else { req.profile },
                session_secs
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan_with(oast: bool, profile: &str) -> AppResult<RunPlan> {
        let mut cfg = Config::from_env();
        cfg.oast_enabled = oast;
        let dir = std::path::PathBuf::from("/var/lib/rudrax/runs/9");
        InteractshAdapter.validate(
            &cfg,
            &RunPlanRequest {
                run_id: 9,
                project_id: 1,
                target: "",
                profile,
                work_dir: &dir,
                spec_file: None,
                auth_header: None,
            },
        )
    }

    #[test]
    fn oast_is_refused_while_disabled() {
        let err = plan_with(false, "standard").unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)));
    }

    #[test]
    fn enabled_oast_plans_a_bounded_session() {
        let p = plan_with(true, "short").unwrap();
        assert_eq!(p.method, "oast");
        assert!(p.timeout_secs <= 300);
        assert!(p.argv.contains(&"-dns-only".to_string()));
        assert_eq!(p.report_file.as_deref(), Some("interactsh.jsonl"));
    }

    #[test]
    fn unknown_profile_is_rejected_even_when_enabled() {
        assert!(plan_with(true, "forever").is_err());
    }
}
