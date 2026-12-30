//! Schemathesis adapter.
//!
//! Schemathesis performs property-based testing against an OpenAPI/GraphQL
//! document. RudraX runs it in a restricted container against a spec the
//! operator already imported, and ingests its JUnit/VCR-style report.
//!
//! Stated plainly in the UI and here: Schemathesis exercises schema conformance
//! and input handling. It does **not** assess authorization logic or business
//! logic, and a clean Schemathesis run is not evidence that an API is secure.

use std::collections::BTreeMap;

use crate::config::Config;
use crate::error::{AppError, AppResult};
use crate::tools::exec::{container_name_for, hardening_flags, probe};
use crate::tools::{Capability, HealthState, RunPlan, RunPlanRequest, ToolAdapter, ToolHealth};

pub struct SchemathesisAdapter;

/// Fixed check selections. `--checks` values are adapter-authored.
const PROFILES: &[(&str, &[&str], &str, &str)] = &[
    (
        "conformance",
        &["--checks", "not_a_server_error,status_code_conformance,content_type_conformance,response_schema_conformance", "--max-examples", "20"],
        "passive",
        "Schema conformance only: status codes, content types, response schemas.",
    ),
    (
        "negative-input",
        &["--checks", "all", "--max-examples", "50"],
        "fuzzing",
        "All built-in checks with generated negative inputs.",
    ),
    (
        "quick-smoke",
        &["--checks", "not_a_server_error", "--max-examples", "5"],
        "passive",
        "Minimal smoke pass: server errors only, five examples per operation.",
    ),
];

pub fn profiles() -> Vec<(&'static str, &'static str)> {
    PROFILES.iter().map(|(id, _, _, desc)| (*id, *desc)).collect()
}

impl ToolAdapter for SchemathesisAdapter {
    fn id(&self) -> &'static str {
        "schemathesis"
    }
    fn name(&self) -> &'static str {
        "Schemathesis"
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
        let image = &cfg.tools.schemathesis_image;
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
                &["run", "--rm", "--network", "none", image, "--version"],
                45,
            )
            .await
            .and_then(|out| {
                out.lines()
                    .find(|l| l.to_lowercase().contains("schemathesis"))
                    .map(|l| l.trim().to_string())
            })
        } else {
            None
        };

        ToolHealth {
            id: "schemathesis",
            name: "Schemathesis",
            ui_provider: "rudrax",
            installed: present.is_some(),
            version,
            state: if present.is_some() {
                HealthState::Healthy
            } else {
                HealthState::Stopped
            },
            detail: if present.is_some() {
                format!("image {image} available (OpenAPI, GraphQL)")
            } else {
                format!("image {image} is not present locally")
            },
            endpoint: None,
            capabilities: self.capabilities(),
            checked_at: crate::db::now(),
        }
    }

    fn validate(&self, cfg: &Config, req: &RunPlanRequest) -> AppResult<RunPlan> {
        let url = crate::scope::validate_managed_url(req.target)?;
        let (_, check_args, method, desc) = PROFILES
            .iter()
            .find(|(id, _, _, _)| *id == req.profile)
            .ok_or_else(|| {
                AppError::BadRequest(format!(
                    "unknown Schemathesis profile '{}'; choose one of: {}",
                    req.profile,
                    PROFILES.iter().map(|(i, _, _, _)| *i).collect::<Vec<_>>().join(", ")
                ))
            })?;

        // The spec must be a file RudraX itself wrote into the run directory.
        let spec = req.spec_file.ok_or_else(|| {
            AppError::BadRequest(
                "Schemathesis needs an imported API document; select a collection first".into(),
            )
        })?;
        let spec = crate::tools::validate_token("spec file", spec, 96)?;

        let work = req
            .work_dir
            .to_str()
            .ok_or_else(|| AppError::Internal("run directory is not valid UTF-8".into()))?;

        let mut argv: Vec<String> = vec!["run".into()];
        argv.extend(hardening_flags(cfg));
        argv.extend([
            "--name".into(),
            container_name_for(req.run_id),
            "-v".into(),
            format!("{work}:/work"),
            "-w".into(),
            "/work".into(),
        ]);

        // Authentication goes through a `schemathesis.toml` whose header value
        // is a `${VAR}` placeholder resolved from the container environment, so
        // the secret appears in neither argv nor the config file on disk.
        let mut env = BTreeMap::new();
        let mut files: Vec<(String, String)> = Vec::new();
        if let Some((name, value)) = &req.auth_header {
            let header_name = crate::tools::validate_token("auth header name", name, 64)?;
            env.insert("RUDRAX_AUTH_VALUE".into(), value.clone());
            argv.extend(["-e".into(), "RUDRAX_AUTH_VALUE".into()]);
            files.push((
                "schemathesis.toml".into(),
                format!("[headers]\n\"{header_name}\" = \"${{RUDRAX_AUTH_VALUE}}\"\n"),
            ));
        }

        argv.push(cfg.tools.schemathesis_image.clone());
        if !files.is_empty() {
            argv.extend(["--config-file".into(), "/work/schemathesis.toml".into()]);
        }
        argv.extend([
            "run".into(),
            format!("/work/{spec}"),
            "--url".into(),
            url.to_string(),
            "--report".into(),
            "junit".into(),
            "--report-junit-path".into(),
            "/work/schemathesis-junit.xml".into(),
            "--output-sanitize".into(),
            "true".into(),
            "--workers".into(),
            "2".into(),
            "--no-color".into(),
        ]);
        argv.extend(check_args.iter().map(|s| s.to_string()));

        Ok(RunPlan {
            tool: "schemathesis",
            argv,
            env,
            files,
            report_file: Some("schemathesis-junit.xml".into()),
            timeout_secs: cfg.run_timeout_secs,
            method,
            description: format!("Schemathesis {} against {} — {}", req.profile, url, desc),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(target: &str, profile: &str, spec: Option<&str>) -> AppResult<RunPlan> {
        let cfg = Config::from_env();
        let dir = std::path::PathBuf::from("/var/lib/rudrax/runs/4");
        SchemathesisAdapter.validate(
            &cfg,
            &RunPlanRequest {
                run_id: 4,
                project_id: 1,
                target,
                profile,
                work_dir: &dir,
                spec_file: spec,
                auth_header: None,
            },
        )
    }

    #[test]
    fn spec_is_required() {
        assert!(plan("https://api.example.com", "conformance", None).is_err());
    }

    #[test]
    fn path_traversal_in_spec_name_is_rejected() {
        assert!(plan("https://api.example.com", "conformance", Some("../../etc/passwd")).is_err());
        assert!(plan("https://api.example.com", "conformance", Some("/etc/passwd")).is_err());
    }

    #[test]
    fn conformance_profile_is_passive_fuzzing_is_not() {
        let p = plan("https://api.example.com", "conformance", Some("openapi.json")).unwrap();
        assert_eq!(p.method, "passive");
        let f = plan("https://api.example.com", "negative-input", Some("openapi.json")).unwrap();
        assert_eq!(f.method, "fuzzing");
    }

    #[test]
    fn report_is_junit_and_output_is_sanitized() {
        let p = plan("https://api.example.com", "quick-smoke", Some("openapi.json")).unwrap();
        assert_eq!(p.report_file.as_deref(), Some("schemathesis-junit.xml"));
        assert!(p.argv.windows(2).any(|w| w[0] == "--output-sanitize" && w[1] == "true"));
        assert!(p.argv.windows(2).any(|w| w[0] == "--report" && w[1] == "junit"));
    }
}
