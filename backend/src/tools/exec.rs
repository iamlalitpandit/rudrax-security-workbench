//! Restricted execution service.
//!
//! The only place in RudraX that spawns a process. Hard rules:
//!
//! * `tokio::process::Command` with an explicit program and argv vector —
//!   never a shell string, never `sh -c`.
//! * The program is always the fixed docker binary from config.
//! * Containers run with `--network bridge`, a read-only root filesystem where
//!   the tool allows it, dropped capabilities, `--rm`, a pinned CPU and memory
//!   ceiling, and only the run's own working directory bind-mounted.
//! * One concurrent run (semaphore in [`crate::state`]), a hard timeout, and a
//!   cancellation path that stops the container by its recorded id.
//! * Secrets go in via the environment, so they never appear in argv, in the
//!   process table, or in the audit record.

use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::config::Config;
use crate::db::{now, Pool};
use crate::error::{AppError, AppResult};
use crate::events::{Event, EventBus};
use crate::tools::RunPlan;

/// Baseline container hardening flags applied to every managed run.
pub fn hardening_flags(cfg: &Config) -> Vec<String> {
    vec![
        "--rm".into(),
        "--network".into(),
        "bridge".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--pids-limit".into(),
        "256".into(),
        "--memory".into(),
        cfg.run_memory_limit.clone(),
        "--memory-swap".into(),
        cfg.run_memory_limit.clone(), // disallow swap growth
        "--cpus".into(),
        cfg.run_cpu_limit.clone(),
    ]
}

/// Drain one of the child's pipes, publishing each line to the event bus and
/// collecting it for the run log. Bounded so a chatty tool cannot grow the
/// server's memory without limit.
async fn pump_stream<R>(reader: Option<R>, bus: EventBus, run_id: i64) -> Vec<String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut collected: Vec<String> = Vec::new();
    if let Some(r) = reader {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            // Tool output is untrusted: it is stored and shown as text, and
            // redacted on the report path.
            let trimmed: String = line.chars().take(4000).collect();
            bus.publish(Event::RunOutput {
                run_id,
                line: crate::redact::redact_text(&trimmed),
            });
            collected.push(trimmed);
            if collected.len() > 20_000 {
                collected.push("[output truncated by RudraX log limit]".into());
                break;
            }
        }
    }
    collected
}

pub struct RunOutcome {
    pub exit_code: Option<i32>,
    pub status: &'static str,
    pub log_path: std::path::PathBuf,
    pub error: String,
}

/// Execute a validated [`RunPlan`], streaming output to the event bus and to a
/// log file inside the run directory.
///
/// The caller must already hold a run slot from the semaphore and have written
/// the `tool_runs` row; this function only runs the process.
pub async fn execute(
    cfg: &Config,
    pool: &Pool,
    bus: &EventBus,
    run_id: i64,
    project_id: i64,
    plan: &RunPlan,
    work_dir: &std::path::Path,
) -> AppResult<RunOutcome> {
    let log_path = work_dir.join("run.log");
    let mut log = tokio::fs::File::create(&log_path).await?;

    // argv[0] is the fixed docker binary; the rest came from adapter code.
    let program = cfg.tools.docker_bin.clone();
    if !program.exists() {
        return Err(AppError::Internal(format!(
            "docker binary not found at {}",
            program.display()
        )));
    }

    let mut cmd = Command::new(&program);
    cmd.args(&plan.argv)
        .envs(&plan.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Do not leak the service's own environment into the tool process.
    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("HOME", work_dir);
    for (k, v) in &plan.env {
        cmd.env(k, v);
    }

    tracing::info!(run_id, tool = plan.tool, "starting managed run");
    bus.publish(Event::RunStarted {
        run_id,
        project_id,
        tool: plan.tool.to_string(),
    });

    let mut child = cmd.spawn().map_err(|e| {
        AppError::Internal(format!("failed to spawn {}: {e}", program.display()))
    })?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    // Record the container name so cancellation can stop it.
    let container_name = plan
        .argv
        .windows(2)
        .find(|w| w[0] == "--name")
        .map(|w| w[1].clone())
        .unwrap_or_default();
    if !container_name.is_empty() {
        let _ = sqlx::query("UPDATE tool_runs SET container_id = ?, started_at = ?, status = 'running' WHERE id = ?")
            .bind(&container_name)
            .bind(now())
            .bind(run_id)
            .execute(pool)
            .await;
    }

    let (out_lines, err_lines) = tokio::join!(
        pump_stream(stdout, bus.clone(), run_id),
        pump_stream(stderr, bus.clone(), run_id)
    );

    let timeout = std::time::Duration::from_secs(plan.timeout_secs.min(cfg.run_timeout_secs));
    let waited = tokio::time::timeout(timeout, child.wait()).await;

    use tokio::io::AsyncWriteExt;
    for line in out_lines.iter().chain(err_lines.iter()) {
        let _ = log.write_all(line.as_bytes()).await;
        let _ = log.write_all(b"\n").await;
    }
    let _ = log.flush().await;

    match waited {
        Ok(Ok(status)) => {
            let code = status.code();
            let ok = status.success();
            Ok(RunOutcome {
                exit_code: code,
                status: if ok { "succeeded" } else { "failed" },
                log_path,
                error: if ok {
                    String::new()
                } else {
                    err_lines.last().cloned().unwrap_or_default()
                },
            })
        }
        Ok(Err(e)) => Ok(RunOutcome {
            exit_code: None,
            status: "failed",
            log_path,
            error: format!("wait failed: {e}"),
        }),
        Err(_) => {
            tracing::warn!(run_id, "run exceeded timeout, stopping container");
            if !container_name.is_empty() {
                stop_container(cfg, &container_name).await;
            }
            let _ = child.kill().await;
            Ok(RunOutcome {
                exit_code: None,
                status: "timeout",
                log_path,
                error: format!("run exceeded {} s timeout", timeout.as_secs()),
            })
        }
    }
}

/// Stop a managed container by the name RudraX assigned it.
///
/// Only names matching the `rudrax-run-<digits>` pattern are accepted, so this
/// cannot be turned into a general container-control primitive.
pub async fn stop_container(cfg: &Config, name: &str) {
    if !is_managed_container_name(name) {
        tracing::warn!(name, "refusing to stop a container RudraX does not own");
        return;
    }
    let _ = Command::new(&cfg.tools.docker_bin)
        .args(["stop", "--time", "5", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

pub fn is_managed_container_name(name: &str) -> bool {
    match name.strip_prefix("rudrax-run-") {
        Some(rest) => !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

pub fn container_name_for(run_id: i64) -> String {
    format!("rudrax-run-{run_id}")
}

/// Run a short read-only command (version probe, health check) with a timeout.
/// Used by adapters; the argv is always adapter-authored.
pub async fn probe(program: &std::path::Path, args: &[&str], secs: u64) -> Option<String> {
    let fut = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();

    match tokio::time::timeout(std::time::Duration::from_secs(secs), fut).await {
        Ok(Ok(out)) => {
            let mut text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if text.is_empty() {
                text = String::from_utf8_lossy(&out.stderr).trim().to_string();
            }
            Some(text)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_rudrax_owned_container_names_are_stoppable() {
        assert!(is_managed_container_name("rudrax-run-12"));
        assert!(!is_managed_container_name("owasp-zap"));
        assert!(!is_managed_container_name("rudrax-run-"));
        assert!(!is_managed_container_name("rudrax-run-12; docker rm -f owasp-zap"));
        assert!(!is_managed_container_name("artex-main"));
        assert_eq!(container_name_for(7), "rudrax-run-7");
    }

    #[test]
    fn hardening_flags_pin_resources_and_drop_caps() {
        let mut cfg = crate::config::Config::from_env();
        cfg.run_memory_limit = "512m".into();
        cfg.run_cpu_limit = "0.5".into();
        let f = hardening_flags(&cfg);
        assert!(f.contains(&"--rm".to_string()));
        assert!(f.windows(2).any(|w| w[0] == "--cap-drop" && w[1] == "ALL"));
        assert!(f.windows(2).any(|w| w[0] == "--memory" && w[1] == "512m"));
        assert!(f.windows(2).any(|w| w[0] == "--cpus" && w[1] == "0.5"));
        assert!(f.windows(2).any(|w| w[0] == "--security-opt" && w[1] == "no-new-privileges"));
        // The docker socket must never be mounted into a tool container.
        assert!(!f.iter().any(|a| a.contains("docker.sock")));
    }
}
