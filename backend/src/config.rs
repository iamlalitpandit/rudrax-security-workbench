//! Configuration module.
//!
//! All runtime configuration comes from environment variables so that secrets
//! never live in the source tree. Defaults are chosen for the single-node
//! self-hosted deployment described in `docs/ARCHITECTURE.md`.

use std::path::PathBuf;

fn env_string(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_path(key: &str, default: &str) -> PathBuf {
    PathBuf::from(env_string(key, default))
}

fn env_num<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<T>().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => default,
    }
}

/// Fixed executable / endpoint mappings for the integrated third-party tools.
///
/// These are *fixed mappings*: nothing user-supplied ever becomes an
/// executable path. Adapters may only choose among these entries.
#[derive(Clone, Debug)]
pub struct ToolPaths {
    pub docker_bin: PathBuf,
    pub burp_bin: PathBuf,
    pub caido_bin: PathBuf,
    pub novnc_url: String,
    pub vnc_addr: String,
    pub zap_container: String,
    pub zap_webswing_url: String,
    pub zap_api_url: String,
    pub caido_url: String,
    pub nuclei_image: String,
    /// Host directory holding the nuclei-templates checkout. It is bind-mounted
    /// read-only into each run; the image ships without templates and runs with
    /// `-disable-update-check`, so without this a scan fails with "no templates
    /// provided for scan". Populate it once with `-update-templates`.
    pub nuclei_templates_dir: PathBuf,
    pub schemathesis_image: String,
    pub interactsh_image: String,
}

impl ToolPaths {
    fn from_env() -> Self {
        Self {
            docker_bin: env_path("RUDRAX_DOCKER_BIN", "/usr/bin/docker"),
            burp_bin: env_path("RUDRAX_BURP_BIN", "/home/lalit/BurpSuite/BurpSuite"),
            caido_bin: env_path("RUDRAX_CAIDO_BIN", "/usr/local/bin/caido"),
            novnc_url: env_string("RUDRAX_NOVNC_URL", "http://127.0.0.1:6080"),
            vnc_addr: env_string("RUDRAX_VNC_ADDR", "127.0.0.1:5901"),
            zap_container: env_string("RUDRAX_ZAP_CONTAINER", "owasp-zap"),
            zap_webswing_url: env_string("RUDRAX_ZAP_WEBSWING_URL", "http://127.0.0.1:8081"),
            zap_api_url: env_string("RUDRAX_ZAP_API_URL", "http://127.0.0.1:8090"),
            caido_url: env_string("RUDRAX_CAIDO_URL", "http://127.0.0.1:8082"),
            nuclei_image: env_string("RUDRAX_NUCLEI_IMAGE", "projectdiscovery/nuclei:latest"),
            nuclei_templates_dir: env_path(
                "RUDRAX_NUCLEI_TEMPLATES_DIR",
                "/var/lib/rudrax/nuclei-templates",
            ),
            schemathesis_image: env_string(
                "RUDRAX_SCHEMATHESIS_IMAGE",
                "ghcr.io/schemathesis/schemathesis:stable",
            ),
            interactsh_image: env_string(
                "RUDRAX_INTERACTSH_IMAGE",
                "projectdiscovery/interactsh-client:latest",
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    /// Loopback bind address for the Rust backend.
    pub bind: String,
    /// Root for mutable application data (DB, uploads, run artifacts).
    pub data_dir: PathBuf,
    /// Root for secret material. Kept outside the source tree and the ZIP.
    pub secrets_dir: PathBuf,
    /// Public origin used for building absolute links (reports, OTP URIs).
    pub public_base: String,
    /// Marks cookies `Secure`. Disable only for a local plain-HTTP test run.
    pub secure_cookies: bool,

    pub session_idle_minutes: i64,
    pub session_absolute_hours: i64,

    /// Max failed logins for one username/IP inside the window before lockout.
    pub login_max_attempts: i64,
    pub login_window_minutes: i64,
    pub login_lock_minutes: i64,

    /// Only one resource-intensive automated job may run at a time.
    pub max_concurrent_runs: usize,
    pub run_timeout_secs: u64,
    pub run_memory_limit: String,
    pub run_cpu_limit: String,
    /// External OAST interaction is off unless explicitly enabled.
    pub oast_enabled: bool,

    pub max_upload_bytes: usize,
    pub history_retention_rows: i64,

    /// `tracing` filter used when `RUDRAX_LOG` is not set.
    pub log_level: String,
    /// Emit structured JSON logs instead of the compact human format. Useful
    /// when the journal is shipped somewhere that parses it.
    pub log_json: bool,

    pub tools: ToolPaths,
}

impl Config {
    pub fn from_env() -> Self {
        let data_dir = env_path("RUDRAX_DATA_DIR", "/var/lib/rudrax");
        Self {
            bind: env_string("RUDRAX_BIND", "127.0.0.1:8765"),
            secrets_dir: env_path("RUDRAX_SECRETS_DIR", "/etc/rudrax/secrets"),
            public_base: env_string("RUDRAX_PUBLIC_BASE", "https://cybernexus.lalitpandit.online"),
            secure_cookies: env_bool("RUDRAX_SECURE_COOKIES", true),
            session_idle_minutes: env_num("RUDRAX_SESSION_IDLE_MIN", 45),
            session_absolute_hours: env_num("RUDRAX_SESSION_ABS_HOURS", 12),
            login_max_attempts: env_num("RUDRAX_LOGIN_MAX_ATTEMPTS", 6),
            login_window_minutes: env_num("RUDRAX_LOGIN_WINDOW_MIN", 15),
            login_lock_minutes: env_num("RUDRAX_LOGIN_LOCK_MIN", 15),
            max_concurrent_runs: env_num("RUDRAX_MAX_CONCURRENT_RUNS", 1),
            run_timeout_secs: env_num("RUDRAX_RUN_TIMEOUT_SECS", 1800),
            run_memory_limit: env_string("RUDRAX_RUN_MEM_LIMIT", "768m"),
            run_cpu_limit: env_string("RUDRAX_RUN_CPU_LIMIT", "1.0"),
            oast_enabled: env_bool("RUDRAX_OAST_ENABLED", false),
            max_upload_bytes: env_num("RUDRAX_MAX_UPLOAD_BYTES", 8 * 1024 * 1024),
            history_retention_rows: env_num("RUDRAX_HISTORY_RETENTION_ROWS", 50_000),
            log_level: env_string("RUDRAX_LOG_LEVEL", "rudrax=info,tower_http=warn,sqlx=warn"),
            log_json: env_bool("RUDRAX_LOG_JSON", false),
            tools: ToolPaths::from_env(),
            data_dir,
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("rudrax.db")
    }
    pub fn uploads_dir(&self) -> PathBuf {
        self.data_dir.join("uploads")
    }
    pub fn runs_dir(&self) -> PathBuf {
        self.data_dir.join("runs")
    }
    pub fn reports_dir(&self) -> PathBuf {
        self.data_dir.join("reports")
    }
    pub fn master_key_path(&self) -> PathBuf {
        self.secrets_dir.join("master.key")
    }
    pub fn setup_token_path(&self) -> PathBuf {
        self.secrets_dir.join("setup.token")
    }
}
