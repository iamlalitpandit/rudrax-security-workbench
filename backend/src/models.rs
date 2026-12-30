//! Shared data types and the role/severity vocabularies used by the API.

use serde::{Deserialize, Serialize};

// ------------------------------------------------------------------ roles --

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Operator,
    Viewer,
}

impl Role {
    pub fn parse(s: &str) -> Role {
        match s {
            "admin" => Role::Admin,
            "operator" => Role::Operator,
            _ => Role::Viewer,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
        }
    }
    /// May create/modify projects, scope, credentials and launch tool runs.
    pub fn can_operate(&self) -> bool {
        matches!(self, Role::Admin | Role::Operator)
    }
    /// May manage users, settings and read the audit log.
    pub fn is_admin(&self) -> bool {
        matches!(self, Role::Admin)
    }
}

// --------------------------------------------------------------- severity --

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Severity {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }
}

// ------------------------------------------------------------------ users --

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub password_hash: String,
    pub role: String,
    pub status: String,
    pub totp_secret_enc: Option<String>,
    pub totp_enabled: i64,
    pub failed_attempts: i64,
    pub locked_until: Option<String>,
    pub must_change_pw: i64,
}

#[derive(Serialize)]
pub struct UserPublic {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub role: String,
    pub status: String,
    pub totp_enabled: bool,
    pub must_change_pw: bool,
    pub last_login_at: Option<String>,
    pub created_at: String,
}

// --------------------------------------------------------------- requests --

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct MfaRequest {
    pub code: String,
}

#[derive(Deserialize)]
pub struct SetupRequest {
    pub username: String,
    pub password: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub setup_token: String,
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Deserialize)]
pub struct ProjectRequest {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub client: String,
    #[serde(default = "default_retention")]
    pub retention_days: i64,
}

fn default_retention() -> i64 {
    180
}

#[derive(Deserialize)]
pub struct AuthorizationRequest {
    pub reference: String,
    pub authorized_by: String,
    #[serde(default)]
    pub contact: String,
    pub valid_from: String,
    pub valid_until: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Deserialize)]
pub struct ScopeRuleRequest {
    pub effect: String,
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Deserialize)]
pub struct FindingRequest {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_sev")]
    pub severity: String,
    #[serde(default = "default_conf")]
    pub confidence: String,
    #[serde(default)]
    pub cwe: String,
    #[serde(default)]
    pub cvss_vector: String,
    pub cvss_score: Option<f64>,
    #[serde(default)]
    pub affected_endpoint: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub remediation: String,
    pub operation_id: Option<i64>,
    pub http_entry_id: Option<i64>,
}

fn default_sev() -> String {
    "info".into()
}
fn default_conf() -> String {
    "tentative".into()
}

#[derive(Deserialize)]
pub struct FindingUpdate {
    pub severity: Option<String>,
    pub confidence: Option<String>,
    pub status: Option<String>,
    pub verification: Option<String>,
    pub assignee_id: Option<i64>,
    pub remediation: Option<String>,
    pub description: Option<String>,
    pub duplicate_of: Option<i64>,
}

/// A request the operator composes in the API workspace. The backend performs
/// the fetch so scope and redirect policy are enforced server-side.
#[derive(Deserialize)]
pub struct SendRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
    pub operation_id: Option<i64>,
    pub credential_id: Option<i64>,
    #[serde(default)]
    pub label: String,
}

#[derive(Deserialize)]
pub struct CredentialRequest {
    pub name: String,
    #[serde(default = "default_cred_kind")]
    pub kind: String,
    #[serde(default = "default_header")]
    pub header_name: String,
    pub value: String,
}

fn default_cred_kind() -> String {
    "bearer".into()
}
fn default_header() -> String {
    "Authorization".into()
}

#[derive(Deserialize)]
pub struct RunRequest {
    pub tool: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub profile: String,
    pub collection_id: Option<i64>,
    pub credential_id: Option<i64>,
    /// The operator must explicitly confirm an active test.
    #[serde(default)]
    pub confirm_authorized: bool,
}

#[derive(Deserialize)]
pub struct PaginationQuery {
    #[serde(default)]
    pub offset: i64,
    pub limit: Option<i64>,
    pub q: Option<String>,
}

impl PaginationQuery {
    pub fn limit(&self) -> i64 {
        self.limit.unwrap_or(50).clamp(1, 200)
    }
    pub fn offset(&self) -> i64 {
        self.offset.max(0)
    }
}
