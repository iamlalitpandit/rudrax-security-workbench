-- RudraX Security Workbench — initial schema
-- SQLite. All timestamps stored as RFC3339 UTC text.

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------- identity --
CREATE TABLE IF NOT EXISTS users (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    username           TEXT    NOT NULL UNIQUE,
    display_name       TEXT    NOT NULL DEFAULT '',
    email              TEXT    NOT NULL DEFAULT '',
    password_hash      TEXT    NOT NULL,
    role               TEXT    NOT NULL DEFAULT 'viewer',      -- admin | operator | viewer
    status             TEXT    NOT NULL DEFAULT 'active',      -- active | disabled
    totp_secret_enc    TEXT,                                   -- AES-256-GCM sealed base32 secret
    totp_enabled       INTEGER NOT NULL DEFAULT 0,
    totp_confirmed_at  TEXT,
    recovery_codes_enc TEXT,                                   -- sealed JSON array of argon2 hashes
    failed_attempts    INTEGER NOT NULL DEFAULT 0,
    locked_until       TEXT,
    last_login_at      TEXT,
    must_change_pw     INTEGER NOT NULL DEFAULT 0,
    created_at         TEXT    NOT NULL,
    updated_at         TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);

CREATE TABLE IF NOT EXISTS sessions (
    id                  TEXT PRIMARY KEY,                      -- opaque session id (public part)
    user_id             INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          TEXT NOT NULL,                         -- sha256 of the cookie secret part
    csrf_secret         TEXT NOT NULL,
    mfa_satisfied       INTEGER NOT NULL DEFAULT 0,
    created_at          TEXT NOT NULL,
    last_seen_at        TEXT NOT NULL,
    idle_expires_at     TEXT NOT NULL,
    absolute_expires_at TEXT NOT NULL,
    revoked_at          TEXT,
    ip                  TEXT NOT NULL DEFAULT '',
    user_agent          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_exp  ON sessions(absolute_expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL,
    ip         TEXT NOT NULL,
    ok         INTEGER NOT NULL,
    at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_at ON login_attempts(at);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip ON login_attempts(ip, at);

-- ---------------------------------------------------------------- projects --
CREATE TABLE IF NOT EXISTS projects (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    key             TEXT    NOT NULL UNIQUE,                   -- short slug used in UI/paths
    name            TEXT    NOT NULL,
    description     TEXT    NOT NULL DEFAULT '',
    owner_id        INTEGER NOT NULL REFERENCES users(id),
    client          TEXT    NOT NULL DEFAULT '',
    status          TEXT    NOT NULL DEFAULT 'active',         -- active | archived
    retention_days  INTEGER NOT NULL DEFAULT 180,
    max_concurrent  INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS authorizations (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    reference      TEXT    NOT NULL,                           -- engagement / PO / letter ref
    authorized_by  TEXT    NOT NULL,
    contact        TEXT    NOT NULL DEFAULT '',
    valid_from     TEXT    NOT NULL,
    valid_until    TEXT    NOT NULL,
    methods        TEXT    NOT NULL DEFAULT '[]',              -- JSON array: passive, active_scan, fuzzing, ...
    notes          TEXT    NOT NULL DEFAULT '',
    created_at     TEXT    NOT NULL,
    created_by     INTEGER NOT NULL REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_auth_project ON authorizations(project_id);

CREATE TABLE IF NOT EXISTS scope_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    effect      TEXT    NOT NULL,                              -- include | exclude
    kind        TEXT    NOT NULL,                              -- domain | wildcard | ip | cidr | url
    value       TEXT    NOT NULL,
    note        TEXT    NOT NULL DEFAULT '',
    created_at  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scope_project ON scope_rules(project_id, effect);

-- ------------------------------------------------------------ api registry --
CREATE TABLE IF NOT EXISTS api_collections (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name        TEXT    NOT NULL,
    kind        TEXT    NOT NULL,                              -- openapi | graphql | grpc
    spec_version TEXT   NOT NULL DEFAULT '',
    base_url    TEXT    NOT NULL DEFAULT '',
    source_name TEXT    NOT NULL DEFAULT '',
    raw_path    TEXT    NOT NULL DEFAULT '',                   -- stored original document
    op_count    INTEGER NOT NULL DEFAULT 0,
    meta        TEXT    NOT NULL DEFAULT '{}',
    created_at  TEXT    NOT NULL,
    created_by  INTEGER NOT NULL REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_coll_project ON api_collections(project_id);

CREATE TABLE IF NOT EXISTS api_operations (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    collection_id  INTEGER NOT NULL REFERENCES api_collections(id) ON DELETE CASCADE,
    project_id     INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    method         TEXT    NOT NULL,
    path           TEXT    NOT NULL,
    operation_id   TEXT    NOT NULL DEFAULT '',
    summary        TEXT    NOT NULL DEFAULT '',
    description    TEXT    NOT NULL DEFAULT '',
    tags           TEXT    NOT NULL DEFAULT '[]',
    parameters     TEXT    NOT NULL DEFAULT '[]',
    request_body   TEXT    NOT NULL DEFAULT '{}',
    responses      TEXT    NOT NULL DEFAULT '{}',
    security       TEXT    NOT NULL DEFAULT '[]',
    deprecated     INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ops_collection ON api_operations(collection_id);
CREATE INDEX IF NOT EXISTS idx_ops_project    ON api_operations(project_id, method);
CREATE INDEX IF NOT EXISTS idx_ops_path       ON api_operations(project_id, path);

-- ----------------------------------------------------------- http evidence --
CREATE TABLE IF NOT EXISTS http_entries (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    operation_id  INTEGER REFERENCES api_operations(id) ON DELETE SET NULL,
    source        TEXT    NOT NULL DEFAULT 'rudrax',           -- rudrax | burp | zap | caido | import
    method        TEXT    NOT NULL,
    url           TEXT    NOT NULL,
    host          TEXT    NOT NULL DEFAULT '',
    status        INTEGER NOT NULL DEFAULT 0,
    req_headers   TEXT    NOT NULL DEFAULT '{}',
    req_body      TEXT    NOT NULL DEFAULT '',
    res_headers   TEXT    NOT NULL DEFAULT '{}',
    res_body      TEXT    NOT NULL DEFAULT '',
    res_mime      TEXT    NOT NULL DEFAULT '',
    duration_ms   INTEGER NOT NULL DEFAULT 0,
    size_bytes    INTEGER NOT NULL DEFAULT 0,
    note          TEXT    NOT NULL DEFAULT '',
    label         TEXT    NOT NULL DEFAULT '',                 -- e.g. authz comparison label
    created_at    TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_http_project ON http_entries(project_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_http_op      ON http_entries(operation_id);
CREATE INDEX IF NOT EXISTS idx_http_host    ON http_entries(project_id, host);
CREATE INDEX IF NOT EXISTS idx_http_status  ON http_entries(project_id, status);

-- ---------------------------------------------------------------- findings --
CREATE TABLE IF NOT EXISTS findings (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id        INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    operation_id      INTEGER REFERENCES api_operations(id) ON DELETE SET NULL,
    http_entry_id     INTEGER REFERENCES http_entries(id) ON DELETE SET NULL,
    title             TEXT    NOT NULL,
    description       TEXT    NOT NULL DEFAULT '',
    severity          TEXT    NOT NULL DEFAULT 'info',         -- critical|high|medium|low|info
    confidence        TEXT    NOT NULL DEFAULT 'tentative',    -- certain|firm|tentative
    cwe               TEXT    NOT NULL DEFAULT '',
    cvss_vector       TEXT    NOT NULL DEFAULT '',
    cvss_score        REAL,
    affected_endpoint TEXT    NOT NULL DEFAULT '',
    evidence          TEXT    NOT NULL DEFAULT '',
    remediation       TEXT    NOT NULL DEFAULT '',
    source_tool       TEXT    NOT NULL DEFAULT 'manual',
    source_run_id     INTEGER,
    verification      TEXT    NOT NULL DEFAULT 'unverified',   -- unverified|verified|false_positive
    status            TEXT    NOT NULL DEFAULT 'open',         -- open|triaged|in_progress|resolved|accepted_risk|duplicate
    assignee_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    duplicate_of      INTEGER REFERENCES findings(id) ON DELETE SET NULL,
    dedupe_hash       TEXT    NOT NULL DEFAULT '',
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL,
    created_by        INTEGER REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_find_project  ON findings(project_id, severity);
CREATE INDEX IF NOT EXISTS idx_find_status   ON findings(project_id, status);
CREATE INDEX IF NOT EXISTS idx_find_dedupe   ON findings(project_id, dedupe_hash);
CREATE INDEX IF NOT EXISTS idx_find_op       ON findings(operation_id);

CREATE TABLE IF NOT EXISTS finding_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    kind        TEXT    NOT NULL,
    detail      TEXT    NOT NULL DEFAULT '',
    created_at  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fevents ON finding_events(finding_id, id DESC);

-- --------------------------------------------------------------- tool runs --
CREATE TABLE IF NOT EXISTS tool_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tool          TEXT    NOT NULL,                            -- nuclei | schemathesis | interactsh
    profile       TEXT    NOT NULL DEFAULT '',
    target        TEXT    NOT NULL DEFAULT '',
    args          TEXT    NOT NULL DEFAULT '[]',               -- typed, validated argv (no shell)
    status        TEXT    NOT NULL DEFAULT 'queued',           -- queued|running|succeeded|failed|cancelled|timeout
    exit_code     INTEGER,
    container_id  TEXT    NOT NULL DEFAULT '',
    log_path      TEXT    NOT NULL DEFAULT '',
    report_path   TEXT    NOT NULL DEFAULT '',
    findings_imported INTEGER NOT NULL DEFAULT 0,
    error         TEXT    NOT NULL DEFAULT '',
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    requested_by  INTEGER NOT NULL REFERENCES users(id),
    queued_at     TEXT    NOT NULL,
    started_at    TEXT,
    finished_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_project ON tool_runs(project_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_runs_status  ON tool_runs(status);

-- ------------------------------------------------------------- credentials --
CREATE TABLE IF NOT EXISTS credentials (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name        TEXT    NOT NULL,
    kind        TEXT    NOT NULL DEFAULT 'bearer',             -- bearer | header | basic | cookie | apikey
    header_name TEXT    NOT NULL DEFAULT 'Authorization',
    value_enc   TEXT    NOT NULL,                              -- AES-256-GCM sealed
    hint        TEXT    NOT NULL DEFAULT '',                   -- last 4 chars for identification
    created_at  TEXT    NOT NULL,
    created_by  INTEGER NOT NULL REFERENCES users(id),
    UNIQUE(project_id, name)
);

-- ------------------------------------------------------------------ audit --
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          TEXT    NOT NULL,
    actor_id    INTEGER,
    actor_name  TEXT    NOT NULL DEFAULT 'anonymous',
    action      TEXT    NOT NULL,
    object_type TEXT    NOT NULL DEFAULT '',
    object_id   TEXT    NOT NULL DEFAULT '',
    project_id  INTEGER,
    ip          TEXT    NOT NULL DEFAULT '',
    result      TEXT    NOT NULL DEFAULT 'ok',                 -- ok | denied | error
    detail      TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_at     ON audit_log(id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor  ON audit_log(actor_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);

-- ---------------------------------------------------------------- reports --
CREATE TABLE IF NOT EXISTS reports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name        TEXT    NOT NULL,
    format      TEXT    NOT NULL,                              -- json | csv | html
    path        TEXT    NOT NULL,
    size_bytes  INTEGER NOT NULL DEFAULT 0,
    filters     TEXT    NOT NULL DEFAULT '{}',
    created_at  TEXT    NOT NULL,
    created_by  INTEGER NOT NULL REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_reports_project ON reports(project_id, id DESC);

-- --------------------------------------------------------------- settings --
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_prefs (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key     TEXT    NOT NULL,
    value   TEXT    NOT NULL,
    PRIMARY KEY (user_id, key)
);
