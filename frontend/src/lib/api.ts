/**
 * Typed API client.
 *
 * Every mutating call carries the CSRF header the backend requires. A 401 means
 * the session is gone, so the client clears local state and lets the shell show
 * the login screen rather than leaving a half-authenticated UI on screen.
 */

const CSRF_HEADER = 'X-RudraX-CSRF';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly retryAfter?: number,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

let csrfToken = '';
let onUnauthenticated: (() => void) | null = null;

export function setCsrfToken(token: string): void {
  csrfToken = token;
}
export function getCsrfToken(): string {
  return csrfToken;
}
export function setUnauthenticatedHandler(fn: () => void): void {
  onUnauthenticated = fn;
}

type Query = Record<string, string | number | boolean | undefined | null>;

function withQuery(path: string, query?: Query): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v !== undefined && v !== null && v !== '') params.set(k, String(v));
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  query?: Query,
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  const mutating = method !== 'GET' && method !== 'HEAD';

  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (mutating && csrfToken) headers[CSRF_HEADER] = csrfToken;

  let res: Response;
  try {
    res = await fetch(withQuery(`/api${path}`, query), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      // The session cookie is HttpOnly, so it must ride along explicitly.
      credentials: 'same-origin',
      redirect: 'error',
    });
  } catch (e) {
    throw new ApiError(0, `the server is unreachable (${(e as Error).message})`);
  }

  if (res.status === 204) return undefined as T;

  const isJson = res.headers.get('content-type')?.includes('application/json');
  const payload = isJson ? await res.json().catch(() => null) : await res.text();

  if (!res.ok) {
    const message =
      (isJson && payload && typeof payload === 'object' && 'error' in payload
        ? String((payload as { error: unknown }).error)
        : typeof payload === 'string' && payload.trim()
          ? payload.trim()
          : res.statusText) || `request failed with ${res.status}`;

    if (res.status === 401) {
      csrfToken = '';
      onUnauthenticated?.();
    }

    const retryAfter = Number(res.headers.get('retry-after')) || undefined;
    throw new ApiError(res.status, message, retryAfter);
  }

  return payload as T;
}

export const api = {
  get: <T>(path: string, query?: Query) => request<T>('GET', path, undefined, query),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body),
  patch: <T>(path: string, body?: unknown) => request<T>('PATCH', path, body),
  del: <T>(path: string) => request<T>('DELETE', path),
};

/**
 * Trigger a file download for a report. Uses a normal navigation so the browser
 * handles Content-Disposition; the session cookie authenticates it.
 */
export function downloadReport(projectId: number, format: string, opts: Query = {}): void {
  const url = withQuery(`/api/projects/${projectId}/report`, { format, ...opts });
  const a = document.createElement('a');
  a.href = url;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
}

// ------------------------------------------------------------------ types --

export interface Me {
  id: number;
  username: string;
  display_name: string;
  email: string;
  role: 'admin' | 'operator' | 'viewer';
  totp_enabled: boolean;
  must_change_password: boolean;
  last_login_at: string | null;
  created_at: string;
  remaining_recovery_codes: number;
  csrf_token: string;
  session_id: string;
}

export interface AuthorizationSummary {
  present: boolean;
  valid: boolean;
  reference: string;
  valid_until: string | null;
  methods: string[];
}

export interface ProjectSummary {
  id: number;
  key: string;
  name: string;
  client: string;
  status: 'active' | 'archived';
  created_at: string;
  owner: string;
  authorization: AuthorizationSummary;
  findings: number;
  open_high_or_critical: number;
}

export interface ScopeRule {
  id: number;
  effect?: 'include' | 'exclude';
  kind: 'domain' | 'wildcard' | 'ip' | 'cidr' | 'url';
  value: string;
}

export interface ProjectDetail {
  id: number;
  key: string;
  name: string;
  description: string;
  client: string;
  status: string;
  retention_days: number;
  created_at: string;
  owner: string;
  authorization: AuthorizationSummary;
  scope: { include: ScopeRule[]; exclude: ScopeRule[] };
  severity_counts: Record<string, number>;
  stats: { collections: number; operations: number; requests: number };
  testing_ready: boolean;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface Finding {
  id: number;
  title: string;
  severity: Severity;
  confidence: string;
  status: string;
  verification: 'verified' | 'unverified' | 'not_reproducible';
  affected_endpoint: string;
  cvss_score: number | null;
  cwe: string;
  source_tool: string;
  created_at: string;
  assignee_id: number | null;
}

export interface ToolInfo {
  id: string;
  name: string;
  ui_provider: string;
  installed: boolean;
  version: string | null;
  state: string;
  detail: string;
  endpoint: string | null;
  capabilities: string[];
  checked_at: string;
  runnable: boolean;
  integration_note: string;
}

export interface ApiOperation {
  id: number;
  collection_id: number;
  method: string;
  path: string;
  operation_id: string;
  summary: string;
  deprecated: boolean;
  tags: string[];
}

export interface HttpEntry {
  id: number;
  operation_id: number | null;
  source: string;
  method: string;
  url: string;
  host: string;
  status: number;
  duration_ms: number;
  size_bytes: number;
  label: string;
  created_at: string;
}

export interface ToolRun {
  id: number;
  tool: string;
  profile: string;
  target: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  exit_code: number | null;
  findings_imported: number;
  queued_at: string;
  started_at: string | null;
  finished_at: string | null;
  requested_by: string;
}

export interface SystemStatus {
  uptime_secs: number;
  active_projects: number;
  open_high_or_critical: number;
  active_runs: number;
  run_slots_total: number;
  run_slots_available: number;
  event_subscribers: number;
  oast_enabled: boolean;
  database_bytes: number;
  active_sessions?: number;
  audit_entries?: number;
  data_dir?: string;
  run_limits?: { memory: string; cpus: string; timeout_secs: number };
}
