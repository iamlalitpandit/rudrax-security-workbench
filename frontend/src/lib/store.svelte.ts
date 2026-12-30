/**
 * Application state.
 *
 * Svelte 5 runes hold the shared state; this module owns anything more than one
 * view needs (session, selected project, live events, toasts, layout
 * preferences). Views keep their own local fetch state.
 */

import { api, setCsrfToken, type Me, type ProjectSummary, type SystemStatus } from './api';

export type ModuleId =
  | 'overview'
  | 'projects'
  | 'scope'
  | 'history'
  | 'api'
  | 'burp'
  | 'zap'
  | 'caido'
  | 'nuclei'
  | 'schemathesis'
  | 'oast'
  | 'findings'
  | 'reports'
  | 'health'
  | 'audit'
  | 'settings';

export interface Toast {
  id: number;
  kind: 'info' | 'ok' | 'warn' | 'error';
  message: string;
}

export interface LiveEvent {
  type: string;
  [k: string]: unknown;
}

const LS_THEME = 'rudrax.theme';
const LS_RAIL = 'rudrax.rail';
const LS_PROJECT = 'rudrax.project';
const LS_MODULE = 'rudrax.module';

function readLocal(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}
function writeLocal(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* private mode: preferences simply do not persist */
  }
}

class AppStore {
  /** null while the session is still being resolved at startup. */
  me = $state<Me | null>(null);
  booting = $state(true);
  /** Set when the password is accepted but the second factor is still pending. */
  mfaPending = $state(false);
  setupRequired = $state(false);

  projects = $state<ProjectSummary[]>([]);
  activeProjectId = $state<number | null>(null);
  module = $state<ModuleId>('overview');

  status = $state<SystemStatus | null>(null);
  connected = $state(false);
  /** Most recent events, newest first, capped so memory stays flat. */
  events = $state<LiveEvent[]>([]);
  toasts = $state<Toast[]>([]);

  railCollapsed = $state(readLocal(LS_RAIL) === '1');
  theme = $state<'dark' | 'light'>(readLocal(LS_THEME) === 'light' ? 'light' : 'dark');
  paletteOpen = $state(false);

  private socket: WebSocket | null = null;
  private reconnectAt = 0;
  private reconnectTimer: number | null = null;
  private toastSeq = 0;

  get activeProject(): ProjectSummary | null {
    return this.projects.find((p) => p.id === this.activeProjectId) ?? null;
  }

  get canOperate(): boolean {
    return this.me?.role === 'admin' || this.me?.role === 'operator';
  }

  get isAdmin(): boolean {
    return this.me?.role === 'admin';
  }

  /** True when the active project may be actively tested right now. */
  get testingReady(): boolean {
    const p = this.activeProject;
    return !!p && p.authorization.valid;
  }

  // ------------------------------------------------------------- session --

  async boot(): Promise<void> {
    this.booting = true;
    try {
      const setup = await api.get<{ setup_required: boolean }>('/setup/status');
      this.setupRequired = setup.setup_required;
      if (setup.setup_required) {
        this.me = null;
        return;
      }
      await this.loadSession();
    } catch (e) {
      this.toast('error', (e as Error).message);
    } finally {
      this.booting = false;
    }
  }

  async loadSession(): Promise<void> {
    try {
      const me = await api.get<Me>('/auth/me');
      setCsrfToken(me.csrf_token);
      this.me = me;
      this.mfaPending = false;
      await this.loadProjects();
      this.connect();
      void this.refreshStatus();
    } catch {
      // Not signed in, or MFA still pending: the shell shows the right screen.
      this.me = null;
    }
  }

  async loadProjects(): Promise<void> {
    const res = await api.get<{ projects: ProjectSummary[] }>('/projects');
    this.projects = res.projects;

    const remembered = Number(readLocal(LS_PROJECT));
    if (this.activeProjectId && res.projects.some((p) => p.id === this.activeProjectId)) {
      // keep the current selection
    } else if (remembered && res.projects.some((p) => p.id === remembered)) {
      this.activeProjectId = remembered;
    } else {
      this.activeProjectId = res.projects[0]?.id ?? null;
    }

    const mod = readLocal(LS_MODULE) as ModuleId | null;
    if (mod) this.module = mod;
  }

  async refreshStatus(): Promise<void> {
    try {
      this.status = await api.get<SystemStatus>('/system/status');
    } catch {
      /* a transient failure here must not break the shell */
    }
  }

  async signOut(): Promise<void> {
    try {
      await api.post('/auth/logout');
    } catch {
      /* the session may already be gone; the local reset is what matters */
    }
    this.disconnect();
    this.me = null;
    this.mfaPending = false;
    this.projects = [];
    this.activeProjectId = null;
    setCsrfToken('');
  }

  /** Called by the API client when any request sees a 401. */
  sessionLost(): void {
    if (!this.me) return;
    this.me = null;
    this.disconnect();
    this.toast('warn', 'Your session ended. Sign in again.');
  }

  // --------------------------------------------------------------- live --

  connect(): void {
    if (this.socket || !this.me) return;

    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${location.host}/api/events`);
    this.socket = ws;

    ws.onopen = () => {
      this.connected = true;
      this.reconnectAt = 0;
    };

    ws.onmessage = (ev) => {
      let parsed: LiveEvent;
      try {
        parsed = JSON.parse(ev.data as string) as LiveEvent;
      } catch {
        return;
      }
      this.handleEvent(parsed);
    };

    ws.onclose = () => {
      this.connected = false;
      this.socket = null;
      if (this.me) this.scheduleReconnect();
    };

    ws.onerror = () => {
      // onclose always follows, so reconnection is handled there.
    };
  }

  private handleEvent(ev: LiveEvent): void {
    // Keep a bounded tail for the activity view.
    this.events = [ev, ...this.events].slice(0, 200);

    switch (ev.type) {
      case 'session_revoked':
      case 'session_expired':
        this.toast('warn', String(ev.reason ?? 'This session is no longer valid.'));
        this.me = null;
        this.disconnect();
        break;
      case 'run_finished': {
        const status = String(ev.status ?? '');
        const imported = Number(ev.findings_imported ?? 0);
        this.toast(
          status === 'completed' ? 'ok' : 'warn',
          `Run #${ev.run_id} ${status}` +
            (imported > 0 ? ` — ${imported} finding(s) imported as unverified` : ''),
        );
        void this.refreshStatus();
        break;
      }
      case 'run_started':
        this.toast('info', `Run #${ev.run_id} started (${ev.tool}).`);
        void this.refreshStatus();
        break;
      case 'finding_created':
        void this.loadProjects();
        break;
      case 'heartbeat':
        if (this.status) this.status.uptime_secs = Number(ev.uptime_secs ?? 0);
        break;
      case 'lagged':
        this.toast('warn', 'Live events were dropped; refresh to catch up.');
        break;
      default:
        break;
    }
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer !== null) return;
    // Back off to at most 15s so a restarting backend is not hammered.
    const delay = Math.min(15000, 500 * 2 ** this.reconnectAt++);
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, delay);
  }

  disconnect(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.socket?.close();
    this.socket = null;
    this.connected = false;
  }

  // ------------------------------------------------------------ chrome --

  toast(kind: Toast['kind'], message: string): void {
    const id = ++this.toastSeq;
    this.toasts = [...this.toasts, { id, kind, message }];
    // Errors stay until dismissed; everything else clears itself.
    if (kind !== 'error') {
      window.setTimeout(() => this.dismiss(id), 5000);
    }
  }

  dismiss(id: number): void {
    this.toasts = this.toasts.filter((t) => t.id !== id);
  }

  selectProject(id: number): void {
    this.activeProjectId = id;
    writeLocal(LS_PROJECT, String(id));
  }

  go(module: ModuleId): void {
    this.module = module;
    writeLocal(LS_MODULE, module);
    this.paletteOpen = false;
  }

  toggleRail(): void {
    this.railCollapsed = !this.railCollapsed;
    writeLocal(LS_RAIL, this.railCollapsed ? '1' : '0');
  }

  setTheme(theme: 'dark' | 'light'): void {
    this.theme = theme;
    document.documentElement.dataset.theme = theme;
    writeLocal(LS_THEME, theme);
  }

  toggleTheme(): void {
    this.setTheme(this.theme === 'dark' ? 'light' : 'dark');
  }
}

export const store = new AppStore();
