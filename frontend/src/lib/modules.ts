/** Navigation definition shared by the rail, the command palette and the shell. */

import type { ModuleId } from './store.svelte';

export interface ModuleDef {
  id: ModuleId;
  label: string;
  group: 'workspace' | 'tools' | 'results' | 'system';
  /** Single-character glyph used by the collapsed rail. */
  glyph: string;
  /** Needs a selected project to show anything useful. */
  needsProject: boolean;
  /** Admin-only modules are hidden from other roles. */
  adminOnly?: boolean;
  /** Shown in the command palette and as the rail tooltip. */
  hint: string;
  /** Keyboard shortcut digit, where one is assigned. */
  key?: string;
}

export const MODULES: ModuleDef[] = [
  {
    id: 'overview',
    label: 'Overview',
    group: 'workspace',
    glyph: 'O',
    needsProject: false,
    hint: 'Engagement status, authorization validity and recent activity',
    key: '1',
  },
  {
    id: 'projects',
    label: 'Projects',
    group: 'workspace',
    glyph: 'P',
    needsProject: false,
    hint: 'Create and manage engagements, owners and retention',
    key: '2',
  },
  {
    id: 'scope',
    label: 'Scope',
    group: 'workspace',
    glyph: 'S',
    needsProject: true,
    hint: 'Authorization records, permitted and excluded targets',
    key: '3',
  },
  {
    id: 'api',
    label: 'API Workspace',
    group: 'workspace',
    glyph: 'A',
    needsProject: true,
    hint: 'Import OpenAPI, GraphQL and gRPC documents; inspect and send requests',
    key: '4',
  },
  {
    id: 'history',
    label: 'HTTP History',
    group: 'workspace',
    glyph: 'H',
    needsProject: true,
    hint: 'Requests RudraX sent, with full request and response evidence',
    key: '5',
  },

  {
    id: 'burp',
    label: 'Burp Suite',
    group: 'tools',
    glyph: 'B',
    needsProject: false,
    hint: "Burp's own desktop UI over an authenticated remote desktop",
  },
  {
    id: 'zap',
    label: 'OWASP ZAP',
    group: 'tools',
    glyph: 'Z',
    needsProject: false,
    hint: "ZAP's own Webswing UI and report import",
  },
  {
    id: 'caido',
    label: 'Caido',
    group: 'tools',
    glyph: 'C',
    needsProject: false,
    hint: "Caido's own web UI behind this session gate",
  },
  {
    id: 'nuclei',
    label: 'Nuclei',
    group: 'tools',
    glyph: 'N',
    needsProject: true,
    hint: 'Template scanning in a resource-limited container',
  },
  {
    id: 'schemathesis',
    label: 'Schemathesis',
    group: 'tools',
    glyph: 'T',
    needsProject: true,
    hint: 'Schema conformance and input handling against an imported document',
  },
  {
    id: 'oast',
    label: 'OAST',
    group: 'tools',
    glyph: 'I',
    needsProject: true,
    hint: 'Out-of-band interaction listener, disabled by default',
  },

  {
    id: 'findings',
    label: 'Findings',
    group: 'results',
    glyph: 'F',
    needsProject: true,
    hint: 'Triage, verify and track issues with evidence',
    key: '6',
  },
  {
    id: 'reports',
    label: 'Reports',
    group: 'results',
    glyph: 'R',
    needsProject: true,
    hint: 'Export redacted JSON, CSV and HTML reports',
    key: '7',
  },

  {
    id: 'health',
    label: 'Service Health',
    group: 'system',
    glyph: 'V',
    needsProject: false,
    hint: 'Installed versions, endpoints and container state',
  },
  {
    id: 'audit',
    label: 'Audit Log',
    group: 'system',
    glyph: 'L',
    needsProject: false,
    adminOnly: true,
    hint: 'Who did what, when, and whether it was permitted',
  },
  {
    id: 'settings',
    label: 'Settings',
    group: 'system',
    glyph: 'G',
    needsProject: false,
    hint: 'Account, MFA, sessions, users and appearance',
  },
];

export const GROUP_LABELS: Record<ModuleDef['group'], string> = {
  workspace: 'Workspace',
  tools: 'Tools',
  results: 'Results',
  system: 'System',
};

export function moduleById(id: ModuleId): ModuleDef | undefined {
  return MODULES.find((m) => m.id === id);
}
