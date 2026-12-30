<script lang="ts">
  import { api, type ToolRun, type ToolInfo } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp, relative, titleCase } from '../lib/format';

  interface Props {
    tool: 'nuclei' | 'schemathesis' | 'interactsh';
  }
  const { tool }: Props = $props();

  interface Profile {
    id: string;
    description: string;
  }
  interface ProfileSet {
    method: string;
    profiles: Profile[];
    requires_collection?: boolean;
  }
  interface Collection {
    id: number;
    name: string;
    kind: string;
    base_url: string;
    operations: number;
  }
  interface Credential {
    id: number;
    name: string;
    kind: string;
  }
  interface RunDetail {
    id: number;
    tool: string;
    profile: string;
    target: string;
    status: string;
    exit_code: number | null;
    error: string;
    findings_imported: number;
    queued_at: string;
    started_at: string | null;
    finished_at: string | null;
    has_report: boolean;
    argv: string[];
  }

  let profiles = $state<ProfileSet | null>(null);
  let info = $state<ToolInfo | null>(null);
  let runs = $state<ToolRun[]>([]);
  let collections = $state<Collection[]>([]);
  let credentials = $state<Credential[]>([]);
  let slotsAvailable = $state(1);

  let target = $state('');
  let profile = $state('');
  let collectionId = $state<number | ''>('');
  let credentialId = $state<number | ''>('');
  let confirmed = $state(false);
  let starting = $state(false);

  let selectedRun = $state<RunDetail | null>(null);
  let selectedId = $state<number | null>(null);
  let logLines = $state<string[]>([]);
  let liveLines = $state<string[]>([]);

  const pid = $derived(store.activeProjectId);
  const label = $derived(
    tool === 'interactsh' ? 'OAST listener' : titleCase(tool),
  );

  async function loadStatic() {
    try {
      const [p, t] = await Promise.all([
        api.get<Record<string, ProfileSet>>('/tools/profiles'),
        api.get<ToolInfo>(`/tools/${tool}/health`),
      ]);
      profiles = p[tool] ?? null;
      info = t;
      if (!profile && profiles?.profiles.length) {
        profile = profiles.profiles[0]?.id ?? '';
      }
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  async function loadRuns(id: number) {
    try {
      const res = await api.get<{ runs: ToolRun[]; slots_available: number }>(
        `/projects/${id}/runs`,
        { limit: 40 },
      );
      runs = res.runs.filter((r) => r.tool === tool);
      slotsAvailable = res.slots_available;
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  async function loadProjectBits(id: number) {
    try {
      const [c, cr] = await Promise.all([
        api.get<{ collections: Collection[] }>(`/projects/${id}/collections`),
        api.get<{ credentials: Credential[] }>(`/projects/${id}/credentials`),
      ]);
      collections = c.collections;
      credentials = cr.credentials;
    } catch {
      /* the launcher still works without these */
    }
  }

  $effect(() => {
    void tool;
    void loadStatic();
  });

  $effect(() => {
    const id = pid;
    if (id !== null) {
      void loadRuns(id);
      void loadProjectBits(id);
    }
  });

  // Live run output arrives over the event stream; only lines for the run being
  // viewed (or the newest active run) are shown.
  $effect(() => {
    const latest = store.events[0];
    if (!latest) return;
    if (latest.type === 'run_output' && Number(latest.run_id) === selectedId) {
      liveLines = [...liveLines, String(latest.line)].slice(-400);
    }
    if (
      (latest.type === 'run_finished' || latest.type === 'run_started' || latest.type === 'run_queued') &&
      pid !== null
    ) {
      void loadRuns(pid);
      if (latest.type === 'run_finished' && Number(latest.run_id) === selectedId) {
        void openRun(Number(latest.run_id));
      }
    }
  });

  async function start(e: SubmitEvent) {
    e.preventDefault();
    if (pid === null) return;
    starting = true;
    try {
      const res = await api.post<{ run_id: number; description: string; notice: string }>(
        `/projects/${pid}/runs`,
        {
          tool,
          target: target.trim(),
          profile,
          collection_id: collectionId === '' ? null : collectionId,
          credential_id: credentialId === '' ? null : credentialId,
          confirm_authorized: confirmed,
        },
      );
      store.toast('ok', res.description);
      confirmed = false;
      await loadRuns(pid);
      selectedId = res.run_id;
      liveLines = [];
      await openRun(res.run_id);
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      starting = false;
    }
  }

  async function openRun(runId: number) {
    if (pid === null) return;
    selectedId = runId;
    try {
      const [d, l] = await Promise.all([
        api.get<RunDetail>(`/projects/${pid}/runs/${runId}`),
        api.get<{ lines: string[] }>(`/projects/${pid}/runs/${runId}/log`, { tail: 400 }),
      ]);
      selectedRun = d;
      logLines = l.lines;
      liveLines = [];
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  async function cancel(runId: number) {
    if (pid === null) return;
    try {
      await api.post(`/projects/${pid}/runs/${runId}/cancel`);
      store.toast('info', `Cancelling run #${runId}…`);
      await loadRuns(pid);
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  const needsCollection = $derived(!!profiles?.requires_collection);
  const canStart = $derived(
    store.canOperate &&
      store.testingReady &&
      !starting &&
      confirmed &&
      profile !== '' &&
      (tool === 'interactsh' || target.trim().length > 0) &&
      (!needsCollection || collectionId !== ''),
  );
  const activeRun = $derived(runs.find((r) => r.status === 'running' || r.status === 'queued'));
  const shownLog = $derived([...logLines, ...liveLines]);
</script>

<div class="wrap">
  <div class="left">
    <section class="panel">
      <header>
        <span class="title">{label}</span>
        <span class="spacer"></span>
        {#if info}
          <span class="badge {info.installed ? 'ok' : 'critical'}">
            {info.installed ? (info.version ?? 'installed') : 'not installed'}
          </span>
        {/if}
      </header>
      <div class="body pad">
        {#if info?.integration_note}
          <div class="notice">{info.integration_note}</div>
        {/if}

        {#if tool === 'interactsh' && !store.status?.oast_enabled}
          <div class="notice warn" style="margin-top:var(--s2)">
            OAST is disabled on this server. Interaction data would be sent to a public interactsh
            server, so it stays off until an administrator enables it deliberately.
          </div>
        {/if}

        {#if !info?.installed}
          <div class="notice danger" style="margin-top:var(--s2)">
            {info?.detail || 'This tool is not available on the host.'}
          </div>
        {/if}

        {#if !store.testingReady}
          <div class="notice danger" style="margin-top:var(--s2)">
            This project has no valid authorization record. Runs are refused until one is recorded
            in Scope.
          </div>
        {/if}

        <form onsubmit={start} style="margin-top:var(--s3)">
          {#if tool !== 'interactsh'}
            <label class="field">
              <span class="label">Target</span>
              <input
                type="text"
                bind:value={target}
                class="mono"
                placeholder="https://api.example.com"
                spellcheck="false"
              />
              <span class="hint">Checked against this project's scope rules before launch.</span>
            </label>
          {/if}

          <label class="field">
            <span class="label">Profile</span>
            <select bind:value={profile}>
              {#each profiles?.profiles ?? [] as p (p.id)}
                <option value={p.id}>{p.id}</option>
              {/each}
            </select>
            <span class="hint">
              {profiles?.profiles.find((p) => p.id === profile)?.description ?? ''}
            </span>
          </label>

          {#if needsCollection}
            <label class="field">
              <span class="label">API document</span>
              <select bind:value={collectionId}>
                <option value="">select a document</option>
                {#each collections as c (c.id)}
                  <option value={c.id}>{c.name} ({c.operations} ops)</option>
                {/each}
              </select>
              {#if !collections.length}
                <span class="hint">Import an OpenAPI document in the API workspace first.</span>
              {/if}
            </label>
          {/if}

          {#if credentials.length}
            <label class="field">
              <span class="label">Credential</span>
              <select bind:value={credentialId}>
                <option value="">none</option>
                {#each credentials as c (c.id)}
                  <option value={c.id}>{c.name} ({c.kind})</option>
                {/each}
              </select>
              <span class="hint">Injected server-side; never written into the run's arguments.</span>
            </label>
          {/if}

          <label class="chk">
            <input type="checkbox" bind:checked={confirmed} />
            <span>
              I confirm this target is covered by the recorded authorization and that
              {profiles?.method ?? 'this method'} is permitted.
            </span>
          </label>

          <div class="row" style="margin-top:var(--s3)">
            <button class="btn primary" type="submit" disabled={!canStart}>
              {#if starting}<span class="spinner"></span>{/if}
              Start run
            </button>
            {#if slotsAvailable === 0}
              <span class="muted" style="font-size:11px">
                Another job holds the single run slot; this one will queue.
              </span>
            {/if}
          </div>
        </form>
      </div>
    </section>

    <section class="panel grow">
      <header>
        <span class="title">Runs</span>
        <span class="spacer"></span>
        {#if activeRun}
          <button class="btn danger sm" onclick={() => cancel(activeRun.id)}>
            Cancel #{activeRun.id}
          </button>
        {/if}
      </header>
      <div class="body">
        {#if !runs.length}
          <div class="empty">
            <div class="why">No runs for this tool in this project yet.</div>
          </div>
        {:else}
          <table class="data">
            <thead>
              <tr>
                <th style="width:54px">Run</th>
                <th style="width:110px">Profile</th>
                <th>Target</th>
                <th style="width:88px">Status</th>
                <th class="num" style="width:72px">Findings</th>
                <th style="width:80px">Queued</th>
              </tr>
            </thead>
            <tbody>
              {#each runs as r (r.id)}
                <tr class="clickable" class:selected={selectedId === r.id} onclick={() => openRun(r.id)}>
                  <td class="mono strong">#{r.id}</td>
                  <td class="muted">{r.profile}</td>
                  <td class="mono truncate" title={r.target}>{r.target || '—'}</td>
                  <td>
                    <span
                      class="badge {r.status === 'completed'
                        ? 'ok'
                        : r.status === 'failed'
                          ? 'critical'
                          : r.status === 'running'
                            ? 'medium'
                            : 'info'}"
                    >
                      {r.status}
                    </span>
                  </td>
                  <td class="num">{r.findings_imported}</td>
                  <td class="muted nowrap">{relative(r.queued_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    </section>
  </div>

  <section class="panel right">
    <header>
      <span class="title">{selectedRun ? `Run #${selectedRun.id}` : 'Run output'}</span>
      <span class="spacer"></span>
      {#if selectedRun?.status === 'running'}
        <span class="row" style="gap:5px"><span class="spinner"></span><span class="muted" style="font-size:11px">live</span></span>
      {/if}
    </header>
    <div class="body">
      {#if !selectedRun}
        <div class="empty">
          <div class="what">No run selected</div>
          <div class="why">
            Start a run or select one to see its arguments and output. Logs are redacted before
            they are written to disk.
          </div>
        </div>
      {:else}
        <div class="runmeta">
          <div><span class="k">Status</span><span class="mono">{selectedRun.status}{selectedRun.exit_code !== null ? ` (exit ${selectedRun.exit_code})` : ''}</span></div>
          <div><span class="k">Queued</span><span class="mono">{stamp(selectedRun.queued_at)}</span></div>
          <div><span class="k">Finished</span><span class="mono">{stamp(selectedRun.finished_at)}</span></div>
          <div><span class="k">Imported</span><span class="mono">{selectedRun.findings_imported} finding(s)</span></div>
        </div>

        {#if selectedRun.error}
          <div class="notice danger" style="margin:0 var(--s3) var(--s2)">{selectedRun.error}</div>
        {/if}

        <details class="argv">
          <summary>Exact command</summary>
          <pre class="mono">{selectedRun.argv.join(' \\\n  ')}</pre>
        </details>

        <pre class="log mono">{shownLog.length ? shownLog.join('\n') : 'No output recorded.'}</pre>
      {/if}
    </div>
  </section>
</div>

<style>
  .wrap {
    display: grid;
    grid-template-columns: minmax(0, 420px) minmax(0, 1fr);
    gap: var(--s3);
    padding: var(--s3);
    height: 100%;
    min-height: 0;
  }
  .left {
    display: flex;
    flex-direction: column;
    gap: var(--s3);
    min-height: 0;
    overflow-y: auto;
  }
  .right {
    min-height: 0;
  }
  .pad {
    padding: var(--s3);
  }
  .chk {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    margin-top: var(--s2);
    color: var(--text-dim);
    font-size: 11.5px;
    line-height: 1.5;
    cursor: pointer;
  }
  .chk input {
    margin-top: 2px;
    flex: none;
  }
  .runmeta {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 3px var(--s4);
    padding: var(--s3) var(--s3) var(--s2);
    font-size: 11.5px;
  }
  .runmeta > div {
    display: flex;
    gap: var(--s2);
  }
  .runmeta .k {
    flex: none;
    width: 68px;
    color: var(--text-muted);
  }
  .argv {
    padding: 0 var(--s3) var(--s2);
  }
  .argv summary {
    cursor: pointer;
    color: var(--text-dim);
    font-size: 11px;
    user-select: none;
  }
  .argv pre {
    margin: 4px 0 0;
    padding: var(--s2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--text-dim);
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
  }
  .log {
    margin: 0;
    padding: var(--s3);
    color: var(--text-dim);
    font-size: 11.5px;
    line-height: 1.55;
    white-space: pre-wrap;
    word-break: break-word;
  }

  @media (max-width: 1000px) {
    .wrap {
      grid-template-columns: minmax(0, 1fr);
      overflow-y: auto;
    }
    .left {
      overflow: visible;
    }
  }
</style>
