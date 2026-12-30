<script lang="ts">
  import { api, type Finding } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp, relative, titleCase } from '../lib/format';
  import Split from '../components/Split.svelte';

  interface FindingDetail {
    id: number;
    title: string;
    description: string;
    severity: string;
    confidence: string;
    status: string;
    verification: string;
    cwe: string;
    cvss_score: number | null;
    cvss_vector: string;
    affected_endpoint: string;
    evidence: string;
    remediation: string;
    source_tool: string;
    source_run_id: number | null;
    http_entry_id: number | null;
    operation_id: number | null;
    assignee_id: number | null;
    duplicate_of: number | null;
    created_at: string;
    updated_at: string;
    notice?: string;
  }

  interface FindingEvent {
    id: number;
    actor: string;
    kind: string;
    detail: string;
    at: string;
  }

  const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const STATUSES = ['open', 'triaged', 'fixed', 'accepted_risk', 'false_positive', 'duplicate'] as const;
  const VERIFICATIONS = ['verified', 'unverified', 'not_reproducible'] as const;

  let findings = $state<Finding[]>([]);
  let total = $state(0);
  let loading = $state(false);
  let selected = $state<FindingDetail | null>(null);
  let selectedId = $state<number | null>(null);
  let events = $state<FindingEvent[]>([]);

  let fSeverity = $state('');
  let fStatus = $state('');
  let fVerification = $state('');
  let search = $state('');

  // --- manual entry ---
  let adding = $state(false);
  let nTitle = $state('');
  let nSeverity = $state('medium');
  let nEndpoint = $state('');
  let nDescription = $state('');
  let nEvidence = $state('');
  let nRemediation = $state('');
  let nCwe = $state('');
  let nScore = $state<number | ''>('');
  let saving = $state(false);

  // --- import ---
  let importing = $state(false);
  let importTool = $state('zap');
  let importContent = $state('');
  let importBusy = $state(false);

  const pid = $derived(store.activeProjectId);

  async function load(id: number) {
    loading = true;
    try {
      const res = await api.get<{ findings: Finding[]; total: number }>(`/projects/${id}/findings`, {
        severity: fSeverity,
        status: fStatus,
        verification: fVerification,
        q: search.trim(),
        limit: 200,
      });
      findings = res.findings;
      total = res.total;
    } catch (e) {
      store.toast('error', (e as Error).message);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    const id = pid;
    void fSeverity;
    void fStatus;
    void fVerification;
    void search;
    if (id !== null) void load(id);
  });

  async function open(fid: number) {
    if (pid === null) return;
    selectedId = fid;
    selected = null;
    events = [];
    try {
      const [d, e] = await Promise.all([
        api.get<FindingDetail>(`/projects/${pid}/findings/${fid}`),
        api.get<{ events: FindingEvent[] }>(`/projects/${pid}/findings/${fid}/events`),
      ]);
      selected = d;
      events = e.events;
    } catch (err) {
      store.toast('error', (err as Error).message);
    }
  }

  async function patch(body: Record<string, unknown>) {
    if (pid === null || selectedId === null) return;
    try {
      await api.patch(`/projects/${pid}/findings/${selectedId}`, body);
      await open(selectedId);
      await load(pid);
      await store.loadProjects();
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  async function create(e: SubmitEvent) {
    e.preventDefault();
    if (pid === null || !nTitle.trim()) return;
    saving = true;
    try {
      await api.post(`/projects/${pid}/findings`, {
        title: nTitle.trim(),
        severity: nSeverity,
        confidence: 'firm',
        affected_endpoint: nEndpoint.trim(),
        description: nDescription.trim(),
        evidence: nEvidence.trim(),
        remediation: nRemediation.trim(),
        cwe: nCwe.trim(),
        cvss_score: nScore === '' ? null : Number(nScore),
      });
      store.toast('ok', 'Finding recorded.');
      adding = false;
      nTitle = nEndpoint = nDescription = nEvidence = nRemediation = nCwe = '';
      nScore = '';
      nSeverity = 'medium';
      await load(pid);
      await store.loadProjects();
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      saving = false;
    }
  }

  async function doImport(e: SubmitEvent) {
    e.preventDefault();
    if (pid === null || !importContent.trim()) return;
    importBusy = true;
    try {
      const res = await api.post<{
        imported: number;
        duplicates_skipped: number;
        non_findings: number;
        warnings: string[];
      }>(`/projects/${pid}/findings/import`, {
        tool: importTool,
        content: importContent,
      });
      store.toast(
        'ok',
        `${res.imported} imported, ${res.duplicates_skipped} duplicate(s) skipped` +
          (res.non_findings ? `, ${res.non_findings} informational entries ignored` : ''),
      );
      for (const w of res.warnings) store.toast('warn', w);
      importing = false;
      importContent = '';
      await load(pid);
      await store.loadProjects();
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      importBusy = false;
    }
  }

  async function onFile(e: Event) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0];
    if (f) importContent = await f.text();
  }

  function statusBadge(s: string): string {
    if (s === 'open') return 'high';
    if (s === 'fixed') return 'ok';
    if (s === 'false_positive' || s === 'duplicate') return 'info';
    return 'info';
  }
</script>

<Split id="findings" initial={560} min={340} max={950}>
  {#snippet a()}
    <section class="panel" style="height:100%;border:none;border-radius:0">
      <header>
        <span class="title">Findings</span>
        <span class="spacer"></span>
        <span class="muted mono" style="font-size:10.5px">{findings.length}/{total}</span>
        {#if store.canOperate}
          <button class="btn ghost sm" onclick={() => (importing = !importing)}>Import</button>
          <button class="btn primary sm" onclick={() => (adding = !adding)}>
            {adding ? 'Cancel' : 'Add'}
          </button>
        {/if}
      </header>

      {#if importing}
        <form class="inset" onsubmit={doImport}>
          <div class="row">
            <label class="inline">
              <span class="muted">Tool</span>
              <select bind:value={importTool}>
                <option value="zap">ZAP (JSON report)</option>
                <option value="burp">Burp Suite (XML export)</option>
                <option value="nuclei">Nuclei (JSONL)</option>
                <option value="schemathesis">Schemathesis (JUnit XML)</option>
              </select>
            </label>
            <input type="file" accept=".json,.xml,.jsonl,.txt" onchange={onFile} />
          </div>
          <div class="row" style="margin-top:var(--s2)">
            <button class="btn primary sm" type="submit" disabled={importBusy || !importContent}>
              {#if importBusy}<span class="spinner"></span>{/if}
              Import report
            </button>
            <span class="muted" style="font-size:11px">
              Imported findings are marked unverified until a human confirms them.
            </span>
          </div>
        </form>
      {/if}

      {#if adding}
        <form class="inset" onsubmit={create}>
          <div class="two">
            <label class="field">
              <span class="label">Title</span>
              <input type="text" bind:value={nTitle} required placeholder="Broken object level authorization on /orders/{'{id}'}" />
            </label>
            <label class="field">
              <span class="label">Severity</span>
              <select bind:value={nSeverity}>
                {#each SEVERITIES as s (s)}<option value={s}>{titleCase(s)}</option>{/each}
              </select>
            </label>
            <label class="field">
              <span class="label">Affected endpoint</span>
              <input type="text" bind:value={nEndpoint} class="mono" placeholder="GET /api/v1/orders/{'{id}'}" />
            </label>
            <label class="field">
              <span class="label">CWE</span>
              <input type="text" bind:value={nCwe} placeholder="CWE-639" />
            </label>
            <label class="field">
              <span class="label">CVSS score</span>
              <input type="number" bind:value={nScore} min="0" max="10" step="0.1" />
            </label>
          </div>
          <label class="field">
            <span class="label">Description</span>
            <textarea bind:value={nDescription} rows="2"></textarea>
          </label>
          <label class="field">
            <span class="label">Evidence</span>
            <textarea bind:value={nEvidence} rows="3" placeholder="Request, response excerpt, reproduction steps"></textarea>
          </label>
          <label class="field">
            <span class="label">Remediation</span>
            <textarea bind:value={nRemediation} rows="2"></textarea>
          </label>
          <button class="btn primary sm" type="submit" disabled={saving || !nTitle.trim()}>
            {#if saving}<span class="spinner"></span>{/if}
            Record finding
          </button>
        </form>
      {/if}

      <div class="filters">
        <input type="search" bind:value={search} placeholder="Filter title or endpoint" />
        <select bind:value={fSeverity} aria-label="Severity">
          <option value="">any severity</option>
          {#each SEVERITIES as s (s)}<option value={s}>{titleCase(s)}</option>{/each}
        </select>
        <select bind:value={fStatus} aria-label="Status">
          <option value="">any status</option>
          {#each STATUSES as s (s)}<option value={s}>{titleCase(s)}</option>{/each}
        </select>
        <select bind:value={fVerification} aria-label="Verification">
          <option value="">any verification</option>
          {#each VERIFICATIONS as v (v)}<option value={v}>{titleCase(v)}</option>{/each}
        </select>
      </div>

      <div class="body">
        {#if loading && !findings.length}
          <div class="empty"><div class="spinner"></div></div>
        {:else if !findings.length}
          <div class="empty">
            <div class="what">No findings</div>
            <div class="why">
              Record what you confirm by hand, or import a tool report. Tool output arrives
              unverified and should be reviewed before it reaches a report.
            </div>
          </div>
        {:else}
          <table class="data">
            <thead>
              <tr>
                <th style="width:1px"></th>
                <th>Title</th>
                <th style="width:150px">Endpoint</th>
                <th style="width:92px">Status</th>
                <th style="width:88px">Verified</th>
                <th style="width:80px">Source</th>
                <th style="width:80px">Age</th>
              </tr>
            </thead>
            <tbody>
              {#each findings as f (f.id)}
                <tr class="clickable" class:selected={selectedId === f.id} onclick={() => open(f.id)}>
                  <td><span class="sev-stripe {f.severity}"></span></td>
                  <td class="strong truncate" title={f.title}>{f.title}</td>
                  <td class="mono truncate muted" title={f.affected_endpoint}>
                    {f.affected_endpoint || '—'}
                  </td>
                  <td><span class="badge {statusBadge(f.status)}">{titleCase(f.status)}</span></td>
                  <td>
                    {#if f.verification === 'verified'}
                      <span class="badge ok">verified</span>
                    {:else if f.verification === 'not_reproducible'}
                      <span class="badge info">not repro</span>
                    {:else}
                      <span class="badge high">unverified</span>
                    {/if}
                  </td>
                  <td class="muted truncate">{f.source_tool}</td>
                  <td class="muted nowrap">{relative(f.created_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    </section>
  {/snippet}

  {#snippet b()}
    <div class="detail">
      {#if !selectedId}
        <div class="empty">
          <div class="what">No finding selected</div>
          <div class="why">Select a finding to triage it, record verification and track history.</div>
        </div>
      {:else if !selected}
        <div class="empty"><div class="spinner"></div></div>
      {:else}
        <div class="dbody">
          <div class="dhead">
            <span class="sev-stripe {selected.severity}"></span>
            <h2 class="grow">{selected.title}</h2>
          </div>

          {#if selected.notice}
            <div class="notice warn">{selected.notice}</div>
          {/if}

          {#if store.canOperate}
            <div class="controls">
              <label class="inline">
                <span class="muted">Severity</span>
                <select
                  value={selected.severity}
                  onchange={(e) => patch({ severity: (e.currentTarget as HTMLSelectElement).value })}
                >
                  {#each SEVERITIES as s (s)}<option value={s}>{titleCase(s)}</option>{/each}
                </select>
              </label>
              <label class="inline">
                <span class="muted">Status</span>
                <select
                  value={selected.status}
                  onchange={(e) => patch({ status: (e.currentTarget as HTMLSelectElement).value })}
                >
                  {#each STATUSES as s (s)}<option value={s}>{titleCase(s)}</option>{/each}
                </select>
              </label>
              <label class="inline">
                <span class="muted">Verification</span>
                <select
                  value={selected.verification}
                  onchange={(e) =>
                    patch({ verification: (e.currentTarget as HTMLSelectElement).value })}
                >
                  {#each VERIFICATIONS as v (v)}<option value={v}>{titleCase(v)}</option>{/each}
                </select>
              </label>
            </div>
          {/if}

          <dl class="meta">
            <div><dt>Endpoint</dt><dd class="mono">{selected.affected_endpoint || '—'}</dd></div>
            <div><dt>CWE</dt><dd class="mono">{selected.cwe || '—'}</dd></div>
            <div>
              <dt>CVSS</dt>
              <dd class="mono">
                {selected.cvss_score ?? '—'}
                {#if selected.cvss_vector}<span class="muted"> {selected.cvss_vector}</span>{/if}
              </dd>
            </div>
            <div><dt>Confidence</dt><dd>{titleCase(selected.confidence)}</dd></div>
            <div><dt>Source</dt><dd>{selected.source_tool}{selected.source_run_id ? ` · run #${selected.source_run_id}` : ''}</dd></div>
            <div><dt>Recorded</dt><dd>{stamp(selected.created_at)}</dd></div>
          </dl>

          {#if selected.http_entry_id}
            <button class="btn sm" onclick={() => store.go('history')}>
              Open request evidence (#{selected.http_entry_id})
            </button>
          {/if}

          {#if selected.description}
            <section class="block">
              <h3>Description</h3>
              <p class="dim">{selected.description}</p>
            </section>
          {/if}
          {#if selected.evidence}
            <section class="block">
              <h3>Evidence</h3>
              <pre class="mono ev">{selected.evidence}</pre>
            </section>
          {/if}
          {#if selected.remediation}
            <section class="block">
              <h3>Remediation</h3>
              <p class="dim">{selected.remediation}</p>
            </section>
          {/if}

          <section class="block">
            <h3>History</h3>
            {#if !events.length}
              <p class="muted" style="font-size:11.5px">No recorded changes.</p>
            {:else}
              <ul class="timeline">
                {#each events as ev (ev.id)}
                  <li>
                    <span class="mono muted">{stamp(ev.at)}</span>
                    <span class="strong">{ev.actor}</span>
                    <span class="dim">{ev.detail || ev.kind}</span>
                  </li>
                {/each}
              </ul>
            {/if}
          </section>
        </div>
      {/if}
    </div>
  {/snippet}
</Split>

<style>
  .filters {
    display: flex;
    gap: var(--s2);
    padding: var(--s2) var(--s3);
    border-bottom: 1px solid var(--border);
  }
  .filters select {
    width: 128px;
    flex: none;
  }
  .inset {
    padding: var(--s3);
    border-bottom: 1px solid var(--border);
    background: var(--surface);
  }
  .two {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0 var(--s3);
  }
  .inline {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
  }
  .inline select {
    width: 128px;
  }
  .detail {
    height: 100%;
    min-height: 0;
    overflow-y: auto;
  }
  .dbody {
    padding: var(--s3);
    display: flex;
    flex-direction: column;
    gap: var(--s3);
  }
  .dhead {
    display: flex;
    align-items: flex-start;
    gap: var(--s2);
  }
  .dhead h2 {
    font-size: 13.5px;
    line-height: 1.4;
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s3);
    padding: var(--s2) var(--s3);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
  }
  dl.meta {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 5px var(--s4);
    margin: 0;
    font-size: 11.5px;
  }
  dl.meta > div {
    display: flex;
    gap: var(--s2);
    min-width: 0;
  }
  dl.meta dt {
    flex: none;
    width: 78px;
    color: var(--text-muted);
  }
  dl.meta dd {
    margin: 0;
    color: var(--text-dim);
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .block h3 {
    margin-bottom: 4px;
    color: var(--text-dim);
    font-size: 11px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }
  .block p {
    margin: 0;
    font-size: 12px;
    line-height: 1.55;
    white-space: pre-wrap;
  }
  .ev {
    margin: 0;
    padding: var(--s2);
    max-height: 260px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--text-dim);
    white-space: pre-wrap;
    word-break: break-word;
  }
  .timeline {
    margin: 0;
    padding: 0;
    list-style: none;
    font-size: 11.5px;
  }
  .timeline li {
    display: flex;
    gap: var(--s2);
    padding: 3px 0;
    border-bottom: 1px solid color-mix(in srgb, var(--border) 50%, transparent);
  }

  @media (max-width: 860px) {
    .two,
    dl.meta {
      grid-template-columns: 1fr;
    }
  }
</style>
