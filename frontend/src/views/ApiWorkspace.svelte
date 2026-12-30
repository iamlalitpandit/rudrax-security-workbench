<script lang="ts">
  import { api, type ApiOperation } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { duration, bytes } from '../lib/format';
  import Split from '../components/Split.svelte';
  import CodeView from '../components/CodeView.svelte';

  interface Collection {
    id: number;
    name: string;
    kind: string;
    spec_version: string;
    base_url: string;
    operations: number;
    created_at: string;
    warnings: string[];
  }

  interface Credential {
    id: number;
    name: string;
    kind: string;
    header_name: string;
    hint: string;
  }

  interface SendOutcome {
    entry_id: number;
    status: number;
    duration_ms: number;
    size_bytes: number;
    truncated: boolean;
    redirect_to: string | null;
    redirect_in_scope: boolean | null;
    notes: string[];
  }

  interface EntryDetail {
    method: string;
    url: string;
    status: number;
    duration_ms: number;
    size_bytes: number;
    res_mime: string;
    request: { headers: Record<string, unknown>; body: string };
    response: { headers: Record<string, unknown>; body: string };
    redacted: boolean;
    notice: string;
  }

  let collections = $state<Collection[]>([]);
  let operations = $state<ApiOperation[]>([]);
  let credentials = $state<Credential[]>([]);
  let selectedOp = $state<ApiOperation | null>(null);
  let search = $state('');
  let methodFilter = $state('');
  let collectionFilter = $state<number | ''>('');
  let loading = $state(false);
  let total = $state(0);

  // --- request composer ---
  let reqMethod = $state('GET');
  let reqUrl = $state('');
  let reqBody = $state('');
  let reqHeaders = $state('');
  let credentialId = $state<number | ''>('');
  let label = $state('');
  let sending = $state(false);
  let outcome = $state<SendOutcome | null>(null);
  let entry = $state<EntryDetail | null>(null);
  let tab = $state<'response' | 'request' | 'docs'>('response');

  // --- import ---
  let importing = $state(false);
  let importBusy = $state(false);
  let importName = $state('');
  let importContent = $state('');
  let importFilename = $state('');
  let importBase = $state('');

  const pid = $derived(store.activeProjectId);

  async function loadCollections(id: number) {
    const res = await api.get<{ collections: Collection[] }>(`/projects/${id}/collections`);
    collections = res.collections;
  }

  async function loadCredentials(id: number) {
    const res = await api.get<{ credentials: Credential[] }>(`/projects/${id}/credentials`);
    credentials = res.credentials;
  }

  async function loadOperations(id: number) {
    loading = true;
    try {
      const res = await api.get<{ operations: ApiOperation[]; total: number }>(
        `/projects/${id}/operations`,
        {
          q: search.trim(),
          method: methodFilter,
          collection_id: collectionFilter === '' ? undefined : collectionFilter,
          limit: 300,
        },
      );
      operations = res.operations;
      total = res.total;
    } catch (e) {
      store.toast('error', (e as Error).message);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    if (pid === null) return;
    void loadCollections(pid);
    void loadCredentials(pid);
  });

  $effect(() => {
    // Re-runs when the filters change.
    const id = pid;
    void search;
    void methodFilter;
    void collectionFilter;
    if (id !== null) void loadOperations(id);
  });

  function pickOperation(op: ApiOperation) {
    selectedOp = op;
    const col = collections.find((c) => c.id === op.collection_id);
    const base = (col?.base_url ?? '').replace(/\/+$/, '');
    // Path templates keep their braces: the operator substitutes real values,
    // and sending a literal {id} is a mistake worth seeing rather than hiding.
    reqUrl = base ? `${base}${op.path}` : op.path;
    reqMethod = op.method;
    label = op.operation_id || `${op.method} ${op.path}`;
    tab = 'docs';
  }

  function parseHeaders(raw: string): [string, string][] {
    const out: [string, string][] = [];
    for (const line of raw.split('\n')) {
      const t = line.trim();
      if (!t) continue;
      const idx = t.indexOf(':');
      if (idx <= 0) continue;
      out.push([t.slice(0, idx).trim(), t.slice(idx + 1).trim()]);
    }
    return out;
  }

  async function send(e: SubmitEvent) {
    e.preventDefault();
    if (pid === null || !reqUrl.trim()) return;
    sending = true;
    outcome = null;
    entry = null;
    try {
      const res = await api.post<SendOutcome>(`/projects/${pid}/send`, {
        method: reqMethod,
        url: reqUrl.trim(),
        headers: parseHeaders(reqHeaders),
        body: reqBody,
        operation_id: selectedOp?.id ?? null,
        credential_id: credentialId === '' ? null : credentialId,
        label: label.trim(),
      });
      outcome = res;
      tab = 'response';
      entry = await api.get<EntryDetail>(`/projects/${pid}/history/${res.entry_id}`);
      for (const n of res.notes) store.toast('info', n);
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      sending = false;
    }
  }

  async function doImport(e: SubmitEvent) {
    e.preventDefault();
    if (pid === null || !importContent.trim()) return;
    importBusy = true;
    try {
      const res = await api.post<{ operations: number; kind: string; warnings: string[] }>(
        `/projects/${pid}/collections`,
        {
          name: importName.trim() || undefined,
          content: importContent,
          filename: importFilename,
          base_url: importBase.trim(),
        },
      );
      store.toast('ok', `Imported ${res.operations} operation(s) from a ${res.kind} document.`);
      for (const w of res.warnings) store.toast('warn', w);
      importing = false;
      importContent = importName = importFilename = importBase = '';
      await loadCollections(pid);
      await loadOperations(pid);
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      importBusy = false;
    }
  }

  async function onFile(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    importFilename = file.name;
    importContent = await file.text();
    if (!importName) importName = file.name.replace(/\.[^.]+$/, '');
  }

  const responseLang = $derived(
    entry?.res_mime?.includes('json') ? 'json' : entry?.res_mime?.includes('xml') ? 'xml' : 'text',
  );

  function statusBadge(code: number): string {
    if (code >= 500) return 'critical';
    if (code >= 400) return 'high';
    if (code >= 300) return 'low';
    if (code >= 200) return 'ok';
    return 'info';
  }

  function prettify(raw: string): string {
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch {
      return raw;
    }
  }
</script>

<Split id="api" initial={320} min={220} max={560}>
  {#snippet a()}
    <section class="panel" style="height:100%;border:none;border-radius:0">
      <header>
        <span class="title">Endpoints</span>
        <span class="spacer"></span>
        <span class="muted mono" style="font-size:10.5px">{operations.length}/{total}</span>
        {#if store.canOperate}
          <button class="btn ghost sm" onclick={() => (importing = !importing)}>Import</button>
        {/if}
      </header>

      {#if importing}
        <form class="import" onsubmit={doImport}>
          <label class="field">
            <span class="label">Document</span>
            <input type="file" accept=".json,.yaml,.yml,.graphql,.gql,.proto,.txt" onchange={onFile} />
            <span class="hint">
              OpenAPI 2/3 JSON, a GraphQL SDL schema, or a protobuf descriptor. Parsed locally —
              RudraX never fetches a spec by URL, which would be a server-side request primitive.
            </span>
          </label>
          <label class="field">
            <span class="label">Name</span>
            <input type="text" bind:value={importName} placeholder="defaults to the document title" />
          </label>
          <label class="field">
            <span class="label">Base URL override</span>
            <input type="text" bind:value={importBase} class="mono" placeholder="https://api.example.com" />
          </label>
          <div class="row">
            <button class="btn primary sm" type="submit" disabled={importBusy || !importContent}>
              {#if importBusy}<span class="spinner"></span>{/if}
              Import
            </button>
            <button class="btn ghost sm" type="button" onclick={() => (importing = false)}>Cancel</button>
          </div>
        </form>
      {/if}

      <div class="filters">
        <input type="search" bind:value={search} placeholder="Filter path, summary, operationId" />
        <select bind:value={methodFilter} aria-label="Method">
          <option value="">any</option>
          {#each ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as m (m)}
            <option value={m}>{m}</option>
          {/each}
        </select>
        {#if collections.length > 1}
          <select bind:value={collectionFilter} aria-label="Document">
            <option value="">all documents</option>
            {#each collections as c (c.id)}
              <option value={c.id}>{c.name}</option>
            {/each}
          </select>
        {/if}
      </div>

      <div class="body">
        {#if loading && !operations.length}
          <div class="empty"><div class="spinner"></div></div>
        {:else if !collections.length}
          <div class="empty">
            <div class="what">No API documents</div>
            <div class="why">
              Import an OpenAPI, GraphQL or gRPC document to build the endpoint inventory.
            </div>
          </div>
        {:else if !operations.length}
          <div class="empty"><div class="why">No operations match this filter.</div></div>
        {:else}
          <ul class="ops">
            {#each operations as op (op.id)}
              <li>
                <button
                  class="op"
                  class:on={selectedOp?.id === op.id}
                  onclick={() => pickOperation(op)}
                  title={op.summary || op.path}
                >
                  <span class="m m-{op.method.toLowerCase()}">{op.method}</span>
                  <span class="p truncate">{op.path}</span>
                  {#if op.deprecated}<span class="badge high">dep</span>{/if}
                </button>
              </li>
            {/each}
          </ul>
        {/if}
      </div>
    </section>
  {/snippet}

  {#snippet b()}
    <div class="right">
      <form class="composer" onsubmit={send}>
        <div class="line1">
          <select bind:value={reqMethod} class="method" aria-label="HTTP method">
            {#each ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as m (m)}
              <option value={m}>{m}</option>
            {/each}
          </select>
          <input
            type="text"
            bind:value={reqUrl}
            class="mono grow"
            placeholder="https://api.example.com/v1/resource"
            spellcheck="false"
          />
          <button
            class="btn primary"
            type="submit"
            disabled={sending || !reqUrl.trim() || !store.canOperate}
            title={store.canOperate ? 'Send through RudraX with scope enforced' : 'Requires the operator role'}
          >
            {#if sending}<span class="spinner"></span>{/if}
            Send
          </button>
        </div>

        <div class="line2">
          <label class="inline">
            <span class="muted">Credential</span>
            <select bind:value={credentialId}>
              <option value="">none</option>
              {#each credentials as c (c.id)}
                <option value={c.id}>{c.name} ({c.kind})</option>
              {/each}
            </select>
          </label>
          <label class="inline grow">
            <span class="muted">Label</span>
            <input type="text" bind:value={label} placeholder="what this request tests" />
          </label>
        </div>
      </form>

      {#if !store.testingReady}
        <div class="notice danger" style="margin:0 var(--s3) var(--s3)">
          This project has no valid authorization record, so managed sends are refused. Record one
          in Scope first.
        </div>
      {/if}

      <div class="tabs">
        <button class="tab" class:on={tab === 'response'} onclick={() => (tab = 'response')}>
          Response
          {#if outcome}
            <span class="badge {statusBadge(outcome.status)}">{outcome.status}</span>
          {/if}
        </button>
        <button class="tab" class:on={tab === 'request'} onclick={() => (tab = 'request')}>Request</button>
        <button class="tab" class:on={tab === 'docs'} onclick={() => (tab = 'docs')}>
          Documentation
        </button>
        <span class="spacer"></span>
        {#if outcome}
          <span class="metrics mono">
            {duration(outcome.duration_ms)} · {bytes(outcome.size_bytes)}
            {#if outcome.truncated}<span class="badge high">truncated</span>{/if}
          </span>
        {/if}
      </div>

      <div class="viewer">
        {#if tab === 'docs'}
          {#if !selectedOp}
            <div class="empty">
              <div class="why">Select an endpoint to see its documented parameters and responses.</div>
            </div>
          {:else}
            <div class="docs">
              <div class="doc-head">
                <span class="m m-{selectedOp.method.toLowerCase()}">{selectedOp.method}</span>
                <span class="mono strong">{selectedOp.path}</span>
              </div>
              {#if selectedOp.summary}<p class="dim">{selectedOp.summary}</p>{/if}
              {#if selectedOp.operation_id}
                <div class="kv"><span class="k">operationId</span><span class="mono">{selectedOp.operation_id}</span></div>
              {/if}
              {#if selectedOp.tags.length}
                <div class="kv">
                  <span class="k">tags</span>
                  <span>{#each selectedOp.tags as t (t)}<span class="badge info">{t}</span>{/each}</span>
                </div>
              {/if}
              {#if selectedOp.deprecated}
                <div class="notice warn">This operation is marked deprecated in the document.</div>
              {/if}
              <div class="notice" style="margin-top:var(--s3)">
                Schema conformance tooling covers input handling, not authorization or business
                logic. Those still require manual testing against this operation.
              </div>
            </div>
          {/if}
        {:else if tab === 'request'}
          <div class="split-v">
            <div class="half">
              <div class="sub">Headers <span class="muted">(one per line, Name: value)</span></div>
              <textarea
                bind:value={reqHeaders}
                rows="4"
                class="hdr"
                placeholder={'Accept: application/json\nX-Request-Id: 42'}
                spellcheck="false"
              ></textarea>
            </div>
            <div class="half grow">
              <div class="sub">
                Body
                <button class="btn ghost sm" onclick={() => (reqBody = prettify(reqBody))} type="button">
                  Format JSON
                </button>
              </div>
              <div class="editor">
                <CodeView
                  value={reqBody}
                  language="json"
                  editable={true}
                  onChange={(v) => (reqBody = v)}
                  minHeight="140px"
                />
              </div>
            </div>
          </div>
        {:else if entry}
          <div class="resp">
            {#if outcome?.redirect_to}
              <div class="notice warn">
                Redirect to <span class="mono">{outcome.redirect_to}</span> was not followed.
                {outcome.redirect_in_scope === false
                  ? ' The destination is outside this project’s scope.'
                  : ' Re-send against the destination explicitly if it is in scope.'}
              </div>
            {/if}
            {#if entry.redacted}
              <div class="notice">{entry.notice}</div>
            {/if}
            <details open>
              <summary>Response headers</summary>
              <pre class="mono hdrs">{Object.entries(entry.response.headers)
                  .map(([k, v]) => `${k}: ${String(v)}`)
                  .join('\n')}</pre>
            </details>
            <div class="editor grow">
              <CodeView value={entry.response.body} language={responseLang} minHeight="160px" />
            </div>
          </div>
        {:else}
          <div class="empty">
            <div class="what">No response yet</div>
            <div class="why">
              Send a request to capture evidence. Every managed send is checked against scope and
              recorded in HTTP History.
            </div>
          </div>
        {/if}
      </div>
    </div>
  {/snippet}
</Split>

<style>
  .right {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }
  .composer {
    padding: var(--s3) var(--s3) var(--s2);
  }
  .line1 {
    display: flex;
    gap: var(--s2);
  }
  .line2 {
    display: flex;
    gap: var(--s3);
    margin-top: var(--s2);
  }
  .method {
    width: 94px;
    flex: none;
    font-family: var(--font-mono);
  }
  .inline {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
  }
  .inline select {
    width: 150px;
  }

  .filters {
    display: flex;
    gap: var(--s2);
    padding: var(--s2) var(--s3);
    border-bottom: 1px solid var(--border);
  }
  .filters select {
    width: 86px;
    flex: none;
  }
  .import {
    padding: var(--s3);
    border-bottom: 1px solid var(--border);
    background: var(--surface);
  }

  .ops {
    margin: 0;
    padding: 3px;
    list-style: none;
  }
  .op {
    display: flex;
    align-items: center;
    gap: var(--s2);
    width: 100%;
    padding: 3px 5px;
    border-radius: var(--radius-sm);
    text-align: left;
  }
  .op:hover {
    background: var(--elevated);
  }
  .op.on {
    background: var(--accent-dim);
    box-shadow: inset 2px 0 0 var(--accent);
  }
  .m {
    flex: none;
    width: 46px;
    font-family: var(--font-mono);
    font-size: 10px;
    font-weight: 700;
    text-align: right;
    color: var(--text-muted);
  }
  .m-get { color: var(--low); }
  .m-post { color: var(--ok); }
  .m-put,
  .m-patch { color: var(--high); }
  .m-delete { color: var(--critical); }
  .p {
    flex: 1 1 auto;
    min-width: 0;
    font-family: var(--font-mono);
    font-size: 11.5px;
    color: var(--text-dim);
  }
  .op.on .p {
    color: var(--text);
  }

  .tabs {
    display: flex;
    align-items: center;
    gap: 2px;
    padding: 0 var(--s3);
    border-top: 1px solid var(--border);
    border-bottom: 1px solid var(--border);
    background: var(--surface);
  }
  .tab {
    display: flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 10px;
    color: var(--text-muted);
    font-size: 11.5px;
    border-bottom: 2px solid transparent;
  }
  .tab:hover {
    color: var(--text-dim);
  }
  .tab.on {
    color: var(--text);
    border-bottom-color: var(--accent);
  }
  .metrics {
    display: flex;
    align-items: center;
    gap: 6px;
    color: var(--text-muted);
    font-size: 10.5px;
  }

  .viewer {
    flex: 1 1 auto;
    min-height: 0;
    overflow: auto;
  }
  .docs {
    padding: var(--s3);
  }
  .doc-head {
    display: flex;
    align-items: center;
    gap: var(--s2);
    margin-bottom: var(--s2);
  }
  .kv {
    display: flex;
    gap: var(--s3);
    margin-bottom: 5px;
    font-size: 11.5px;
  }
  .kv .k {
    width: 92px;
    flex: none;
    color: var(--text-muted);
  }

  .split-v {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }
  .half {
    display: flex;
    flex-direction: column;
    min-height: 0;
    padding: var(--s2) var(--s3);
  }
  .sub {
    display: flex;
    align-items: center;
    gap: var(--s2);
    margin-bottom: 4px;
    color: var(--text-dim);
    font-size: 11px;
    font-weight: 500;
  }
  .hdr {
    font-size: 11.5px;
  }
  .editor {
    min-height: 0;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    overflow: hidden;
    background: var(--bg);
  }

  .resp {
    display: flex;
    flex-direction: column;
    gap: var(--s2);
    height: 100%;
    min-height: 0;
    padding: var(--s3);
  }
  details summary {
    cursor: pointer;
    color: var(--text-dim);
    font-size: 11px;
    user-select: none;
  }
  .hdrs {
    margin: 4px 0 0;
    padding: var(--s2);
    max-height: 150px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--text-dim);
    white-space: pre-wrap;
    word-break: break-all;
  }
</style>
