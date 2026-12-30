<script lang="ts">
  import { api, type HttpEntry } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp, duration, bytes, shortUrl, statusClass } from '../lib/format';
  import Split from '../components/Split.svelte';
  import CodeView from '../components/CodeView.svelte';

  interface EntryDetail {
    id: number;
    method: string;
    url: string;
    status: number;
    duration_ms: number;
    size_bytes: number;
    label: string;
    created_at: string;
    res_mime: string;
    request: { headers: Record<string, unknown>; body: string };
    response: { headers: Record<string, unknown>; body: string };
    redacted: boolean;
    notice: string;
  }

  let entries = $state<HttpEntry[]>([]);
  let total = $state(0);
  let selected = $state<EntryDetail | null>(null);
  let selectedId = $state<number | null>(null);
  let loading = $state(false);
  let search = $state('');
  let methodFilter = $state('');
  let statusFilter = $state<number | ''>('');
  let offset = $state(0);
  let side = $state<'response' | 'request'>('response');

  const LIMIT = 100;
  const pid = $derived(store.activeProjectId);

  async function load(id: number) {
    loading = true;
    try {
      const res = await api.get<{ entries: HttpEntry[]; total: number }>(
        `/projects/${id}/history`,
        {
          q: search.trim(),
          method: methodFilter,
          status: statusFilter === '' ? undefined : statusFilter,
          limit: LIMIT,
          offset,
        },
      );
      entries = res.entries;
      total = res.total;
    } catch (e) {
      store.toast('error', (e as Error).message);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    const id = pid;
    void search;
    void methodFilter;
    void statusFilter;
    void offset;
    if (id !== null) void load(id);
  });

  async function open(entryId: number) {
    if (pid === null) return;
    selectedId = entryId;
    selected = null;
    try {
      selected = await api.get<EntryDetail>(`/projects/${pid}/history/${entryId}`);
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  const responseLang = $derived(
    selected?.res_mime?.includes('json')
      ? 'json'
      : selected?.res_mime?.includes('xml')
        ? 'xml'
        : 'text',
  );

  function headerText(h: Record<string, unknown>): string {
    return Object.entries(h)
      .map(([k, v]) => `${k}: ${String(v)}`)
      .join('\n');
  }
</script>

<Split id="history" initial={520} min={320} max={900}>
  {#snippet a()}
    <section class="panel" style="height:100%;border:none;border-radius:0">
      <header>
        <span class="title">HTTP History</span>
        <span class="spacer"></span>
        <span class="muted mono" style="font-size:10.5px">{total} request(s)</span>
      </header>

      <div class="filters">
        <input type="search" bind:value={search} placeholder="Filter URL or label" />
        <select bind:value={methodFilter} aria-label="Method">
          <option value="">any</option>
          {#each ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as m (m)}
            <option value={m}>{m}</option>
          {/each}
        </select>
        <input
          type="number"
          bind:value={statusFilter}
          placeholder="status"
          style="width:76px"
          min="100"
          max="599"
        />
      </div>

      <div class="body">
        {#if loading && !entries.length}
          <div class="empty"><div class="spinner"></div></div>
        {:else if !entries.length}
          <div class="empty">
            <div class="what">No requests recorded</div>
            <div class="why">
              Requests sent from the API workspace appear here with their full request and response
              bodies. Traffic proxied through Burp, ZAP or Caido is not captured by RudraX.
            </div>
          </div>
        {:else}
          <table class="data">
            <thead>
              <tr>
                <th style="width:34px"></th>
                <th style="width:58px">Method</th>
                <th>URL</th>
                <th class="num" style="width:58px">Status</th>
                <th class="num" style="width:68px">Time</th>
                <th class="num" style="width:68px">Size</th>
                <th style="width:120px">When</th>
              </tr>
            </thead>
            <tbody>
              {#each entries as e (e.id)}
                <tr
                  class="clickable"
                  class:selected={selectedId === e.id}
                  onclick={() => open(e.id)}
                >
                  <td class="mono muted">{e.id}</td>
                  <td class="mono strong">{e.method}</td>
                  <td class="truncate" title={`${e.url}${e.label ? ` — ${e.label}` : ''}`}>
                    {shortUrl(e.url)}
                    {#if e.label}<span class="muted"> · {e.label}</span>{/if}
                  </td>
                  <td class="num">
                    <span class="badge {statusClass(e.status)}">{e.status || '—'}</span>
                  </td>
                  <td class="num muted">{duration(e.duration_ms)}</td>
                  <td class="num muted">{bytes(e.size_bytes)}</td>
                  <td class="nowrap muted">{stamp(e.created_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>

      {#if total > LIMIT}
        <div class="pager">
          <button class="btn ghost sm" disabled={offset === 0} onclick={() => (offset = Math.max(0, offset - LIMIT))}>
            Previous
          </button>
          <span class="muted mono">{offset + 1}–{Math.min(offset + LIMIT, total)} of {total}</span>
          <button
            class="btn ghost sm"
            disabled={offset + LIMIT >= total}
            onclick={() => (offset = offset + LIMIT)}
          >
            Next
          </button>
        </div>
      {/if}
    </section>
  {/snippet}

  {#snippet b()}
    <div class="detail">
      {#if !selectedId}
        <div class="empty">
          <div class="what">No request selected</div>
          <div class="why">Select a row to inspect the exact bytes sent and received.</div>
        </div>
      {:else if !selected}
        <div class="empty"><div class="spinner"></div></div>
      {:else}
        <div class="dhead">
          <span class="mono strong">{selected.method}</span>
          <span class="badge {statusClass(selected.status)}">{selected.status}</span>
          <span class="mono truncate dim" title={selected.url}>{selected.url}</span>
        </div>

        {#if selected.redacted}
          <div class="notice" style="margin:0 var(--s3) var(--s2)">{selected.notice}</div>
        {:else}
          <div class="notice warn" style="margin:0 var(--s3) var(--s2)">{selected.notice}</div>
        {/if}

        <div class="tabs">
          <button class="tab" class:on={side === 'response'} onclick={() => (side = 'response')}>
            Response
          </button>
          <button class="tab" class:on={side === 'request'} onclick={() => (side = 'request')}>
            Request
          </button>
          <span class="spacer"></span>
          <span class="mono muted" style="font-size:10.5px">
            {duration(selected.duration_ms)} · {bytes(selected.size_bytes)}
          </span>
        </div>

        <div class="panes">
          <details open>
            <summary>Headers</summary>
            <pre class="mono hdrs">{headerText(
                side === 'response' ? selected.response.headers : selected.request.headers,
              )}</pre>
          </details>
          <div class="editor">
            <CodeView
              value={side === 'response' ? selected.response.body : selected.request.body}
              language={side === 'response' ? responseLang : 'json'}
              minHeight="180px"
            />
          </div>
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
    width: 80px;
    flex: none;
  }
  .pager {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--s2);
    padding: var(--s2) var(--s3);
    border-top: 1px solid var(--border);
    background: var(--surface);
    font-size: 11px;
  }
  .detail {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }
  .dhead {
    display: flex;
    align-items: center;
    gap: var(--s2);
    padding: var(--s3) var(--s3) var(--s2);
    min-width: 0;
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
    height: 28px;
    padding: 0 10px;
    color: var(--text-muted);
    font-size: 11.5px;
    border-bottom: 2px solid transparent;
  }
  .tab.on {
    color: var(--text);
    border-bottom-color: var(--accent);
  }
  .panes {
    display: flex;
    flex-direction: column;
    gap: var(--s2);
    flex: 1 1 auto;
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
    max-height: 170px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--text-dim);
    white-space: pre-wrap;
    word-break: break-all;
  }
  .editor {
    flex: 1 1 auto;
    min-height: 0;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    overflow: hidden;
    background: var(--bg);
  }
</style>
