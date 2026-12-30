<script lang="ts">
  import { api } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp } from '../lib/format';

  interface AuditEntry {
    id: number;
    at: string;
    actor_id: number | null;
    actor: string;
    action: string;
    object_type: string;
    object_id: string;
    project_id: number | null;
    ip: string;
    result: string;
    detail: unknown;
  }

  let entries = $state<AuditEntry[]>([]);
  let total = $state(0);
  let loading = $state(false);
  let search = $state('');
  let offset = $state(0);
  let expanded = $state<number | null>(null);

  const LIMIT = 100;

  async function load() {
    loading = true;
    try {
      const res = await api.get<{ entries: AuditEntry[]; total: number }>('/audit', {
        q: search.trim(),
        limit: LIMIT,
        offset,
      });
      entries = res.entries;
      total = res.total;
    } catch (e) {
      store.toast('error', (e as Error).message);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void search;
    void offset;
    void load();
  });

  function resultClass(r: string): string {
    if (r === 'denied') return 'critical';
    if (r === 'failed') return 'high';
    return 'ok';
  }
</script>

<div class="wrap">
  <section class="panel">
    <header>
      <span class="title">Audit log</span>
      <span class="spacer"></span>
      <span class="muted mono" style="font-size:10.5px">{total} entries</span>
    </header>

    <div class="filters">
      <input
        type="search"
        bind:value={search}
        placeholder="Filter by action, actor or object type (e.g. auth.login, scope, denied)"
      />
      <button class="btn ghost sm" onclick={() => load()} disabled={loading}>Refresh</button>
    </div>

    <div class="body">
      {#if loading && !entries.length}
        <div class="empty"><div class="spinner"></div></div>
      {:else if !entries.length}
        <div class="empty"><div class="why">No audit entries match this filter.</div></div>
      {:else}
        <table class="data">
          <thead>
            <tr>
              <th style="width:130px">When</th>
              <th style="width:110px">Actor</th>
              <th style="width:190px">Action</th>
              <th style="width:150px">Object</th>
              <th style="width:120px">IP</th>
              <th style="width:76px">Result</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {#each entries as e (e.id)}
              <tr
                class="clickable"
                onclick={() => (expanded = expanded === e.id ? null : e.id)}
              >
                <td class="mono muted nowrap">{stamp(e.at)}</td>
                <td class="truncate strong">{e.actor || 'system'}</td>
                <td class="mono truncate" title={e.action}>{e.action}</td>
                <td class="mono muted truncate">
                  {e.object_type}{e.object_id ? ` #${e.object_id}` : ''}
                </td>
                <td class="mono muted truncate">{e.ip || '—'}</td>
                <td><span class="badge {resultClass(e.result)}">{e.result}</span></td>
                <td class="muted truncate" style="font-size:11px">
                  {expanded === e.id ? '' : JSON.stringify(e.detail ?? {}).slice(0, 90)}
                </td>
              </tr>
              {#if expanded === e.id}
                <tr>
                  <td colspan="7" class="detail-cell">
                    <pre class="mono">{JSON.stringify(e.detail ?? {}, null, 2)}</pre>
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      {/if}
    </div>

    {#if total > LIMIT}
      <div class="pager">
        <button
          class="btn ghost sm"
          disabled={offset === 0}
          onclick={() => (offset = Math.max(0, offset - LIMIT))}
        >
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
</div>

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    padding: var(--s3);
  }
  .wrap > .panel {
    flex: 1 1 auto;
    min-height: 0;
  }
  .filters {
    display: flex;
    gap: var(--s2);
    padding: var(--s2) var(--s3);
    border-bottom: 1px solid var(--border);
  }
  .detail-cell {
    height: auto !important;
    padding: 0 var(--s3) var(--s2) !important;
    background: var(--surface);
  }
  .detail-cell pre {
    margin: 0;
    padding: var(--s2);
    max-height: 240px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg);
    color: var(--text-dim);
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .pager {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: var(--s2) var(--s3);
    border-top: 1px solid var(--border);
    background: var(--surface);
    font-size: 11px;
  }
</style>
