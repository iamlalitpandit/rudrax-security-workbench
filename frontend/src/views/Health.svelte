<script lang="ts">
  import { api, type ToolInfo } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp, bytes, uptime } from '../lib/format';

  let tools = $state<ToolInfo[]>([]);
  let loading = $state(true);
  let probing = $state<string | null>(null);

  async function load() {
    loading = true;
    try {
      const res = await api.get<{ tools: ToolInfo[] }>('/tools');
      tools = res.tools;
    } catch (e) {
      store.toast('error', (e as Error).message);
    } finally {
      loading = false;
    }
  }

  async function probe(id: string) {
    probing = id;
    try {
      const fresh = await api.get<ToolInfo>(`/tools/${id}/health`);
      tools = tools.map((t) => (t.id === id ? { ...t, ...fresh } : t));
    } catch (e) {
      store.toast('error', (e as Error).message);
    } finally {
      probing = null;
    }
  }

  $effect(() => {
    void load();
    void store.refreshStatus();
  });

  function dotClass(t: ToolInfo): string {
    if (!t.installed) return 'err';
    const s = t.state.toLowerCase();
    if (s === 'healthy') return 'ok';
    if (s === 'degraded') return 'warn';
    return 'idle';
  }
</script>

<div class="wrap">
  <section class="panel">
    <header>
      <span class="title">Tool status</span>
      <span class="spacer"></span>
      <button class="btn ghost sm" onclick={() => load()} disabled={loading}>
        {#if loading}<span class="spinner"></span>{/if}
        Re-probe all
      </button>
    </header>
    <div class="body">
      {#if loading && !tools.length}
        <div class="empty"><div class="spinner"></div></div>
      {:else}
        <table class="data">
          <thead>
            <tr>
              <th style="width:26px"></th>
              <th style="width:140px">Tool</th>
              <th style="width:90px">Version</th>
              <th style="width:120px">Delivered by</th>
              <th>Detail</th>
              <th style="width:130px">Checked</th>
              <th style="width:76px"></th>
            </tr>
          </thead>
          <tbody>
            {#each tools as t (t.id)}
              <tr>
                <td><span class="dot {dotClass(t)}"></span></td>
                <td class="strong">
                  {t.name}
                  {#if t.runnable}<span class="badge info" title="RudraX can run this directly">managed</span>{/if}
                </td>
                <td class="mono muted">{t.version ?? '—'}</td>
                <td class="muted truncate">{t.ui_provider}</td>
                <td class="truncate" title={t.detail}>{t.detail}</td>
                <td class="mono muted nowrap">{stamp(t.checked_at)}</td>
                <td>
                  <button class="btn ghost sm" onclick={() => probe(t.id)} disabled={probing === t.id}>
                    {#if probing === t.id}<span class="spinner"></span>{:else}Probe{/if}
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  </section>

  <section class="panel">
    <header><span class="title">Integration boundaries</span></header>
    <div class="body pad">
      <div class="notes">
        {#each tools as t (t.id)}
          {#if t.integration_note}
            <div class="note">
              <div class="row" style="gap:6px">
                <span class="dot {dotClass(t)}"></span>
                <span class="strong">{t.name}</span>
                {#if t.capabilities.length}
                  {#each t.capabilities as c (c)}<span class="badge info">{c}</span>{/each}
                {/if}
              </div>
              <p class="dim">{t.integration_note}</p>
              {#if t.endpoint}
                <div class="mono muted" style="font-size:11px">{t.endpoint}</div>
              {/if}
            </div>
          {/if}
        {/each}
      </div>
    </div>
  </section>

  {#if store.status}
    <section class="panel">
      <header><span class="title">Server</span></header>
      <div class="body pad">
        <dl class="meta">
          <div><dt>Uptime</dt><dd class="mono">{uptime(store.status.uptime_secs)}</dd></div>
          <div><dt>Active projects</dt><dd class="mono">{store.status.active_projects}</dd></div>
          <div><dt>Open high/critical</dt><dd class="mono">{store.status.open_high_or_critical}</dd></div>
          <div>
            <dt>Run slots</dt>
            <dd class="mono">
              {store.status.run_slots_available} of {store.status.run_slots_total} free
            </dd>
          </div>
          <div><dt>Live subscribers</dt><dd class="mono">{store.status.event_subscribers}</dd></div>
          <div><dt>Database</dt><dd class="mono">{bytes(store.status.database_bytes)}</dd></div>
          <div>
            <dt>OAST</dt>
            <dd>
              {#if store.status.oast_enabled}
                <span class="badge high">enabled</span>
                <span class="muted">interaction data leaves this host</span>
              {:else}
                <span class="badge ok">disabled</span>
              {/if}
            </dd>
          </div>
          {#if store.status.active_sessions !== undefined}
            <div><dt>Active sessions</dt><dd class="mono">{store.status.active_sessions}</dd></div>
            <div><dt>Audit entries</dt><dd class="mono">{store.status.audit_entries}</dd></div>
            <div><dt>Data directory</dt><dd class="mono">{store.status.data_dir}</dd></div>
          {/if}
          {#if store.status.run_limits}
            <div>
              <dt>Run limits</dt>
              <dd class="mono">
                {store.status.run_limits.memory} memory · {store.status.run_limits.cpus} cpu ·
                {store.status.run_limits.timeout_secs}s timeout
              </dd>
            </div>
          {/if}
        </dl>
      </div>
    </section>
  {/if}
</div>

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: var(--s3);
    padding: var(--s3);
    height: 100%;
    overflow-y: auto;
  }
  .pad {
    padding: var(--s3);
  }
  .notes {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: var(--s3);
  }
  .note {
    padding: var(--s3);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
  }
  .note p {
    margin: 5px 0 0;
    font-size: 11.5px;
    line-height: 1.55;
  }
  dl.meta {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 5px var(--s4);
    margin: 0;
    font-size: 11.5px;
  }
  dl.meta > div {
    display: flex;
    gap: var(--s3);
    min-width: 0;
  }
  dl.meta dt {
    flex: none;
    width: 122px;
    color: var(--text-muted);
  }
  dl.meta dd {
    margin: 0;
    color: var(--text-dim);
    display: flex;
    gap: 6px;
    align-items: center;
    flex-wrap: wrap;
    overflow-wrap: anywhere;
  }
</style>
