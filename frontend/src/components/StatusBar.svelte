<script lang="ts">
  import { store } from '../lib/store.svelte';
  import { bytes, uptime } from '../lib/format';
  import { api, type ToolInfo } from '../lib/api';
  import { onMount } from 'svelte';

  let tools = $state<ToolInfo[]>([]);

  async function refresh() {
    try {
      const res = await api.get<{ tools: ToolInfo[] }>('/tools');
      tools = res.tools;
    } catch {
      /* the status bar must never be the thing that breaks the app */
    }
  }

  onMount(() => {
    void refresh();
    // Health probes shell out to docker, so this is deliberately infrequent.
    const timer = window.setInterval(() => void refresh(), 120_000);
    return () => window.clearInterval(timer);
  });

  function dotClass(t: ToolInfo): string {
    if (!t.installed) return 'err';
    switch (t.state) {
      case 'Healthy':
      case 'healthy':
        return 'ok';
      case 'Degraded':
      case 'degraded':
        return 'warn';
      case 'Stopped':
      case 'stopped':
        return 'idle';
      default:
        return 'idle';
    }
  }

  const activeRuns = $derived(store.status?.active_runs ?? 0);
</script>

<footer class="status">
  <span class="item" title={store.connected ? 'Live event stream connected' : 'Reconnecting…'}>
    <span class="dot {store.connected ? 'ok' : 'warn'}"></span>
    {store.connected ? 'Live' : 'Reconnecting'}
  </span>

  <span class="div" aria-hidden="true"></span>

  {#each tools as t (t.id)}
    <button
      class="item tool"
      onclick={() => store.go('health')}
      title={`${t.name}: ${t.detail}`}
    >
      <span class="dot {dotClass(t)}"></span>
      <span class="tname">{t.name}</span>
    </button>
  {/each}

  <span class="spacer"></span>

  {#if activeRuns > 0}
    <span class="item accent" title="Automated jobs queued or running">
      <span class="spinner"></span>
      {activeRuns} run{activeRuns === 1 ? '' : 's'} active
    </span>
    <span class="div" aria-hidden="true"></span>
  {/if}

  {#if store.status}
    <span class="item" title="Run slots: only one heavy job executes at a time">
      slots {store.status.run_slots_available}/{store.status.run_slots_total}
    </span>
    <span class="div" aria-hidden="true"></span>
    <span class="item" title="OAST transmits interaction data to a public server when enabled">
      OAST {store.status.oast_enabled ? 'on' : 'off'}
    </span>
    <span class="div" aria-hidden="true"></span>
    <span class="item mono" title="Database size on disk">{bytes(store.status.database_bytes)}</span>
    <span class="div" aria-hidden="true"></span>
    <span class="item mono" title="Backend uptime">{uptime(store.status.uptime_secs)}</span>
  {/if}
</footer>

<style>
  .status {
    grid-area: status;
    display: flex;
    align-items: center;
    gap: var(--s2);
    padding: 0 var(--s3);
    background: var(--surface);
    border-top: 1px solid var(--border);
    color: var(--text-muted);
    font-size: 11px;
    overflow: hidden;
    white-space: nowrap;
  }
  .item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: inherit;
    font-size: 11px;
  }
  .item.accent {
    color: var(--text-dim);
  }
  button.tool:hover {
    color: var(--text);
  }
  .div {
    width: 1px;
    height: 11px;
    background: var(--border);
    flex: none;
  }

  /* Tool names drop out before the numbers do: the dots still carry state. */
  @media (max-width: 1100px) {
    .tname {
      display: none;
    }
  }
</style>
