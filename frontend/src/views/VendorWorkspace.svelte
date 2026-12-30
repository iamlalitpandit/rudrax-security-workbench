<script lang="ts">
  import { api, type ToolInfo } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp } from '../lib/format';

  interface Props {
    tool: 'burp' | 'zap' | 'caido';
  }
  const { tool }: Props = $props();

  let info = $state<ToolInfo | null>(null);
  let loading = $state(true);
  let embed = $state(false);

  async function load() {
    loading = true;
    embed = false;
    try {
      info = await api.get<ToolInfo>(`/tools/${tool}/health`);
    } catch (e) {
      store.toast('error', (e as Error).message);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void tool;
    void load();
  });

  const reachable = $derived(!!info?.installed && !!info?.endpoint);
</script>

{#if loading && !info}
  <div class="empty"><div class="spinner"></div></div>
{:else if info}
  <div class="wrap">
    <!--
      This strip exists so nobody mistakes a vendor UI for part of RudraX. The
      surface below belongs to the third-party tool and has its own behaviour,
      its own scope settings and its own licence terms.
    -->
    <div class="vendor-strip">
      <span class="badge info">Third-party UI</span>
      <span class="grow truncate">
        {info.name}{info.version ? ` ${info.version}` : ''} — served by {info.ui_provider}. RudraX
        gates access to it and does not control what it does.
      </span>
      <span class="row" style="gap:6px">
        <span class="dot {info.installed ? 'ok' : 'err'}"></span>
        <span class="muted" style="font-size:11px">{info.state}</span>
      </span>
    </div>

    {#if !info.installed}
      <div class="pad">
        <div class="notice danger">
          <div>
            <strong>{info.name} is not available on this host.</strong><br />
            {info.detail}
          </div>
        </div>
        <div class="notice" style="margin-top:var(--s3)">
          {info.integration_note}
        </div>
      </div>
    {:else if !embed}
      <div class="gate">
        <div class="card">
          <h2>{info.name}</h2>
          <p class="dim">{info.integration_note}</p>

          <dl class="meta">
            <div><dt>Delivered by</dt><dd>{info.ui_provider}</dd></div>
            <div><dt>Version</dt><dd class="mono">{info.version ?? 'unknown'}</dd></div>
            <div><dt>State</dt><dd>{info.state} — {info.detail}</dd></div>
            <div><dt>Checked</dt><dd class="mono">{stamp(info.checked_at)}</dd></div>
            {#if info.endpoint}
              <div><dt>Endpoint</dt><dd class="mono">{info.endpoint}</dd></div>
            {/if}
          </dl>

          <div class="notice warn">
            Traffic you send from inside {info.name} is not filtered by this project's scope rules.
            RudraX cannot see or constrain it. Configure scope inside the tool as well, and keep the
            host's network access restricted.
          </div>

          <div class="row" style="margin-top:var(--s4)">
            <button class="btn primary" onclick={() => (embed = true)} disabled={!reachable}>
              Open {info.name} here
            </button>
            {#if info.endpoint}
              <a class="btn" href={info.endpoint} target="_blank" rel="noopener noreferrer">
                Open in a new tab
              </a>
            {/if}
          </div>
          {#if !reachable}
            <p class="muted" style="margin-top:var(--s2);font-size:11px">
              No endpoint is exposed, so it cannot be embedded. Check Service Health.
            </p>
          {/if}
        </div>
      </div>
    {:else}
      <div class="frame-bar">
        <button class="btn ghost sm" onclick={() => (embed = false)}>← Back</button>
        <span class="muted truncate grow mono" style="font-size:11px">{info.endpoint}</span>
        <a class="btn ghost sm" href={info.endpoint} target="_blank" rel="noopener noreferrer">
          New tab
        </a>
      </div>
      <!--
        sandbox is deliberately narrow: the vendor UI needs scripts, forms and
        same-origin storage, but must not be able to navigate the top window or
        open popups on its own.
      -->
      <iframe
        title={`${info.name} interface`}
        src={info.endpoint ?? ''}
        sandbox="allow-scripts allow-forms allow-same-origin allow-downloads"
        referrerpolicy="no-referrer"
      ></iframe>
    {/if}
  </div>
{/if}

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }
  .pad {
    padding: var(--s3);
  }
  .gate {
    flex: 1 1 auto;
    min-height: 0;
    overflow-y: auto;
    padding: var(--s4);
    display: flex;
    justify-content: center;
  }
  .card {
    width: 100%;
    max-width: 620px;
  }
  .card h2 {
    margin-bottom: var(--s2);
    font-size: 15px;
  }
  .card p.dim {
    font-size: 12px;
    line-height: 1.55;
  }
  dl.meta {
    display: grid;
    gap: 5px;
    margin: var(--s3) 0;
    padding: var(--s3);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    font-size: 11.5px;
  }
  dl.meta > div {
    display: flex;
    gap: var(--s3);
    min-width: 0;
  }
  dl.meta dt {
    flex: none;
    width: 100px;
    color: var(--text-muted);
  }
  dl.meta dd {
    margin: 0;
    color: var(--text-dim);
    overflow-wrap: anywhere;
  }
  .frame-bar {
    display: flex;
    align-items: center;
    gap: var(--s2);
    padding: 4px var(--s3);
    border-bottom: 1px solid var(--border);
    background: var(--surface);
  }
  iframe {
    flex: 1 1 auto;
    width: 100%;
    min-height: 0;
    border: none;
    background: #fff;
  }
</style>
