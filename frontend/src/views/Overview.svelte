<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type ProjectDetail, type Finding, type ToolRun } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp, relative, daysUntil, titleCase } from '../lib/format';

  let detail = $state<ProjectDetail | null>(null);
  let findings = $state<Finding[]>([]);
  let runs = $state<ToolRun[]>([]);
  let loading = $state(true);
  let error = $state('');

  const pid = $derived(store.activeProjectId);

  async function load(id: number) {
    loading = true;
    error = '';
    try {
      const [d, f, r] = await Promise.all([
        api.get<ProjectDetail>(`/projects/${id}`),
        api.get<{ findings: Finding[] }>(`/projects/${id}/findings`, { limit: 8 }),
        api.get<{ runs: ToolRun[] }>(`/projects/${id}/runs`, { limit: 6 }),
      ]);
      detail = d;
      findings = f.findings;
      runs = r.runs;
    } catch (e) {
      error = (e as Error).message;
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    if (pid !== null) void load(pid);
  });

  onMount(() => void store.refreshStatus());

  const expiry = $derived(daysUntil(detail?.authorization.valid_until));
  const counts = $derived(detail?.severity_counts ?? {});
  const unverified = $derived(findings.filter((f) => f.verification === 'unverified').length);
</script>

{#if !pid}
  <div class="empty">
    <div class="what">No project yet</div>
    <div class="why">Create an engagement in Projects to begin.</div>
  </div>
{:else if loading && !detail}
  <div class="empty"><div class="spinner"></div></div>
{:else if error}
  <div class="pad"><div class="notice danger">{error}</div></div>
{:else if detail}
  <div class="grid">
    <!-- Authorization is the first thing shown, because nothing else in the
         product is permitted without it. -->
    <section class="panel span2">
      <header>
        <span class="title">Engagement authorization</span>
        <span class="spacer"></span>
        <button class="btn ghost sm" onclick={() => store.go('scope')}>Manage scope</button>
      </header>
      <div class="body pad">
        {#if !detail.authorization.present}
          <div class="notice danger">
            <div>
              <strong>No authorization record.</strong> Managed requests and tool runs fail closed
              until an engagement reference, permitted methods and a validity window are recorded.
            </div>
          </div>
        {:else if !detail.authorization.valid}
          <div class="notice danger">
            <div>
              <strong>Authorization is outside its validity window.</strong>
              Reference {detail.authorization.reference}, valid until
              {stamp(detail.authorization.valid_until)}. Record a renewal before testing again.
            </div>
          </div>
        {:else}
          <div class="kv">
            <div><span class="k">Reference</span><span class="v mono">{detail.authorization.reference}</span></div>
            <div>
              <span class="k">Valid until</span>
              <span class="v mono">
                {stamp(detail.authorization.valid_until)}
                {#if expiry !== null && expiry <= 14}
                  <span class="badge {expiry <= 7 ? 'high' : 'info'}">{expiry}d left</span>
                {/if}
              </span>
            </div>
            <div>
              <span class="k">Permitted methods</span>
              <span class="v">
                {#each detail.authorization.methods as m (m)}
                  <span class="badge info">{titleCase(m)}</span>
                {/each}
              </span>
            </div>
          </div>
        {/if}

        <div class="scope-counts">
          <span><strong>{detail.scope.include.length}</strong> include rule(s)</span>
          <span><strong>{detail.scope.exclude.length}</strong> exclude rule(s)</span>
          {#if detail.scope.include.length === 0}
            <span class="badge critical">No targets in scope</span>
          {/if}
        </div>

        <div class="notice" style="margin-top:var(--s3)">
          Scope is enforced for operations RudraX performs. Traffic generated inside Burp, ZAP or
          Caido is not filtered by these rules — isolate those at the network level.
        </div>
      </div>
    </section>

    <section class="panel">
      <header><span class="title">Findings by severity</span></header>
      <div class="body pad">
        {#if Object.keys(counts).length === 0}
          <div class="empty" style="min-height:90px">
            <div class="why">No findings recorded yet.</div>
          </div>
        {:else}
          <div class="sev-list">
            {#each ['critical', 'high', 'medium', 'low', 'info'] as sev (sev)}
              {#if counts[sev]}
                <button class="sev-row" onclick={() => store.go('findings')}>
                  <span class="sev-stripe {sev}"></span>
                  <span class="sev-name">{titleCase(sev)}</span>
                  <span class="sev-count mono">{counts[sev]}</span>
                </button>
              {/if}
            {/each}
          </div>
          {#if unverified > 0}
            <div class="notice warn" style="margin-top:var(--s3)">
              {unverified} of the most recent findings are unverified tool output. Review before
              they reach a report.
            </div>
          {/if}
        {/if}
      </div>
    </section>

    <section class="panel">
      <header><span class="title">Inventory</span></header>
      <div class="body pad">
        <div class="stat-grid">
          <button class="stat" onclick={() => store.go('api')}>
            <span class="n mono">{detail.stats.operations}</span>
            <span class="l">API operations</span>
          </button>
          <button class="stat" onclick={() => store.go('api')}>
            <span class="n mono">{detail.stats.collections}</span>
            <span class="l">Documents</span>
          </button>
          <button class="stat" onclick={() => store.go('history')}>
            <span class="n mono">{detail.stats.requests}</span>
            <span class="l">Requests sent</span>
          </button>
          <div class="stat static">
            <span class="n mono">{detail.retention_days}d</span>
            <span class="l">Evidence retention</span>
          </div>
        </div>
      </div>
    </section>

    <section class="panel">
      <header>
        <span class="title">Recent findings</span>
        <span class="spacer"></span>
        <button class="btn ghost sm" onclick={() => store.go('findings')}>All</button>
      </header>
      <div class="body">
        {#if !findings.length}
          <div class="empty" style="min-height:90px"><div class="why">Nothing recorded yet.</div></div>
        {:else}
          <table class="data">
            <tbody>
              {#each findings as f (f.id)}
                <tr class="clickable" onclick={() => store.go('findings')}>
                  <td style="width:1px"><span class="sev-stripe {f.severity}"></span></td>
                  <td class="strong truncate" title={f.title}>{f.title}</td>
                  <td style="width:1px">
                    {#if f.verification === 'unverified'}
                      <span class="badge info" title="Imported from a tool and not yet reviewed">
                        unverified
                      </span>
                    {/if}
                  </td>
                  <td class="nowrap muted" style="width:1px">{relative(f.created_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    </section>

    <section class="panel">
      <header>
        <span class="title">Recent runs</span>
        <span class="spacer"></span>
        <button class="btn ghost sm" onclick={() => store.go('nuclei')}>Workspaces</button>
      </header>
      <div class="body">
        {#if !runs.length}
          <div class="empty" style="min-height:90px">
            <div class="why">No automated runs have been started for this project.</div>
          </div>
        {:else}
          <table class="data">
            <tbody>
              {#each runs as r (r.id)}
                <tr>
                  <td class="mono" style="width:1px">#{r.id}</td>
                  <td class="strong">{r.tool}</td>
                  <td class="truncate muted" title={r.target}>{r.profile}</td>
                  <td style="width:1px">
                    <span
                      class="badge {r.status === 'completed'
                        ? 'ok'
                        : r.status === 'failed'
                          ? 'critical'
                          : r.status === 'running'
                            ? 'medium'
                            : 'info'}">{r.status}</span
                    >
                  </td>
                  <td class="nowrap muted" style="width:1px">{relative(r.queued_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    </section>
  </div>
{/if}

<style>
  .grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--s3);
    padding: var(--s3);
    height: 100%;
    overflow-y: auto;
    align-content: start;
  }
  .span2 {
    grid-column: 1 / -1;
  }
  .pad {
    padding: var(--s3);
  }

  .kv {
    display: grid;
    gap: var(--s2);
  }
  .kv > div {
    display: flex;
    align-items: baseline;
    gap: var(--s3);
  }
  .k {
    flex: none;
    width: 128px;
    color: var(--text-muted);
    font-size: 11px;
  }
  .v {
    color: var(--text);
    display: flex;
    gap: 5px;
    align-items: center;
    flex-wrap: wrap;
  }

  .scope-counts {
    display: flex;
    gap: var(--s4);
    align-items: center;
    margin-top: var(--s3);
    padding-top: var(--s3);
    border-top: 1px solid var(--border);
    color: var(--text-dim);
    font-size: 12px;
  }

  .sev-list {
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .sev-row {
    display: flex;
    align-items: center;
    gap: var(--s2);
    padding: 3px 5px;
    border-radius: var(--radius-sm);
    text-align: left;
  }
  .sev-row:hover {
    background: var(--elevated);
  }
  .sev-name {
    flex: 1 1 auto;
    color: var(--text-dim);
    font-size: 12px;
  }
  .sev-count {
    color: var(--text);
    font-weight: 600;
    font-variant-numeric: tabular-nums;
  }

  .stat-grid {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: var(--s2);
  }
  .stat {
    display: flex;
    flex-direction: column;
    gap: 1px;
    padding: var(--s2) var(--s3);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    text-align: left;
  }
  .stat:not(.static):hover {
    border-color: var(--border-strong);
  }
  .stat .n {
    color: var(--text);
    font-size: 16px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
  }
  .stat .l {
    color: var(--text-muted);
    font-size: 10.5px;
  }

  @media (max-width: 1000px) {
    .grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
