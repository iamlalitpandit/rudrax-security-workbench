<script lang="ts">
  import { api, downloadReport, type ProjectDetail } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp, titleCase } from '../lib/format';

  let detail = $state<ProjectDetail | null>(null);
  let loading = $state(true);

  let format = $state<'html' | 'json' | 'csv'>('html');
  let minSeverity = $state('');
  let includeInfo = $state(false);

  const pid = $derived(store.activeProjectId);

  async function load(id: number) {
    loading = true;
    try {
      detail = await api.get<ProjectDetail>(`/projects/${id}`);
    } catch (e) {
      store.toast('error', (e as Error).message);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    if (pid !== null) void load(pid);
  });

  function download() {
    if (pid === null) return;
    downloadReport(pid, format, {
      min_severity: minSeverity || undefined,
      include_info: includeInfo,
    });
    store.toast('info', `Generating ${format.toUpperCase()} report…`);
  }

  const counts = $derived(detail?.severity_counts ?? {});
  const totalFindings = $derived(Object.values(counts).reduce((a, b) => a + b, 0));
</script>

{#if loading && !detail}
  <div class="empty"><div class="spinner"></div></div>
{:else if detail}
  <div class="wrap">
    <section class="panel">
      <header><span class="title">Export a report</span></header>
      <div class="body pad">
        <div class="opts">
          <label class="field">
            <span class="label">Format</span>
            <select bind:value={format}>
              <option value="html">HTML — self-contained, for sharing</option>
              <option value="json">JSON — machine readable</option>
              <option value="csv">CSV — spreadsheet triage</option>
            </select>
          </label>
          <label class="field">
            <span class="label">Minimum severity</span>
            <select bind:value={minSeverity}>
              <option value="">include everything</option>
              {#each ['critical', 'high', 'medium', 'low'] as s (s)}
                <option value={s}>{titleCase(s)} and above</option>
              {/each}
            </select>
          </label>
          <label class="field">
            <span class="label">Informational findings</span>
            <label class="chk">
              <input type="checkbox" bind:checked={includeInfo} />
              Include informational entries
            </label>
            <span class="hint">
              Off by default: informational tool output tends to pad a report without changing a
              decision.
            </span>
          </label>
        </div>

        <div class="row" style="margin-top:var(--s3)">
          <button class="btn primary" onclick={download} disabled={totalFindings === 0}>
            Download {format.toUpperCase()}
          </button>
          {#if totalFindings === 0}
            <span class="muted" style="font-size:11px">Nothing to export yet.</span>
          {/if}
        </div>

        <div class="notice" style="margin-top:var(--s3)">
          Reports carry the engagement reference, the authorization window and the scope that was in
          force. Request and response bodies are redacted before export, so a report never carries
          live credentials. Raw evidence stays inside this workbench.
        </div>
      </div>
    </section>

    <section class="panel">
      <header><span class="title">What will be included</span></header>
      <div class="body pad">
        <dl class="summary">
          <div><dt>Project</dt><dd class="mono">{detail.key} — {detail.name}</dd></div>
          <div><dt>Client</dt><dd>{detail.client || '—'}</dd></div>
          <div>
            <dt>Authorization</dt>
            <dd>
              {#if detail.authorization.present}
                <span class="mono">{detail.authorization.reference}</span>
                <span class="muted">until {stamp(detail.authorization.valid_until)}</span>
                {#if !detail.authorization.valid}<span class="badge critical">expired</span>{/if}
              {:else}
                <span class="badge critical">not recorded</span>
              {/if}
            </dd>
          </div>
          <div>
            <dt>Scope</dt>
            <dd>
              {detail.scope.include.length} include, {detail.scope.exclude.length} exclude
            </dd>
          </div>
          <div><dt>Findings</dt><dd>{totalFindings}</dd></div>
        </dl>

        {#if totalFindings > 0}
          <table class="data" style="margin-top:var(--s3)">
            <thead>
              <tr><th>Severity</th><th class="num" style="width:80px">Count</th></tr>
            </thead>
            <tbody>
              {#each ['critical', 'high', 'medium', 'low', 'info'] as s (s)}
                {#if counts[s]}
                  <tr>
                    <td><span class="sev-stripe {s}"></span> {titleCase(s)}</td>
                    <td class="num strong">{counts[s]}</td>
                  </tr>
                {/if}
              {/each}
            </tbody>
          </table>
        {/if}

        {#if !detail.authorization.valid}
          <div class="notice warn" style="margin-top:var(--s3)">
            The authorization record is missing or lapsed. The report will say so plainly rather
            than implying the work was covered.
          </div>
        {/if}
      </div>
    </section>
  </div>
{/if}

<style>
  .wrap {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    gap: var(--s3);
    padding: var(--s3);
    height: 100%;
    overflow-y: auto;
    align-content: start;
  }
  .pad {
    padding: var(--s3);
  }
  .opts {
    display: grid;
    gap: 0 var(--s3);
  }
  .chk {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--text-dim);
    cursor: pointer;
  }
  dl.summary {
    display: grid;
    gap: 5px;
    margin: 0;
    font-size: 12px;
  }
  dl.summary > div {
    display: flex;
    gap: var(--s3);
  }
  dl.summary dt {
    flex: none;
    width: 104px;
    color: var(--text-muted);
    font-size: 11px;
  }
  dl.summary dd {
    margin: 0;
    color: var(--text-dim);
    display: flex;
    gap: 6px;
    align-items: center;
    flex-wrap: wrap;
  }

  @media (max-width: 960px) {
    .wrap {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
