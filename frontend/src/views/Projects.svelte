<script lang="ts">
  import { api, type ProjectSummary } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp, daysUntil } from '../lib/format';

  let creating = $state(false);
  let busy = $state(false);
  let error = $state('');

  let key = $state('');
  let name = $state('');
  let client = $state('');
  let description = $state('');
  let retention = $state(90);

  const ready = $derived(key.trim().length >= 2 && name.trim().length > 0 && !busy);

  async function create(e: SubmitEvent) {
    e.preventDefault();
    if (!ready) return;
    busy = true;
    error = '';
    try {
      const res = await api.post<{ project_id: number; notice: string }>('/projects', {
        key: key.trim(),
        name: name.trim(),
        client: client.trim(),
        description: description.trim(),
        retention_days: retention,
      });
      await store.loadProjects();
      store.selectProject(res.project_id);
      store.toast('ok', res.notice);
      creating = false;
      key = name = client = description = '';
      retention = 90;
      store.go('scope');
    } catch (err) {
      error = (err as Error).message;
    } finally {
      busy = false;
    }
  }

  async function archive(p: ProjectSummary) {
    if (!confirm(`Archive ${p.key}? Its findings and evidence are kept; it drops out of the active list.`)) {
      return;
    }
    try {
      await api.patch(`/projects/${p.id}`, { status: p.status === 'archived' ? 'active' : 'archived' });
      await store.loadProjects();
    } catch (err) {
      store.toast('error', (err as Error).message);
    }
  }

  function authLabel(p: ProjectSummary): { cls: string; text: string } {
    if (!p.authorization.present) return { cls: 'critical', text: 'none' };
    if (!p.authorization.valid) return { cls: 'critical', text: 'expired' };
    const d = daysUntil(p.authorization.valid_until);
    if (d !== null && d <= 7) return { cls: 'high', text: `${d}d left` };
    return { cls: 'ok', text: 'valid' };
  }
</script>

<div class="wrap">
  <div class="bar">
    <h1>Projects</h1>
    <span class="muted">{store.projects.length} engagement(s)</span>
    <span class="spacer"></span>
    {#if store.canOperate}
      <button class="btn primary sm" onclick={() => (creating = !creating)}>
        {creating ? 'Cancel' : 'New project'}
      </button>
    {/if}
  </div>

  {#if creating}
    <section class="panel" style="margin:0 var(--s3) var(--s3)">
      <header><span class="title">New engagement</span></header>
      <div class="body pad">
        <form onsubmit={create} class="form-grid">
          <label class="field">
            <span class="label">Key</span>
            <input type="text" bind:value={key} class="mono" placeholder="acme-api" required />
            <span class="hint">Short slug used in report filenames and run directories.</span>
          </label>
          <label class="field">
            <span class="label">Name</span>
            <input type="text" bind:value={name} placeholder="ACME public API review" required />
          </label>
          <label class="field">
            <span class="label">Client</span>
            <input type="text" bind:value={client} placeholder="ACME Ltd" />
          </label>
          <label class="field">
            <span class="label">Evidence retention (days)</span>
            <input type="number" bind:value={retention} min="1" max="3650" />
            <span class="hint">
              Request history and run logs age out after this. Findings are never deleted by
              retention.
            </span>
          </label>
          <label class="field full">
            <span class="label">Description</span>
            <textarea bind:value={description} rows="2"></textarea>
          </label>

          {#if error}<div class="notice danger full">{error}</div>{/if}

          <div class="full row">
            <button class="btn primary" type="submit" disabled={!ready}>
              {#if busy}<span class="spinner"></span>{/if}
              Create project
            </button>
            <span class="muted" style="font-size:11px">
              You will be taken to Scope to record authorization before anything can run.
            </span>
          </div>
        </form>
      </div>
    </section>
  {/if}

  <section class="panel grow" style="margin:0 var(--s3) var(--s3)">
    <div class="body">
      {#if !store.projects.length}
        <div class="empty">
          <div class="what">No engagements</div>
          <div class="why">
            A project carries the authorization record, permitted targets and retention policy that
            every operation in RudraX is checked against.
          </div>
        </div>
      {:else}
        <table class="data">
          <thead>
            <tr>
              <th style="width:110px">Key</th>
              <th>Name</th>
              <th style="width:150px">Client</th>
              <th style="width:96px">Authorization</th>
              <th class="num" style="width:76px">Findings</th>
              <th class="num" style="width:70px">Open H/C</th>
              <th style="width:120px">Created</th>
              <th style="width:100px">Owner</th>
              <th style="width:90px"></th>
            </tr>
          </thead>
          <tbody>
            {#each store.projects as p (p.id)}
              {@const a = authLabel(p)}
              <tr
                class="clickable"
                class:selected={p.id === store.activeProjectId}
                onclick={() => store.selectProject(p.id)}
              >
                <td class="mono strong">{p.key}</td>
                <td class="strong truncate" title={p.name}>
                  {p.name}
                  {#if p.status === 'archived'}<span class="badge info">archived</span>{/if}
                </td>
                <td class="truncate">{p.client || '—'}</td>
                <td><span class="badge {a.cls}">{a.text}</span></td>
                <td class="num">{p.findings}</td>
                <td class="num">
                  {#if p.open_high_or_critical > 0}
                    <span class="badge critical">{p.open_high_or_critical}</span>
                  {:else}
                    <span class="muted">0</span>
                  {/if}
                </td>
                <td class="nowrap">{stamp(p.created_at)}</td>
                <td class="truncate">{p.owner}</td>
                <td>
                  {#if store.canOperate}
                    <button
                      class="btn ghost sm"
                      onclick={(e) => {
                        e.stopPropagation();
                        void archive(p);
                      }}
                    >
                      {p.status === 'archived' ? 'Restore' : 'Archive'}
                    </button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  </section>
</div>

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }
  .bar {
    display: flex;
    align-items: center;
    gap: var(--s3);
    padding: var(--s3);
  }
  .form-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0 var(--s3);
  }
  .form-grid .full {
    grid-column: 1 / -1;
  }
  @media (max-width: 760px) {
    .form-grid {
      grid-template-columns: 1fr;
    }
  }
</style>
