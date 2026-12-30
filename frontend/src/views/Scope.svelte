<script lang="ts">
  import { api, type ProjectDetail, type ScopeRule } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp, titleCase } from '../lib/format';

  interface AuthRecord {
    id: number;
    reference: string;
    authorized_by: string;
    contact: string;
    valid_from: string;
    valid_until: string;
    methods: string[];
    notes: string;
    recorded_by: string;
    active: boolean;
  }

  const METHODS = ['passive', 'manual_testing', 'active_scan', 'fuzzing', 'oast'] as const;

  let detail = $state<ProjectDetail | null>(null);
  let records = $state<AuthRecord[]>([]);
  let loading = $state(true);
  let error = $state('');

  // --- new scope rule ---
  // Deliberately not named `effect`: a local `effect` makes `$effect(...)` parse
  // as a store auto-subscription on it.
  let ruleEffect = $state<'include' | 'exclude'>('include');
  let kind = $state<ScopeRule['kind']>('domain');
  let value = $state('');
  let note = $state('');
  let addingRule = $state(false);

  // --- new authorization ---
  let showAuth = $state(false);
  let reference = $state('');
  let authorizedBy = $state('');
  let contact = $state('');
  let validFrom = $state(localIso(new Date()));
  let validUntil = $state(localIso(new Date(Date.now() + 30 * 86_400_000)));
  let methods = $state<string[]>(['passive', 'manual_testing']);
  let notes = $state('');
  let savingAuth = $state(false);

  // --- scope check ---
  let probe = $state('');
  let probeMethod = $state('manual_testing');
  let probeResult = $state<{ allowed: boolean; reason: string; matched_rule: string | null } | null>(
    null,
  );
  let probing = $state(false);

  const pid = $derived(store.activeProjectId);

  function localIso(d: Date): string {
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  async function load(id: number) {
    loading = true;
    error = '';
    try {
      const [d, a] = await Promise.all([
        api.get<ProjectDetail>(`/projects/${id}`),
        api.get<{ authorizations: AuthRecord[] }>(`/projects/${id}/authorizations`),
      ]);
      detail = d;
      records = a.authorizations;
    } catch (e) {
      error = (e as Error).message;
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    if (pid !== null) void load(pid);
  });

  async function addRule(e: SubmitEvent) {
    e.preventDefault();
    if (pid === null || !value.trim()) return;
    addingRule = true;
    try {
      await api.post(`/projects/${pid}/scope`, {
        effect: ruleEffect,
        kind,
        value: value.trim(),
        note: note.trim(),
      });
      value = '';
      note = '';
      await load(pid);
      await store.loadProjects();
      store.toast('ok', 'Scope rule added.');
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      addingRule = false;
    }
  }

  async function removeRule(ruleId: number) {
    if (pid === null) return;
    try {
      await api.del(`/projects/${pid}/scope/${ruleId}`);
      await load(pid);
      await store.loadProjects();
    } catch (err) {
      store.toast('error', (err as Error).message);
    }
  }

  async function saveAuth(e: SubmitEvent) {
    e.preventDefault();
    if (pid === null) return;
    savingAuth = true;
    try {
      await api.post(`/projects/${pid}/authorizations`, {
        reference: reference.trim(),
        authorized_by: authorizedBy.trim(),
        contact: contact.trim(),
        valid_from: new Date(validFrom).toISOString(),
        valid_until: new Date(validUntil).toISOString(),
        methods,
        notes: notes.trim(),
      });
      showAuth = false;
      reference = authorizedBy = contact = notes = '';
      await load(pid);
      await store.loadProjects();
      store.toast('ok', 'Authorization recorded.');
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      savingAuth = false;
    }
  }

  async function runProbe(e: SubmitEvent) {
    e.preventDefault();
    if (pid === null || !probe.trim()) return;
    probing = true;
    probeResult = null;
    try {
      probeResult = await api.post(`/projects/${pid}/scope/check`, {
        target: probe.trim(),
        method: probeMethod,
      });
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      probing = false;
    }
  }

  function toggleMethod(m: string) {
    methods = methods.includes(m) ? methods.filter((x) => x !== m) : [...methods, m];
  }

  const placeholder = $derived(
    {
      domain: 'api.example.com',
      wildcard: '*.example.com',
      ip: '203.0.113.10',
      cidr: '203.0.113.0/24',
      url: 'https://api.example.com/v1',
    }[kind],
  );
</script>

{#if loading && !detail}
  <div class="empty"><div class="spinner"></div></div>
{:else if error}
  <div style="padding:var(--s3)"><div class="notice danger">{error}</div></div>
{:else if detail}
  <div class="cols">
    <div class="left">
      <section class="panel">
        <header>
          <span class="title">Authorization records</span>
          <span class="spacer"></span>
          {#if store.canOperate}
            <button class="btn primary sm" onclick={() => (showAuth = !showAuth)}>
              {showAuth ? 'Cancel' : 'Record authorization'}
            </button>
          {/if}
        </header>
        <div class="body">
          {#if showAuth}
            <form class="pad authform" onsubmit={saveAuth}>
              <div class="two">
                <label class="field">
                  <span class="label">Engagement reference</span>
                  <input type="text" bind:value={reference} class="mono" placeholder="SOW-2026-114" required />
                  <span class="hint">The contract, SOW or ticket that grants permission.</span>
                </label>
                <label class="field">
                  <span class="label">Authorized by</span>
                  <input type="text" bind:value={authorizedBy} placeholder="Name and role" required />
                </label>
                <label class="field">
                  <span class="label">Contact</span>
                  <input type="text" bind:value={contact} placeholder="email or phone" />
                </label>
                <label class="field">
                  <span class="label">Valid from</span>
                  <input type="datetime-local" bind:value={validFrom} required />
                </label>
                <label class="field">
                  <span class="label">Valid until</span>
                  <input type="datetime-local" bind:value={validUntil} required />
                  <span class="hint">Maximum window is 730 days; re-record on renewal.</span>
                </label>
              </div>

              <div class="field">
                <span class="label">Permitted testing methods</span>
                <div class="chips">
                  {#each METHODS as m (m)}
                    <label class="chip" class:on={methods.includes(m)}>
                      <input
                        type="checkbox"
                        checked={methods.includes(m)}
                        onchange={() => toggleMethod(m)}
                      />
                      {titleCase(m)}
                    </label>
                  {/each}
                </div>
                <span class="hint">
                  A run is refused unless its method appears here. OAST also requires the server-side
                  switch to be enabled.
                </span>
              </div>

              <label class="field">
                <span class="label">Notes</span>
                <textarea bind:value={notes} rows="2" placeholder="Constraints, windows, contacts"></textarea>
              </label>

              <button class="btn primary" type="submit" disabled={savingAuth || !reference.trim()}>
                {#if savingAuth}<span class="spinner"></span>{/if}
                Record authorization
              </button>
            </form>
          {/if}

          {#if !records.length}
            <div class="empty">
              <div class="what">No authorization on file</div>
              <div class="why">
                RudraX fails closed: managed requests and tool runs are refused until an engagement
                reference, permitted methods and a validity window are recorded here.
              </div>
            </div>
          {:else}
            <table class="data">
              <thead>
                <tr>
                  <th style="width:140px">Reference</th>
                  <th style="width:150px">Authorized by</th>
                  <th>Methods</th>
                  <th style="width:130px">Valid until</th>
                  <th style="width:70px">State</th>
                </tr>
              </thead>
              <tbody>
                {#each records as r (r.id)}
                  <tr>
                    <td class="mono strong">{r.reference}</td>
                    <td class="truncate" title={r.contact}>{r.authorized_by}</td>
                    <td>
                      {#each r.methods as m (m)}
                        <span class="badge info">{titleCase(m)}</span>
                      {/each}
                    </td>
                    <td class="nowrap">{stamp(r.valid_until)}</td>
                    <td>
                      <span class="badge {r.active ? 'ok' : 'info'}">
                        {r.active ? 'active' : 'lapsed'}
                      </span>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {/if}
        </div>
      </section>

      <section class="panel grow">
        <header>
          <span class="title">Scope rules</span>
          <span class="spacer"></span>
          <span class="muted" style="font-size:11px">
            exclude always wins over include
          </span>
        </header>
        <div class="body">
          {#if store.canOperate}
            <form class="rulebar" onsubmit={addRule}>
              <select bind:value={ruleEffect} aria-label="Effect">
                <option value="include">include</option>
                <option value="exclude">exclude</option>
              </select>
              <select bind:value={kind} aria-label="Rule kind">
                <option value="domain">domain</option>
                <option value="wildcard">wildcard</option>
                <option value="ip">ip</option>
                <option value="cidr">cidr</option>
                <option value="url">url</option>
              </select>
              <input
                type="text"
                bind:value={value}
                class="mono grow"
                placeholder={placeholder}
                spellcheck="false"
              />
              <input type="text" bind:value={note} placeholder="note (optional)" style="width:150px" />
              <button class="btn primary sm" type="submit" disabled={addingRule || !value.trim()}>
                Add
              </button>
            </form>
          {/if}

          {#if !detail.scope.include.length && !detail.scope.exclude.length}
            <div class="empty">
              <div class="what">No scope rules</div>
              <div class="why">
                Add at least one include rule. Cloud metadata addresses, loopback and this host are
                permanently denied and cannot be included.
              </div>
            </div>
          {:else}
            <table class="data">
              <thead>
                <tr>
                  <th style="width:80px">Effect</th>
                  <th style="width:90px">Kind</th>
                  <th>Value</th>
                  <th style="width:60px"></th>
                </tr>
              </thead>
              <tbody>
                {#each [...detail.scope.exclude.map((r) => ({ ...r, effect: 'exclude' as const })), ...detail.scope.include.map((r) => ({ ...r, effect: 'include' as const }))] as r (r.id)}
                  <tr>
                    <td>
                      <span class="badge {r.effect === 'exclude' ? 'critical' : 'ok'}">{r.effect}</span>
                    </td>
                    <td class="muted">{r.kind}</td>
                    <td class="mono strong">{r.value}</td>
                    <td>
                      {#if store.canOperate}
                        <button class="btn ghost sm" onclick={() => removeRule(r.id)}>Remove</button>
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

    <div class="right">
      <section class="panel">
        <header><span class="title">Test a target</span></header>
        <div class="body pad">
          <p class="muted" style="font-size:11.5px">
            Dry-run the policy exactly as a managed request or run would evaluate it. Nothing is
            sent to the target.
          </p>
          <form onsubmit={runProbe}>
            <label class="field">
              <span class="label">Target URL or host</span>
              <input type="text" bind:value={probe} class="mono" placeholder="https://api.example.com/v1/users" spellcheck="false" />
            </label>
            <label class="field">
              <span class="label">Method</span>
              <select bind:value={probeMethod}>
                {#each METHODS as m (m)}
                  <option value={m}>{titleCase(m)}</option>
                {/each}
              </select>
            </label>
            <button class="btn sm" type="submit" disabled={probing || !probe.trim()}>
              {#if probing}<span class="spinner"></span>{/if}
              Evaluate
            </button>
          </form>

          {#if probeResult}
            <div class="notice {probeResult.allowed ? 'accent' : 'danger'}" style="margin-top:var(--s3)">
              <div>
                <strong>{probeResult.allowed ? 'Allowed' : 'Refused'}</strong><br />
                {probeResult.reason}
                {#if probeResult.matched_rule}
                  <br /><span class="mono muted">matched: {probeResult.matched_rule}</span>
                {/if}
              </div>
            </div>
          {/if}
        </div>
      </section>

      <section class="panel">
        <header><span class="title">What scope controls</span></header>
        <div class="body pad">
          <ul class="facts">
            <li><strong>Enforced:</strong> managed sends from the API workspace, and Nuclei, Schemathesis and OAST runs.</li>
            <li>
              <strong>Not enforced:</strong> traffic you generate inside Burp, ZAP or Caido. Those
              proxies have their own scope settings and reach the network directly.
            </li>
            <li>
              <strong>Always denied:</strong> cloud metadata endpoints, loopback, link-local and this
              server itself — an include rule cannot override them.
            </li>
            <li><strong>Redirects:</strong> never followed automatically; the destination is re-checked and reported.</li>
          </ul>
        </div>
      </section>
    </div>
  </div>
{/if}

<style>
  .cols {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 320px;
    gap: var(--s3);
    padding: var(--s3);
    height: 100%;
    min-height: 0;
    overflow: hidden;
  }
  .left,
  .right {
    display: flex;
    flex-direction: column;
    gap: var(--s3);
    min-height: 0;
    overflow-y: auto;
  }
  .pad {
    padding: var(--s3);
  }
  .two {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0 var(--s3);
  }
  .authform {
    border-bottom: 1px solid var(--border);
  }
  .rulebar {
    display: flex;
    gap: var(--s2);
    padding: var(--s2) var(--s3);
    border-bottom: 1px solid var(--border);
    background: var(--surface);
  }
  .rulebar select {
    width: 100px;
    flex: none;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 8px;
    border: 1px solid var(--border);
    border-radius: 11px;
    background: var(--surface);
    color: var(--text-dim);
    font-size: 11.5px;
    cursor: pointer;
  }
  .chip.on {
    border-color: var(--accent-line);
    background: var(--accent-dim);
    color: var(--text);
  }
  .facts {
    margin: 0;
    padding-left: 16px;
    color: var(--text-dim);
    font-size: 11.5px;
    line-height: 1.6;
  }
  .facts li + li {
    margin-top: 5px;
  }

  @media (max-width: 1100px) {
    .cols {
      grid-template-columns: minmax(0, 1fr);
      overflow-y: auto;
    }
    .left,
    .right {
      overflow: visible;
    }
  }
  @media (max-width: 760px) {
    .two {
      grid-template-columns: 1fr;
    }
    .rulebar {
      flex-wrap: wrap;
    }
  }
</style>
