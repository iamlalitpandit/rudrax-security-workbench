<script lang="ts">
  import { store } from '../lib/store.svelte';
  import { moduleById } from '../lib/modules';
  import { daysUntil } from '../lib/format';

  const current = $derived(moduleById(store.module));
  const project = $derived(store.activeProject);
  const expiry = $derived(daysUntil(project?.authorization.valid_until));

  let menuOpen = $state(false);

  function pick(e: Event) {
    const id = Number((e.currentTarget as HTMLSelectElement).value);
    if (Number.isFinite(id)) store.selectProject(id);
  }
</script>

<header class="top">
  <button
    class="btn ghost sm icon"
    onclick={() => store.toggleRail()}
    title="Collapse navigation ([)"
    aria-label="Toggle navigation"
  >
    <span class="bars" aria-hidden="true"></span>
  </button>

  <div class="brand">
    <div class="mark">R</div>
    <span class="name">RudraX</span>
  </div>

  <div class="sep" aria-hidden="true"></div>

  <!-- Project selector: the single most consequential control in the app,
       because every scoped operation reads from it. -->
  <label class="picker">
    <span class="sr">Active project</span>
    <select onchange={pick} value={store.activeProjectId ?? ''} disabled={!store.projects.length}>
      {#if !store.projects.length}
        <option value="">No projects yet</option>
      {/if}
      {#each store.projects as p (p.id)}
        <option value={p.id}>{p.key} — {p.name}</option>
      {/each}
    </select>
  </label>

  {#if project}
    {#if !project.authorization.present}
      <span class="badge critical" title="No authorization record: every managed operation fails closed">
        Unauthorized
      </span>
    {:else if !project.authorization.valid}
      <span class="badge critical" title="The authorization record is outside its validity window">
        Authorization expired
      </span>
    {:else if expiry !== null && expiry <= 7}
      <span class="badge high" title="Authorization validity ends soon">
        Expires in {expiry}d
      </span>
    {:else}
      <span class="badge ok" title={`Authorized: ${project.authorization.reference}`}>
        Authorized
      </span>
    {/if}
  {/if}

  <div class="spacer"></div>

  <div class="where truncate" title={current?.hint}>{current?.label}</div>

  <button class="btn ghost sm" onclick={() => (store.paletteOpen = true)} title="Command palette">
    Search <kbd>⌘K</kbd>
  </button>

  <button
    class="btn ghost sm icon"
    onclick={() => store.toggleTheme()}
    title={store.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
    aria-label="Toggle theme"
  >
    {store.theme === 'dark' ? '◐' : '◑'}
  </button>

  <div class="user">
    <button class="btn ghost sm" onclick={() => (menuOpen = !menuOpen)}>
      <span class="avatar">{store.me?.username.slice(0, 1).toUpperCase()}</span>
      <span class="uname truncate">{store.me?.username}</span>
      <span class="badge role">{store.me?.role}</span>
    </button>

    {#if menuOpen}
      <!-- svelte-ignore a11y_click_events_have_key_events -->
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div class="backdrop" onclick={() => (menuOpen = false)}></div>
      <div class="menu">
        <div class="menu-head">
          <div class="strong">{store.me?.display_name || store.me?.username}</div>
          <div class="muted mono" style="font-size:11px">{store.me?.email || 'no email on file'}</div>
        </div>
        {#if !store.me?.totp_enabled}
          <div class="notice warn" style="margin:var(--s2)">
            MFA is not enrolled on this account.
          </div>
        {/if}
        <button
          class="menu-item"
          onclick={() => {
            menuOpen = false;
            store.go('settings');
          }}
        >
          Account &amp; security
        </button>
        <button
          class="menu-item danger"
          onclick={() => {
            menuOpen = false;
            void store.signOut();
          }}
        >
          Sign out
        </button>
      </div>
    {/if}
  </div>
</header>

<style>
  .top {
    grid-area: top;
    display: flex;
    align-items: center;
    gap: var(--s2);
    padding: 0 var(--s2) 0 6px;
    background: var(--surface);
    min-width: 0;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 6px;
    padding-left: 2px;
  }
  .mark {
    display: grid;
    place-items: center;
    width: 20px;
    height: 20px;
    border-radius: 5px;
    background: var(--accent);
    color: var(--accent-ink);
    font-size: 12px;
    font-weight: 700;
  }
  .name {
    font-size: 12.5px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .sep {
    width: 1px;
    height: 18px;
    background: var(--border);
  }
  .picker select {
    width: clamp(160px, 24vw, 280px);
    height: 24px;
    background: var(--panel);
    font-size: 12px;
  }
  .sr {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
  }
  .where {
    max-width: 180px;
    color: var(--text-muted);
    font-size: 11px;
    letter-spacing: 0.03em;
    text-transform: uppercase;
  }
  .icon {
    width: 26px;
    justify-content: center;
    padding: 0;
    font-size: 13px;
  }
  .bars {
    width: 12px;
    height: 9px;
    border-top: 1.5px solid currentColor;
    border-bottom: 1.5px solid currentColor;
    position: relative;
  }
  .bars::after {
    content: '';
    position: absolute;
    inset: 50% 0 auto 0;
    border-top: 1.5px solid currentColor;
  }
  .avatar {
    display: grid;
    place-items: center;
    width: 17px;
    height: 17px;
    border-radius: 4px;
    background: var(--elevated);
    border: 1px solid var(--border);
    font-size: 10px;
    font-weight: 700;
  }
  .uname {
    max-width: 110px;
  }
  .badge.role {
    background: transparent;
    border: 1px solid var(--border);
    color: var(--text-muted);
  }
  .user {
    position: relative;
  }
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 90;
  }
  .menu {
    position: absolute;
    top: calc(100% + 5px);
    right: 0;
    z-index: 100;
    width: 230px;
    padding: 3px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--elevated);
    box-shadow: var(--shadow-pop);
  }
  .menu-head {
    padding: var(--s2) var(--s3) var(--s2);
    border-bottom: 1px solid var(--border);
    margin-bottom: 3px;
  }
  .menu-head .strong {
    font-weight: 600;
  }
  .menu-item {
    display: block;
    width: 100%;
    padding: 5px var(--s3);
    border-radius: var(--radius-sm);
    color: var(--text-dim);
    font-size: 12px;
    text-align: left;
  }
  .menu-item:hover {
    background: var(--surface);
    color: var(--text);
  }
  .menu-item.danger:hover {
    background: var(--critical-bg);
    color: var(--critical);
  }

  @media (max-width: 760px) {
    .where,
    .name {
      display: none;
    }
    .uname {
      max-width: 64px;
    }
  }
</style>
