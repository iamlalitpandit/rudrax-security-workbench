<script lang="ts">
  import { onMount } from 'svelte';
  import { store } from '../lib/store.svelte';
  import { MODULES, moduleById } from '../lib/modules';
  import TopBar from './TopBar.svelte';
  import NavRail from './NavRail.svelte';
  import StatusBar from './StatusBar.svelte';
  import CommandPalette from './CommandPalette.svelte';

  import Overview from '../views/Overview.svelte';
  import Projects from '../views/Projects.svelte';
  import Scope from '../views/Scope.svelte';
  import ApiWorkspace from '../views/ApiWorkspace.svelte';
  import History from '../views/History.svelte';
  import Findings from '../views/Findings.svelte';
  import Reports from '../views/Reports.svelte';
  import RunWorkspace from '../views/RunWorkspace.svelte';
  import VendorWorkspace from '../views/VendorWorkspace.svelte';
  import Health from '../views/Health.svelte';
  import Audit from '../views/Audit.svelte';
  import Settings from '../views/Settings.svelte';

  const current = $derived(moduleById(store.module));
  const needsProject = $derived(!!current?.needsProject && store.activeProjectId === null);

  function onKeydown(e: KeyboardEvent) {
    const target = e.target as HTMLElement | null;
    const typing =
      !!target &&
      (target.tagName === 'INPUT' ||
        target.tagName === 'TEXTAREA' ||
        target.tagName === 'SELECT' ||
        target.isContentEditable);

    // The palette must open even while typing, so this is checked first.
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      store.paletteOpen = !store.paletteOpen;
      return;
    }
    if (e.key === 'Escape' && store.paletteOpen) {
      store.paletteOpen = false;
      return;
    }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;

    if (e.key === '?') {
      e.preventDefault();
      store.paletteOpen = true;
      return;
    }
    if (e.key === '[') {
      e.preventDefault();
      store.toggleRail();
      return;
    }

    const hit = MODULES.find((m) => m.key === e.key);
    if (hit && (!hit.adminOnly || store.isAdmin)) {
      e.preventDefault();
      store.go(hit.id);
    }
  }

  onMount(() => {
    // Status is polled slowly as a fallback; live updates arrive over the
    // WebSocket, so this only has to cover a dropped connection.
    const timer = window.setInterval(() => void store.refreshStatus(), 60_000);
    return () => window.clearInterval(timer);
  });
</script>

<svelte:window onkeydown={onKeydown} />

<div class="shell" class:rail-collapsed={store.railCollapsed}>
  <TopBar />
  <NavRail />

  <main class="work">
    {#if needsProject}
      <div class="empty">
        <div class="what">No project selected</div>
        <div class="why">
          {current?.label} works inside an engagement. Create or select a project first — scope and
          authorization are what make any testing operation possible.
        </div>
        <button class="btn primary sm" onclick={() => store.go('projects')}>Go to Projects</button>
      </div>
    {:else if store.module === 'overview'}
      <Overview />
    {:else if store.module === 'projects'}
      <Projects />
    {:else if store.module === 'scope'}
      <Scope />
    {:else if store.module === 'api'}
      <ApiWorkspace />
    {:else if store.module === 'history'}
      <History />
    {:else if store.module === 'findings'}
      <Findings />
    {:else if store.module === 'reports'}
      <Reports />
    {:else if store.module === 'nuclei'}
      <RunWorkspace tool="nuclei" />
    {:else if store.module === 'schemathesis'}
      <RunWorkspace tool="schemathesis" />
    {:else if store.module === 'oast'}
      <RunWorkspace tool="interactsh" />
    {:else if store.module === 'burp'}
      <VendorWorkspace tool="burp" />
    {:else if store.module === 'zap'}
      <VendorWorkspace tool="zap" />
    {:else if store.module === 'caido'}
      <VendorWorkspace tool="caido" />
    {:else if store.module === 'health'}
      <Health />
    {:else if store.module === 'audit'}
      <Audit />
    {:else if store.module === 'settings'}
      <Settings />
    {/if}
  </main>

  <StatusBar />
</div>

{#if store.paletteOpen}
  <CommandPalette />
{/if}

<style>
  /*
   * Fixed chrome, one scrolling work area. The grid keeps the top bar and
   * status bar pinned without position:fixed, so panes can size to the
   * remaining space exactly.
   */
  .shell {
    display: grid;
    grid-template-columns: var(--rail-w) 1fr;
    grid-template-rows: var(--topbar-h) 1fr var(--statusbar-h);
    grid-template-areas:
      'top top'
      'rail work'
      'status status';
    height: 100%;
    transition: grid-template-columns 110ms ease;
  }
  .shell.rail-collapsed {
    grid-template-columns: var(--rail-w-collapsed) 1fr;
  }

  .work {
    grid-area: work;
    min-width: 0;
    min-height: 0;
    overflow: hidden;
    background: var(--bg);
    border-top: 1px solid var(--border);
    border-left: 1px solid var(--border);
  }

  /* Tablets and small laptops: the rail collapses to glyphs permanently. */
  @media (max-width: 860px) {
    .shell,
    .shell.rail-collapsed {
      grid-template-columns: var(--rail-w-collapsed) 1fr;
    }
  }
</style>
