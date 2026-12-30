<script lang="ts">
  import { store } from '../lib/store.svelte';
  import { MODULES, GROUP_LABELS, type ModuleDef } from '../lib/modules';

  const visible = $derived(MODULES.filter((m) => !m.adminOnly || store.isAdmin));
  const groups = $derived(
    (['workspace', 'tools', 'results', 'system'] as const).map((g) => ({
      id: g,
      label: GROUP_LABELS[g],
      items: visible.filter((m) => m.group === g),
    })),
  );

  function disabled(m: ModuleDef): boolean {
    return m.needsProject && store.activeProjectId === null;
  }
</script>

<nav class="rail" aria-label="Modules">
  {#each groups as group (group.id)}
    <div class="group">
      {#if !store.railCollapsed}
        <div class="group-label">{group.label}</div>
      {:else}
        <div class="group-divider" aria-hidden="true"></div>
      {/if}

      {#each group.items as m (m.id)}
        <button
          class="item"
          class:active={store.module === m.id}
          class:disabled={disabled(m)}
          onclick={() => store.go(m.id)}
          title={store.railCollapsed ? `${m.label} — ${m.hint}` : m.hint}
          aria-current={store.module === m.id ? 'page' : undefined}
        >
          <span class="glyph" aria-hidden="true">{m.glyph}</span>
          {#if !store.railCollapsed}
            <span class="label truncate">{m.label}</span>
            {#if m.key}<kbd>{m.key}</kbd>{/if}
          {/if}
        </button>
      {/each}
    </div>
  {/each}
</nav>

<style>
  .rail {
    grid-area: rail;
    display: flex;
    flex-direction: column;
    gap: var(--s3);
    padding: var(--s2) 5px;
    background: var(--surface);
    overflow-y: auto;
    overflow-x: hidden;
    border-top: 1px solid var(--border);
  }
  .group {
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .group-label {
    padding: 2px var(--s2) 3px;
    color: var(--text-muted);
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0.07em;
    text-transform: uppercase;
  }
  .group-divider {
    height: 1px;
    margin: 3px 6px 4px;
    background: var(--border);
  }

  .item {
    display: flex;
    align-items: center;
    gap: var(--s2);
    height: 26px;
    padding: 0 6px;
    border-radius: var(--radius-sm);
    color: var(--text-dim);
    font-size: 12px;
    text-align: left;
    white-space: nowrap;
  }
  .item:hover:not(.disabled) {
    background: var(--elevated);
    color: var(--text);
  }
  /* The accent appears on exactly one item: the selected module. */
  .item.active {
    background: var(--accent-dim);
    color: var(--text);
    font-weight: 500;
    box-shadow: inset 2px 0 0 var(--accent);
  }
  .item.disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }
  .glyph {
    display: grid;
    place-items: center;
    width: 18px;
    height: 18px;
    flex: none;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--panel);
    font-family: var(--font-mono);
    font-size: 10px;
    font-weight: 600;
  }
  .item.active .glyph {
    border-color: var(--accent-line);
    color: var(--accent);
  }
  .label {
    flex: 1 1 auto;
    min-width: 0;
  }
  .item kbd {
    opacity: 0;
  }
  .item:hover kbd,
  .item.active kbd {
    opacity: 1;
  }
</style>
