<script lang="ts">
  import { store } from '../lib/store.svelte';
  import { MODULES, GROUP_LABELS, type ModuleDef } from '../lib/modules';

  interface Command {
    id: string;
    label: string;
    detail: string;
    group: string;
    run: () => void;
    disabled?: boolean;
  }

  let query = $state('');
  let cursor = $state(0);
  let inputEl = $state<HTMLInputElement | null>(null);

  const moduleCommands = $derived<Command[]>(
    MODULES.filter((m: ModuleDef) => !m.adminOnly || store.isAdmin).map((m) => ({
      id: `go:${m.id}`,
      label: m.label,
      detail: m.hint,
      group: GROUP_LABELS[m.group],
      disabled: m.needsProject && store.activeProjectId === null,
      run: () => store.go(m.id),
    })),
  );

  const projectCommands = $derived<Command[]>(
    store.projects.map((p) => ({
      id: `project:${p.id}`,
      label: `${p.key} — ${p.name}`,
      detail: p.authorization.valid
        ? `Authorized · ${p.findings} finding(s)`
        : 'No valid authorization record — managed operations fail closed',
      group: 'Switch project',
      run: () => {
        store.selectProject(p.id);
        store.paletteOpen = false;
      },
    })),
  );

  const actionCommands = $derived<Command[]>([
    {
      id: 'theme',
      label: store.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme',
      detail: 'Appearance preference, stored in this browser',
      group: 'Actions',
      run: () => {
        store.toggleTheme();
        store.paletteOpen = false;
      },
    },
    {
      id: 'rail',
      label: store.railCollapsed ? 'Expand navigation rail' : 'Collapse navigation rail',
      detail: 'Shortcut: [',
      group: 'Actions',
      run: () => {
        store.toggleRail();
        store.paletteOpen = false;
      },
    },
    {
      id: 'signout',
      label: 'Sign out',
      detail: 'Ends this session on the server',
      group: 'Actions',
      run: () => {
        store.paletteOpen = false;
        void store.signOut();
      },
    },
  ]);

  const all = $derived([...moduleCommands, ...projectCommands, ...actionCommands]);

  const matches = $derived.by(() => {
    const q = query.trim().toLowerCase();
    if (!q) return all.slice(0, 12);
    const scored = all
      .map((c) => {
        const label = c.label.toLowerCase();
        // Prefix matches rank above substring matches so typing "find" lands on
        // Findings rather than on something that merely mentions it.
        let score = -1;
        if (label.startsWith(q)) score = 0;
        else if (label.includes(q)) score = 1;
        else if (c.detail.toLowerCase().includes(q)) score = 2;
        return { c, score };
      })
      .filter((x) => x.score >= 0)
      .sort((a, b) => a.score - b.score);
    return scored.map((x) => x.c).slice(0, 14);
  });

  // Keep the cursor inside the current result set as the query narrows it.
  $effect(() => {
    if (cursor >= matches.length) cursor = Math.max(0, matches.length - 1);
  });

  $effect(() => {
    inputEl?.focus();
  });

  function onKey(e: KeyboardEvent) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      cursor = Math.min(cursor + 1, matches.length - 1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      cursor = Math.max(cursor - 1, 0);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const hit = matches[cursor];
      if (hit && !hit.disabled) hit.run();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      store.paletteOpen = false;
    }
  }
</script>

<!-- svelte-ignore a11y_click_events_have_key_events -->
<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="scrim" onclick={() => (store.paletteOpen = false)}></div>

<div class="palette" role="dialog" aria-modal="true" aria-label="Command palette">
  <input
    bind:this={inputEl}
    bind:value={query}
    onkeydown={onKey}
    type="text"
    placeholder="Jump to a module, switch project, run an action…"
    spellcheck="false"
    autocomplete="off"
  />

  <div class="results">
    {#if !matches.length}
      <div class="none">Nothing matches “{query}”.</div>
    {/if}
    {#each matches as c, i (c.id)}
      {@const newGroup = i === 0 || matches[i - 1]?.group !== c.group}
      {#if newGroup}
        <div class="group">{c.group}</div>
      {/if}
      <button
        class="hit"
        class:on={i === cursor}
        class:off={c.disabled}
        onmouseenter={() => (cursor = i)}
        onclick={() => !c.disabled && c.run()}
        disabled={c.disabled}
      >
        <span class="label truncate">{c.label}</span>
        <span class="detail truncate">{c.detail}</span>
      </button>
    {/each}
  </div>

  <div class="foot">
    <span><kbd>↑</kbd><kbd>↓</kbd> move</span>
    <span><kbd>↵</kbd> open</span>
    <span><kbd>esc</kbd> close</span>
  </div>
</div>

<style>
  .scrim {
    position: fixed;
    inset: 0;
    z-index: 150;
    background: rgba(0, 0, 0, 0.45);
  }
  .palette {
    position: fixed;
    top: 14vh;
    left: 50%;
    transform: translateX(-50%);
    z-index: 160;
    display: flex;
    flex-direction: column;
    width: min(560px, calc(100vw - 2 * var(--s4)));
    max-height: 62vh;
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    background: var(--panel);
    box-shadow: var(--shadow-pop);
    overflow: hidden;
  }
  .palette > input {
    height: 38px;
    border: none;
    border-bottom: 1px solid var(--border);
    border-radius: 0;
    background: var(--panel);
    padding: 0 var(--s4);
    font-size: 13px;
  }
  .palette > input:focus-visible {
    box-shadow: none;
    border-color: var(--border);
  }
  .results {
    flex: 1 1 auto;
    min-height: 0;
    overflow-y: auto;
    padding: 4px;
  }
  .group {
    padding: var(--s2) var(--s3) 3px;
    color: var(--text-muted);
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0.07em;
    text-transform: uppercase;
  }
  .hit {
    display: flex;
    align-items: baseline;
    gap: var(--s3);
    width: 100%;
    padding: 5px var(--s3);
    border-radius: var(--radius-sm);
    text-align: left;
  }
  .hit .label {
    flex: none;
    max-width: 48%;
    color: var(--text);
    font-size: 12.5px;
  }
  .hit .detail {
    flex: 1 1 auto;
    min-width: 0;
    color: var(--text-muted);
    font-size: 11px;
  }
  .hit.on {
    background: var(--accent-dim);
    box-shadow: inset 2px 0 0 var(--accent);
  }
  .hit.off {
    opacity: 0.4;
    cursor: not-allowed;
  }
  .none {
    padding: var(--s4);
    color: var(--text-muted);
    font-size: 12px;
    text-align: center;
  }
  .foot {
    display: flex;
    gap: var(--s4);
    padding: 5px var(--s4);
    border-top: 1px solid var(--border);
    background: var(--surface);
    color: var(--text-muted);
    font-size: 10.5px;
  }
  .foot kbd {
    margin-right: 2px;
  }
</style>
