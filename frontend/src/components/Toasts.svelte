<script lang="ts">
  import { store } from '../lib/store.svelte';
</script>

{#if store.toasts.length}
  <div class="stack" role="status" aria-live="polite">
    {#each store.toasts as t (t.id)}
      <div class="toast {t.kind}">
        <span class="msg">{t.message}</span>
        <button class="x" onclick={() => store.dismiss(t.id)} aria-label="Dismiss">×</button>
      </div>
    {/each}
  </div>
{/if}

<style>
  .stack {
    position: fixed;
    right: var(--s4);
    bottom: calc(var(--statusbar-h) + var(--s4));
    z-index: 200;
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-width: 420px;
  }
  .toast {
    display: flex;
    align-items: flex-start;
    gap: var(--s2);
    padding: 7px 8px 7px 10px;
    border: 1px solid var(--border);
    border-left: 2px solid var(--text-muted);
    border-radius: var(--radius);
    background: var(--elevated);
    box-shadow: var(--shadow-pop);
    font-size: 12px;
    line-height: 1.45;
  }
  .toast.ok { border-left-color: var(--ok); }
  .toast.warn { border-left-color: var(--high); }
  .toast.error { border-left-color: var(--critical); }
  .msg { flex: 1 1 auto; }
  .x {
    flex: none;
    width: 16px;
    height: 16px;
    border-radius: var(--radius-sm);
    color: var(--text-muted);
    font-size: 15px;
    line-height: 14px;
  }
  .x:hover { background: var(--surface); color: var(--text); }
</style>
