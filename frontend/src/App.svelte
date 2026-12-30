<script lang="ts">
  import { onMount } from 'svelte';
  import { store } from './lib/store.svelte';
  import Setup from './components/Setup.svelte';
  import Login from './components/Login.svelte';
  import MfaGate from './components/MfaGate.svelte';
  import Shell from './components/Shell.svelte';
  import Toasts from './components/Toasts.svelte';

  onMount(() => {
    // Apply the stored theme to the live store (index.html already set the
    // attribute pre-paint; this keeps both in sync).
    store.setTheme(store.theme);
    void store.boot();
    return () => store.disconnect();
  });
</script>

<Toasts />

{#if store.booting}
  <div class="boot">
    <div class="mark">R</div>
    <div class="row" style="gap:7px">
      <div class="spinner"></div>
      <span class="muted">Connecting to the workbench…</span>
    </div>
  </div>
{:else if store.setupRequired}
  <Setup />
{:else if store.mfaPending}
  <MfaGate />
{:else if !store.me}
  <Login />
{:else}
  <Shell />
{/if}

<style>
  .boot {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--s4);
    height: 100%;
  }
  .mark {
    display: grid;
    place-items: center;
    width: 38px;
    height: 38px;
    border-radius: 9px;
    background: var(--accent);
    color: var(--accent-ink);
    font-size: 19px;
    font-weight: 700;
  }
</style>
