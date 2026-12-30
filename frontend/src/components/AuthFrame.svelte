<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    title: string;
    subtitle?: string;
    children: Snippet;
    footer?: Snippet;
  }
  const { title, subtitle = '', children, footer }: Props = $props();
</script>

<!--
  Shared chrome for the unauthenticated screens. Kept deliberately plain: a
  sign-in page is not the place for decoration, and anything shown here is
  visible before authentication.
-->
<div class="wrap">
  <div class="card">
    <div class="brand">
      <div class="mark">R</div>
      <div class="col" style="gap:1px">
        <div class="name">RudraX</div>
        <div class="kind">Security Workbench</div>
      </div>
    </div>

    <h1>{title}</h1>
    {#if subtitle}<p class="sub">{subtitle}</p>{/if}

    {@render children()}
  </div>

  {#if footer}
    <div class="below">{@render footer()}</div>
  {/if}
</div>

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--s3);
    height: 100%;
    padding: var(--s4);
    overflow: auto;
  }
  .card {
    width: 100%;
    max-width: 370px;
    padding: var(--s5);
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--panel);
  }
  .brand {
    display: flex;
    align-items: center;
    gap: var(--s2);
    margin-bottom: var(--s5);
  }
  .mark {
    display: grid;
    place-items: center;
    width: 28px;
    height: 28px;
    border-radius: 7px;
    background: var(--accent);
    color: var(--accent-ink);
    font-size: 15px;
    font-weight: 700;
  }
  .name {
    font-size: 13px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .kind {
    color: var(--text-muted);
    font-size: 10.5px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }
  h1 {
    margin-bottom: 4px;
    font-size: 16px;
  }
  .sub {
    margin-bottom: var(--s4);
    color: var(--text-dim);
    font-size: 12px;
    line-height: 1.5;
  }
  .below {
    width: 100%;
    max-width: 370px;
    color: var(--text-muted);
    font-size: 11px;
    line-height: 1.5;
  }
</style>
