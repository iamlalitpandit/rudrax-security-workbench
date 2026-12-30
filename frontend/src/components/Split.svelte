<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    /** Persisted under this key so a layout survives a reload. */
    id: string;
    a: Snippet;
    b: Snippet;
    /** Initial size of pane A, in pixels. */
    initial?: number;
    min?: number;
    max?: number;
    direction?: 'horizontal' | 'vertical';
  }
  const {
    id,
    a,
    b,
    initial = 300,
    min = 180,
    max = 760,
    direction = 'horizontal',
  }: Props = $props();

  const key = `rudrax.split.${id}`;

  function restore(): number {
    try {
      const v = Number(localStorage.getItem(key));
      if (Number.isFinite(v) && v >= min && v <= max) return v;
    } catch {
      /* private mode */
    }
    return initial;
  }

  let size = $state(restore());
  let dragging = $state(false);
  let container = $state<HTMLDivElement | null>(null);

  function clamp(v: number): number {
    return Math.min(max, Math.max(min, v));
  }

  function persist() {
    try {
      localStorage.setItem(key, String(Math.round(size)));
    } catch {
      /* private mode */
    }
  }

  function onPointerDown(e: PointerEvent) {
    dragging = true;
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    e.preventDefault();
  }

  function onPointerMove(e: PointerEvent) {
    if (!dragging || !container) return;
    const rect = container.getBoundingClientRect();
    size = clamp(direction === 'horizontal' ? e.clientX - rect.left : e.clientY - rect.top);
  }

  function onPointerUp(e: PointerEvent) {
    if (!dragging) return;
    dragging = false;
    (e.currentTarget as HTMLElement).releasePointerCapture(e.pointerId);
    persist();
  }

  // Keyboard resizing: a split that only responds to a mouse is unusable for
  // anyone navigating by keyboard.
  function onKeyDown(e: KeyboardEvent) {
    const step = e.shiftKey ? 48 : 12;
    const back = direction === 'horizontal' ? 'ArrowLeft' : 'ArrowUp';
    const fwd = direction === 'horizontal' ? 'ArrowRight' : 'ArrowDown';
    if (e.key === back) {
      size = clamp(size - step);
    } else if (e.key === fwd) {
      size = clamp(size + step);
    } else if (e.key === 'Home') {
      size = clamp(initial);
    } else {
      return;
    }
    e.preventDefault();
    persist();
  }
</script>

<div
  class="split {direction}"
  class:dragging
  bind:this={container}
  style={direction === 'horizontal' ? `--a:${size}px` : `--a:${size}px`}
>
  <div class="pane a">{@render a()}</div>

  <div
    class="handle"
    role="separator"
    tabindex="0"
    aria-orientation={direction === 'horizontal' ? 'vertical' : 'horizontal'}
    aria-valuenow={Math.round(size)}
    aria-valuemin={min}
    aria-valuemax={max}
    aria-label="Resize panes"
    onpointerdown={onPointerDown}
    onpointermove={onPointerMove}
    onpointerup={onPointerUp}
    onpointercancel={onPointerUp}
    onkeydown={onKeyDown}
    ondblclick={() => {
      size = clamp(initial);
      persist();
    }}
  ></div>

  <div class="pane b">{@render b()}</div>
</div>

<style>
  .split {
    display: grid;
    min-width: 0;
    min-height: 0;
    height: 100%;
  }
  .split.horizontal {
    grid-template-columns: var(--a) 5px 1fr;
  }
  .split.vertical {
    grid-template-rows: var(--a) 5px 1fr;
  }
  .pane {
    min-width: 0;
    min-height: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }
  .handle {
    position: relative;
    background: transparent;
    touch-action: none;
  }
  .split.horizontal .handle {
    cursor: col-resize;
  }
  .split.vertical .handle {
    cursor: row-resize;
  }
  /* The hit area is wider than the visible line so it is easy to grab. */
  .handle::after {
    content: '';
    position: absolute;
    background: var(--border);
    transition: background 90ms;
  }
  .split.horizontal .handle::after {
    inset: 0 2px;
  }
  .split.vertical .handle::after {
    inset: 2px 0;
  }
  .handle:hover::after,
  .handle:focus-visible::after,
  .dragging .handle::after {
    background: var(--accent-line);
  }
  .handle:focus-visible {
    box-shadow: none;
  }
  /* While dragging, stop panes from swallowing the pointer. */
  .dragging .pane {
    pointer-events: none;
    user-select: none;
  }

  @media (max-width: 760px) {
    /* Side-by-side panes stop making sense on a narrow screen. */
    .split.horizontal {
      grid-template-columns: 1fr;
      grid-template-rows: minmax(140px, 38%) 5px 1fr;
    }
    .split.horizontal .handle {
      cursor: row-resize;
    }
    .split.horizontal .handle::after {
      inset: 2px 0;
    }
  }
</style>
