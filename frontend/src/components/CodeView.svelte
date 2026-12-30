<script lang="ts">
  import { onMount } from 'svelte';

  interface Props {
    value: string;
    language?: 'json' | 'xml' | 'text';
    editable?: boolean;
    placeholder?: string;
    onChange?: (v: string) => void;
    minHeight?: string;
  }
  const {
    value,
    language = 'text',
    editable = false,
    placeholder = '',
    onChange,
    minHeight = '120px',
  }: Props = $props();

  let host = $state<HTMLDivElement | null>(null);
  // CodeMirror is ~250 KB, so it is imported on demand the first time an editor
  // actually mounts rather than in the main bundle.
  let view: { destroy: () => void; state: unknown; dispatch: (tr: unknown) => void } | null = null;
  let failed = $state(false);

  onMount(() => {
    let cancelled = false;

    void (async () => {
      try {
        const [{ EditorView, keymap, lineNumbers, highlightActiveLine }, { EditorState }, { defaultKeymap, history, historyKeymap }, { json }, { xml }, { syntaxHighlighting, defaultHighlightStyle, foldGutter, bracketMatching }] =
          await Promise.all([
            import('@codemirror/view'),
            import('@codemirror/state'),
            import('@codemirror/commands'),
            import('@codemirror/lang-json'),
            import('@codemirror/lang-xml'),
            import('@codemirror/language'),
          ]);

        if (cancelled || !host) return;

        const langExt = language === 'json' ? [json()] : language === 'xml' ? [xml()] : [];

        // Theme is driven by the same CSS variables as the rest of the app, so
        // switching to the light theme needs no editor-specific handling.
        const theme = EditorView.theme({
          '&': { backgroundColor: 'transparent', color: 'var(--text)' },
          '.cm-content': { caretColor: 'var(--accent)', fontFamily: 'var(--font-mono)' },
          '.cm-gutters': {
            backgroundColor: 'var(--surface)',
            color: 'var(--text-muted)',
            border: 'none',
            borderRight: '1px solid var(--border)',
          },
          '.cm-activeLine': { backgroundColor: 'color-mix(in srgb, var(--elevated) 60%, transparent)' },
          '.cm-activeLineGutter': { backgroundColor: 'transparent', color: 'var(--text-dim)' },
          '.cm-selectionBackground, ::selection': { backgroundColor: 'var(--accent-dim) !important' },
          '.cm-cursor': { borderLeftColor: 'var(--accent)' },
        });

        const state = EditorState.create({
          doc: value,
          extensions: [
            lineNumbers(),
            foldGutter(),
            bracketMatching(),
            highlightActiveLine(),
            history(),
            keymap.of([...defaultKeymap, ...historyKeymap]),
            syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
            ...langExt,
            theme,
            EditorView.lineWrapping,
            EditorState.readOnly.of(!editable),
            EditorView.editable.of(editable),
            EditorView.updateListener.of((u) => {
              if (u.docChanged && onChange) onChange(u.state.doc.toString());
            }),
          ],
        });

        view = new EditorView({ state, parent: host }) as unknown as typeof view;
      } catch {
        // A failed chunk load must not blank the pane; fall back to plain text.
        failed = true;
      }
    })();

    return () => {
      cancelled = true;
      view?.destroy();
      view = null;
    };
  });
</script>

{#if failed}
  <pre class="fallback mono" style={`min-height:${minHeight}`}>{value || placeholder}</pre>
{:else}
  <div class="host" bind:this={host} style={`min-height:${minHeight}`}></div>
{/if}

<style>
  .host {
    height: 100%;
    overflow: auto;
  }
  .fallback {
    margin: 0;
    padding: var(--s3);
    color: var(--text-dim);
    white-space: pre-wrap;
    word-break: break-word;
    overflow: auto;
  }
</style>
