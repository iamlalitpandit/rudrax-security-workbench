import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';

export default {
  preprocess: vitePreprocess(),
  compilerOptions: {
    // Svelte 5 runes mode. Explicit so a stale dependency cannot silently
    // fall back to the legacy reactivity model.
    runes: true,
  },
};
