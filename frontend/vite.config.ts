import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// The build output is embedded into the Rust binary by rust-embed, so the only
// consumer of dist/ is the compiler. Hashed filenames under assets/ let the
// backend cache them immutably while index.html stays uncached.
export default defineConfig({
  plugins: [svelte()],
  build: {
    target: 'es2022',
    outDir: 'dist',
    emptyOutDir: true,
    assetsDir: 'assets',
    // Source maps would roughly double the embedded payload and ship our
    // source into a security tool's own binary. Off deliberately.
    sourcemap: false,
    chunkSizeWarningLimit: 700,
    rollupOptions: {
      output: {
        // CodeMirror is the heaviest dependency and is only needed by the
        // editors, so it is split out and loaded on demand.
        manualChunks(id) {
          if (id.includes('node_modules/@codemirror') || id.includes('node_modules/@lezer')) {
            return 'editor';
          }
          return undefined;
        },
      },
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    // During development the API and WebSocket are proxied to the Rust backend
    // so the browser sees one origin and cookies behave as they do in production.
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8765',
        changeOrigin: false,
        ws: true,
      },
      '/healthz': 'http://127.0.0.1:8765',
    },
  },
});
