import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// The Go server (a copy of deploy/dev/config.yaml) serves /api and /auth.
const backend = process.env.OLYMPOS_BACKEND ?? 'http://127.0.0.1:18080';

// The footer of the login page shows the version the server was built with. The release build
// (scripts/package.sh, deploy/docker/server.Dockerfile) passes OLYMPOS_VERSION as the same v-prefixed
// value it links into the server (v0.7.0). Any other build is not a release: it says "dev".
const version = process.env.OLYMPOS_VERSION || 'dev';

export default defineConfig({
  plugins: [react()],
  define: { __APP_VERSION__: JSON.stringify(version) },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': { target: backend },
      '/auth': { target: backend },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    // The server's CSP only allows same-origin fonts/scripts: never inline assets.
    assetsInlineLimit: 0,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    css: false,
    // page tests render the whole SPA against the mock API (with its artificial delays)
    testTimeout: 20_000,
  },
});
