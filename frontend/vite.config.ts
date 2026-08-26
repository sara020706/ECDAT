import { fileURLToPath, URL } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  resolve: {
    // Must mirror the "paths" mapping in tsconfig.json. TypeScript resolves the
    // alias for type-checking; Vite/Rollup need it declared separately for the
    // actual bundle, so the two configs have to be kept in step.
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    // Proxy so dev and container builds share one origin, keeping CORS behaviour
    // identical between development and deployment.
    proxy: {
      '/api': {
        target: process.env.VITE_PROXY_TARGET ?? 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
});
