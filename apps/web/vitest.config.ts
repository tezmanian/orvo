import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  // tsconfig uses jsx "preserve" for Next; tests render components on the server.
  esbuild: { jsx: 'automatic' },
});
