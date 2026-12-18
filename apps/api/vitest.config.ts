import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

// SWC is needed so that decorator metadata (used by NestJS dependency injection)
// is emitted in tests, see https://docs.nestjs.com/recipes/swc#vitest
export default defineConfig({
  test: {
    root: './',
    include: ['src/**/*.test.ts'],
  },
  plugins: [
    swc.vite({
      module: { type: 'es6' },
      jsc: {
        parser: { syntax: 'typescript', decorators: true },
        transform: { legacyDecorator: true, decoratorMetadata: true },
      },
    }),
  ],
});
