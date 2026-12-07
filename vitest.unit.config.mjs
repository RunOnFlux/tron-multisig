// Offline unit tests of the deployment tooling's pure logic (no java-tron node): `yarn test:unit`.
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: { include: ['test-unit/**/*.test.mjs'] },
});
