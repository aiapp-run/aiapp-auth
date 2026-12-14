import path from 'node:path';
import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-pool-workers';
import { defineConfig } from 'vitest/config';

export default defineConfig(async () => {
  const migrations = await readD1Migrations(path.resolve(import.meta.dirname, '../../drizzle'));
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: './wrangler.jsonc' },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations as never,
            BETTER_AUTH_SECRET: 'domon-test-secret-0123456789abcdef0123456789abcdef',
            PUBLIC_BASE_URL: 'https://domon.test',
            APP_SSO_ENABLED: '1',
            STORE_OAUTH_CLIENT_SOURCES: 'domon-store',
            STORE_OAUTH_CALLBACKS: 'https://store.domon.test/auth/callback,https://domon.test/auth/callback',
            DSH_OAUTH_CLIENT_SOURCES: 'domon-dsh',
            DSH_OAUTH_CALLBACKS: 'https://dsh.domon.test/auth/callback',
            GITCELL_OAUTH_CLIENT_SOURCES: 'domon-git',
            GITCELL_OAUTH_CALLBACKS: 'https://git.domon.test/user/oauth2/domon-git/callback',
            COMFYUI_OAUTH_CLIENT_SOURCES: 'domon-comfy',
            COMFYUI_OAUTH_CALLBACKS: 'https://comfyui.domon.test/auth/callback',
          },
        },
      }),
    ],
    test: {
      setupFiles: ['./test/apply-migrations.ts'],
      include: ['test/**/*.test.ts'],
      maxWorkers: 1,
      fileParallelism: false,
    },
  };
});
