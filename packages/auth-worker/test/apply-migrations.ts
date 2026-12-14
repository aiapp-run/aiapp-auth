import { applyD1Migrations, env } from 'cloudflare:test';
import { beforeAll } from 'vitest';

beforeAll(async () => {
  const migrations = env.TEST_MIGRATIONS;
  if (migrations === undefined) {
    throw new Error('TEST_MIGRATIONS binding missing — check vitest.config.ts');
  }
  await applyD1Migrations(env.DATABASE, migrations);
});
