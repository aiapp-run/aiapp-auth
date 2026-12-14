import type { D1Database, KVNamespace } from '@cloudflare/workers-types';

function normalizeTtlSeconds(ttl: number | undefined, minimum: number): number {
  if (typeof ttl !== 'number' || !Number.isFinite(ttl)) {
    return 60;
  }
  const truncated = Math.trunc(ttl);
  return Math.min(Math.max(truncated, minimum), 86_400);
}

export function createAuthSecondaryStorage(kv: KVNamespace, db: D1Database) {
  return {
    get: async (key: string): Promise<string | null> => kv.get(key),
    set: async (key: string, value: string, ttl?: number): Promise<void> => {
      if (ttl !== undefined) {
        await kv.put(key, value, { expirationTtl: normalizeTtlSeconds(ttl, 60) });
        return;
      }
      await kv.put(key, value);
    },
    delete: async (key: string): Promise<void> => {
      await kv.delete(key);
    },
    getAndDelete: async (key: string): Promise<string | null> => {
      const value = await kv.get(key);
      if (value !== null) await kv.delete(key);
      return value;
    },
    increment: async (key: string, ttl?: number): Promise<number> => {
      const now = Date.now();
      const expiresAt = now + normalizeTtlSeconds(ttl, 1) * 1000;
      const row = await db
        .prepare(
          'INSERT INTO auth_rate_limit_counters (key, count, expires_at) VALUES (?1, 1, ?2) ' +
            'ON CONFLICT(key) DO UPDATE SET ' +
            'count = CASE WHEN auth_rate_limit_counters.expires_at <= ?3 THEN 1 ELSE auth_rate_limit_counters.count + 1 END, ' +
            'expires_at = CASE WHEN auth_rate_limit_counters.expires_at <= ?3 THEN ?2 ELSE auth_rate_limit_counters.expires_at END ' +
            'RETURNING count',
        )
        .bind(key, expiresAt, now)
        .first<{ count: number }>();
      const count = row?.count ?? 1;
      if (count === 1) {
        try {
          await db
            .prepare(
              'DELETE FROM auth_rate_limit_counters WHERE rowid IN ' +
                '(SELECT rowid FROM auth_rate_limit_counters WHERE expires_at <= ?1 LIMIT 200)',
            )
            .bind(now)
            .run();
        } catch {
        }
      }
      return count;
    },
  };
}
