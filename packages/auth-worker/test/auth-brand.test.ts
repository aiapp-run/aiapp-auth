import { env } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import worker from '../src/index';

const ctx = {
  waitUntil() {},
  passThroughOnException() {},
} as unknown as ExecutionContext;

describe('GET /api/auth/brand white-label configuration', () => {
  it('returns brand-neutral defaults when AUTH_BRAND_* vars are unset', async () => {
    const res = await worker.fetch(
      new Request('https://auth.example/api/auth/brand', { headers: { Accept: 'application/json' } }),
      env,
      ctx,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('public, max-age=300');
    const body = (await res.json()) as { name: string; subtitle: string; accentColor: string };
    expect(body).toEqual({
      name: 'AI App Auth',
      subtitle: 'Open AI App Identity & OAuth2',
      accentColor: '#2563eb',
    });
  });

  it('applies custom AUTH_BRAND_* white-label overrides and rejects invalid accent hex', async () => {
    const customEnv = {
      ...env,
      AUTH_BRAND_NAME: 'Domon AI',
      AUTH_BRAND_SUBTITLE: 'Domon Identity & OAuth2',
      AUTH_BRAND_ACCENT: '#243B5A',
    };
    const res = await worker.fetch(
      new Request('https://auth.domon.ai/api/auth/brand', { headers: { Accept: 'application/json' } }),
      customEnv,
      ctx,
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      name: 'Domon AI',
      subtitle: 'Domon Identity & OAuth2',
      accentColor: '#243B5A',
    });

    const invalidAccentEnv = {
      ...env,
      AUTH_BRAND_NAME: 'Custom Host',
      AUTH_BRAND_ACCENT: 'javascript:alert(1)',
    };
    const fallbackRes = await worker.fetch(
      new Request('https://auth.example/api/auth/brand', { headers: { Accept: 'application/json' } }),
      invalidAccentEnv,
      ctx,
    );
    expect(fallbackRes.status).toBe(200);
    expect(await fallbackRes.json()).toEqual({
      name: 'Custom Host',
      subtitle: 'Open AI App Identity & OAuth2',
      accentColor: '#2563eb',
    });
  });

  it('rejects POST with 405 Method Not Allowed', async () => {
    const res = await worker.fetch(
      new Request('https://auth.example/api/auth/brand', {
        method: 'POST',
        headers: { Accept: 'application/json' },
      }),
      env,
      ctx,
    );
    expect(res.status).toBe(405);
  });
});
