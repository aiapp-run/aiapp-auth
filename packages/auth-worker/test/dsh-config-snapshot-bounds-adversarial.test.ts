import { SELF } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';

function extractCookieHeader(setCookies: string[]): string {
  return setCookies
    .map((c) => c.split(';')[0]?.trim())
    .filter(Boolean)
    .join('; ');
}

describe('DSH config-snapshot Content-Length bounds adversarial', () => {
  let cookie = '';

  beforeAll(async () => {
    const email = `snap-bounds-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const res = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: 'snap-bounds' }),
    });
    expect(res.status).toBe(200);
    cookie = extractCookieHeader(res.headers.getSetCookie());
  });

  it('rejects oversized Content-Length on PUT /api/dsh/config-snapshot/:key with 413', async () => {
    const res = await SELF.fetch('https://domon.test/api/dsh/config-snapshot/bounds-key', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': '999999999',
        Origin: 'https://domon.test',
        Cookie: cookie,
      },
      body: JSON.stringify({ value: { ok: true } }),
    });
    expect(res.status).toBe(413);
    const body = await res.json();
    expect(body).toBeTruthy();
  });
});
