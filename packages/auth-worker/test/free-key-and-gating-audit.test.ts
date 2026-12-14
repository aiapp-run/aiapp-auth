import { env, SELF } from 'cloudflare:test';
import { eq } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { getDb } from '../src/db/client';
import { sessions, users } from '../src/db/schema';
import { readRequestCf } from '../src/index';

const ORIGIN = 'https://domon.test';

function constructRequestWithCf(cf: unknown): Request {
  const args: unknown[] = [`${ORIGIN}/health`, { cf }];
  return Reflect.construct(Request, args);
}

function extractCookieHeader(setCookies: string[]): string {
  return setCookies
    .map((header) => header.split(';', 1)[0]?.trim() ?? '')
    .filter(Boolean)
    .join('; ');
}

describe('free-key & gating audit: readRequestCf and dsh-config-snapshot entries', () => {
  it('C-3 boundary: readRequestCf accepts only real Request instances and fails closed on plain objects, prototype-carried cf, and non-objects', () => {
    const plainCarrier = { cf: { colo: 'SJC', country: 'US' } };
    expect(readRequestCf(plainCarrier)).toBeUndefined();

    const protoCarrier = Object.create(
      Object.defineProperty({}, 'cf', {
        get() {
          return { colo: 'SJC', country: 'US' };
        },
        configurable: true,
      }),
    );
    expect(readRequestCf(protoCarrier)).toBeUndefined();

    const pollutedCarrier = Object.defineProperties(
      { colo: 'FRA', country: 'DE' },
      {
        __proto__: { value: { polluted: true }, enumerable: true, configurable: true },
        constructor: { value: 'cf-host', enumerable: true, configurable: true },
      },
    );
    expect(readRequestCf(pollutedCarrier)).toBeUndefined();
    expect('polluted' in Object.prototype).toBe(false);

    expect(readRequestCf({})).toBeUndefined();
    expect(readRequestCf(null)).toBeUndefined();
    expect(readRequestCf('not-a-request')).toBeUndefined();
    expect(readRequestCf(42)).toBeUndefined();
    expect(readRequestCf(undefined)).toBeUndefined();
  });

  it('C-3 (workerd Request.prototype cf getter): readRequestCf reads the prototype-level cf of real Requests exactly as workerd provides it, and rejects arrays and getter-returned non-objects', async () => {
    const realReq = new Request(`${ORIGIN}/health`, {
      cf: { colo: 'SJC', country: 'US', city: 'San Jose', asn: 13335 },
    });
    expect(realReq instanceof Request).toBe(true);
    expect(Object.hasOwn(realReq, 'cf')).toBe(false);
    expect('cf' in realReq).toBe(true);

    const extracted = readRequestCf(realReq);
    expect(extracted).toBeDefined();
    expect(extracted?.colo).toBe('SJC');
    expect(extracted?.country).toBe('US');
    expect(extracted?.city).toBe('San Jose');
    expect(extracted?.asn).toBe(13335);

    const noCfReq = new Request(`${ORIGIN}/health`);
    expect(Object.hasOwn(noCfReq, 'cf')).toBe(false);
    expect(readRequestCf(noCfReq)).toBeUndefined();

    expect(() => constructRequestWithCf(null)).toThrow(TypeError);
    expect(() => constructRequestWithCf('invalid')).toThrow(TypeError);
    expect(() => constructRequestWithCf(42)).toThrow(TypeError);

    const arrayCfReq = constructRequestWithCf([]);
    expect(readRequestCf(arrayCfReq)).toBeUndefined();

    const cfWithProtoAndCtor = Object.defineProperties(
      { colo: 'FRA', country: 'DE' },
      {
        __proto__: { value: { polluted: true }, enumerable: true, configurable: true },
        constructor: { value: 'cf-ctor', enumerable: true, configurable: true },
      },
    );
    const reqWithProtoKeys = new Request(`${ORIGIN}/health`, {
      cf: cfWithProtoAndCtor,
    });
    const extractedProtoKeys = readRequestCf(reqWithProtoKeys);
    expect(extractedProtoKeys?.colo).toBe('FRA');
    expect(extractedProtoKeys?.country).toBe('DE');
    expect('polluted' in Object.prototype).toBe(false);

    const requestPrototype: { cf?: unknown } = Request.prototype;
    const originalCfDescriptor = Object.getOwnPropertyDescriptor(requestPrototype, 'cf');
    expect(typeof originalCfDescriptor?.get).toBe('function');
    let stubbedCf: unknown = { colo: 'FRA', country: 'DE', city: 'Paris', asn: 12345 };
    Object.defineProperty(requestPrototype, 'cf', {
      get() {
        return stubbedCf;
      },
      configurable: true,
      enumerable: true,
    });
    try {
      const stubbedReq = new Request(`${ORIGIN}/health`);
      expect(Object.hasOwn(stubbedReq, 'cf')).toBe(false);
      const stubbedExtracted = readRequestCf(stubbedReq);
      expect(stubbedExtracted?.colo).toBe('FRA');
      expect(stubbedExtracted?.city).toBe('Paris');

      stubbedCf = null;
      expect(readRequestCf(new Request(`${ORIGIN}/health`))).toBeUndefined();
      stubbedCf = [];
      expect(readRequestCf(new Request(`${ORIGIN}/health`))).toBeUndefined();
      stubbedCf = 'malformed';
      expect(readRequestCf(new Request(`${ORIGIN}/health`))).toBeUndefined();
      stubbedCf = 42;
      expect(readRequestCf(new Request(`${ORIGIN}/health`))).toBeUndefined();
      stubbedCf = undefined;
      expect(readRequestCf(new Request(`${ORIGIN}/health`))).toBeUndefined();
    } finally {
      if (originalCfDescriptor !== undefined) {
        Object.defineProperty(requestPrototype, 'cf', originalCfDescriptor);
      } else {
        Reflect.deleteProperty(requestPrototype, 'cf');
      }
    }
    const restoredReq = new Request(`${ORIGIN}/health`, { cf: { colo: 'SJC' } });
    expect(readRequestCf(restoredReq)?.colo).toBe('SJC');

    const email = `cf-workerd-${Date.now()}@domon.test`;
    const signUpReq = new Request(`${ORIGIN}/api/auth/sign-up/email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ email, password: 'Password1234!', name: 'Workerd CF Audit' }),
      cf: { colo: 'SJC', country: 'US', city: 'San Jose', timezone: 'America/Los_Angeles' },
    });
    const signUpRes = await SELF.fetch(signUpReq);
    expect(signUpRes.status).toBe(200);

    const db = getDb(env);
    const userRows = await db.select().from(users).where(eq(users.email, email));
    expect(userRows.length).toBe(1);
    const userId = userRows[0]?.id ?? '';
    const sessionRows = await db.select().from(sessions).where(eq(sessions.userId, userId));
    expect(sessionRows.length).toBe(1);
    expect(sessionRows[0]?.colo).toBe('SJC');
    expect(sessionRows[0]?.country).toBe('US');
    expect(sessionRows[0]?.city).toBe('San Jose');
    expect(sessionRows[0]?.timezone).toBe('America/Los_Angeles');
  });

  it('B-pin: PUT /api/dsh/config-snapshot accepts valid free setting keys and fails closed on prototype keys', async () => {
    const email = `freekey-${Date.now()}@domon.test`;
    const signUp = await SELF.fetch(`${ORIGIN}/api/auth/sign-up/email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ email, password: 'Password1234!', name: 'FreeKey Audit' }),
    });
    expect(signUp.status).toBe(200);
    const cookie = extractCookieHeader(signUp.headers.getSetCookie());
    expect(cookie.length).toBeGreaterThan(0);

    const now = Date.now();
    const putValid = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        Origin: ORIGIN,
        Cookie: cookie,
      },
      body: JSON.stringify({
        version: 'dsh-config-snapshot/v1',
        entries: {
          'theme.mode': { value: 'dark', updated_at: now },
          'sidebar.width': { value: 280, updated_at: now },
          'plugin:custom-1': { value: { enabled: true }, updated_at: now },
        },
      }),
    });
    expect(putValid.status).toBe(200);

    for (const badKey of ['__proto__', 'constructor', 'prototype']) {
      const rawBody = `{"version":"dsh-config-snapshot/v1","entries":{${JSON.stringify(badKey)}:{"value":1,"updated_at":${now}}}}`;
      const badPut = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          Origin: ORIGIN,
          Cookie: cookie,
        },
        body: rawBody,
      });
      expect(badPut.status).toBe(400);
    }

    const nestedPollutedPut = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        Origin: ORIGIN,
        Cookie: cookie,
      },
      body: `{"version":"dsh-config-snapshot/v1","entries":{"theme.nested":{"value":{"constructor":1},"updated_at":${now}}}}`,
    });
    expect(nestedPollutedPut.status).toBe(400);

    const getAfter = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
      method: 'GET',
      headers: { Accept: 'application/json', Cookie: cookie },
    });
    expect(getAfter.status).toBe(200);
    const snapshot = (await getAfter.json()) as { readonly entries?: Record<string, unknown> };
    expect(Object.keys(snapshot.entries ?? {}).sort()).toEqual([
      'plugin:custom-1',
      'sidebar.width',
      'theme.mode',
    ]);
  });
});
