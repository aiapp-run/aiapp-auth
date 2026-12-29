import { createExecutionContext, env } from 'cloudflare:test';
import { afterEach, describe, expect, it } from 'vitest';
import worker, { resolveTrustedAuthOrigins, type DomonAuthBindings } from '../src/index';
import {
  registerRecoveryEmailTestSink,
  type RecoveryEmailMessage,
} from '../src/lib/recovery-email';

function extractCookieHeader(headers: Headers): string {
  return headers
    .getSetCookie()
    .map((entry) => entry.split(';')[0]?.trim() ?? '')
    .filter((entry) => entry.length > 0)
    .join('; ');
}

afterEach(() => {
  registerRecoveryEmailTestSink(null);
});

describe('AUTH_TRUSTED_ORIGINS strict allowlist & standalone auth zone alias', () => {
  it('resolveTrustedAuthOrigins returns [baseOrigin, ...validAliases] and ignores malformed/wildcard entries fail-closed', () => {
    expect(resolveTrustedAuthOrigins('http://127.0.0.1:21082')).toEqual([
      'http://127.0.0.1:21082',
    ]);

    expect(
      resolveTrustedAuthOrigins(
        'http://127.0.0.1:21082',
        'http://auth.aiapp.localhost:21089, https://auth.example.com, http://127.0.0.1:21082, http://auth.aiapp.localhost:21089',
      ),
    ).toEqual([
      'http://127.0.0.1:21082',
      'http://auth.aiapp.localhost:21089',
      'https://auth.example.com',
    ]);

    // Wildcards, credentials, paths/trailing slashes, queries, fragments, non-http schemes, and garbage must be ignored.
    expect(
      resolveTrustedAuthOrigins(
        'https://auth.example.com',
        [
          '*',
          'https://*.evil.example',
          'https://user:pass@evil.example',
          'https://evil.example/path',
          'https://evil.example/',
          'https://evil.example?a=1',
          'https://evil.example#frag',
          'javascript:alert(1)',
          'ftp://auth.example.com',
          'not-a-url',
          'https://id.example.com',
        ].join(','),
      ),
    ).toEqual(['https://auth.example.com', 'https://id.example.com']);

    // Control characters anywhere in AUTH_TRUSTED_ORIGINS fail closed.
    expect(
      resolveTrustedAuthOrigins(
        'https://auth.example.com',
        'https://id.example.com\r\nX-Injected: 1',
      ),
    ).toEqual(['https://auth.example.com']);
  });

  it('allows sign-up, sign-in, password recovery, session read, and sign-out on configured trusted alias origin while rejecting untrusted origins with 403', async () => {
    const baseOrigin = 'http://127.0.0.1:21082';
    const aliasOrigin = 'http://auth.aiapp.localhost:21089';
    const localEnv: DomonAuthBindings = {
      ...env,
      PUBLIC_BASE_URL: baseOrigin,
      AUTH_TRUSTED_ORIGINS: aliasOrigin,
    };

    const email = `zone-auth-${crypto.randomUUID().slice(0, 8)}@example.test`;
    const password = 'TrustedAliasPass123!';

    // 1. Sign-up on trusted alias origin succeeds
    const signUpRes = await worker.fetch(
      new Request(`${aliasOrigin}/api/auth/sign-up/email`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: aliasOrigin,
        },
        body: JSON.stringify({ email, password, name: 'Zone Tester' }),
      }),
      localEnv,
      createExecutionContext(),
    );
    expect(signUpRes.status).toBe(200);
    const signUpCookie = extractCookieHeader(signUpRes.headers);
    expect(signUpCookie).toContain('better-auth.session_token=');

    // 2. Sign-in on trusted alias origin succeeds
    const signInRes = await worker.fetch(
      new Request(`${aliasOrigin}/api/auth/sign-in/email`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: aliasOrigin,
        },
        body: JSON.stringify({ email, password }),
      }),
      localEnv,
      createExecutionContext(),
    );
    expect(signInRes.status).toBe(200);
    const sessionCookie = extractCookieHeader(signInRes.headers);
    expect(sessionCookie).toContain('better-auth.session_token=');

    // 3. Base origin still succeeds
    const baseSignInRes = await worker.fetch(
      new Request(`${baseOrigin}/api/auth/sign-in/email`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: baseOrigin,
        },
        body: JSON.stringify({ email, password }),
      }),
      localEnv,
      createExecutionContext(),
    );
    expect(baseSignInRes.status).toBe(200);

    // 4. Password recovery request with trusted alias origin & redirectTo succeeds
    const captured: RecoveryEmailMessage[] = [];
    registerRecoveryEmailTestSink((msg) => {
      captured.push(msg);
    });
    const recoveryRes = await worker.fetch(
      new Request(`${aliasOrigin}/api/auth/request-password-reset`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: aliasOrigin,
        },
        body: JSON.stringify({
          email,
          redirectTo: `${aliasOrigin}/auth/recovery?mode=reset`,
        }),
      }),
      localEnv,
      createExecutionContext(),
    );
    expect(recoveryRes.status).toBe(200);
    expect(captured.length).toBe(1);

    // 5. Untrusted origins MUST be rejected with 403 Invalid origin
    for (const untrusted of ['https://evil.example', 'http://app.aiapp.localhost:21089']) {
      const badSignIn = await worker.fetch(
        new Request(`${aliasOrigin}/api/auth/sign-in/email`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: untrusted,
          },
          body: JSON.stringify({ email, password }),
        }),
        localEnv,
        createExecutionContext(),
      );
      expect(badSignIn.status).toBe(403);
      expect(await badSignIn.text()).toContain('Invalid origin');

      const badSignOut = await worker.fetch(
        new Request(`${aliasOrigin}/api/auth/sign-out`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: untrusted,
            cookie: sessionCookie,
          },
          body: '{}',
        }),
        localEnv,
        createExecutionContext(),
      );
      expect(badSignOut.status).toBe(403);
      expect(await badSignOut.text()).toContain('Invalid origin');

      const badRecoveryRedirect = await worker.fetch(
        new Request(`${aliasOrigin}/api/auth/request-password-reset`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: aliasOrigin,
          },
          body: JSON.stringify({
            email,
            redirectTo: `${untrusted}/auth/recovery?mode=reset`,
          }),
        }),
        localEnv,
        createExecutionContext(),
      );
      expect(badRecoveryRedirect.status).toBe(403);
    }

    // 6. Cross-site Sec-Fetch-Site is STILL rejected with 403 on sign-out even with trusted Origin
    const crossSiteSignOut = await worker.fetch(
      new Request(`${aliasOrigin}/api/auth/sign-out`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: aliasOrigin,
          'sec-fetch-site': 'cross-site',
          cookie: sessionCookie,
        },
        body: '{}',
      }),
      localEnv,
      createExecutionContext(),
    );
    expect(crossSiteSignOut.status).toBe(403);

    // 7. Sign-out on trusted alias origin succeeds and revokes session
    const signOutRes = await worker.fetch(
      new Request(`${aliasOrigin}/api/auth/sign-out`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: aliasOrigin,
          'sec-fetch-site': 'same-origin',
          cookie: sessionCookie,
        },
        body: '{}',
      }),
      localEnv,
      createExecutionContext(),
    );
    expect(signOutRes.status).toBe(200);

    const afterSignOut = await worker.fetch(
      new Request(`${aliasOrigin}/api/auth/get-session`, {
        headers: { cookie: sessionCookie },
      }),
      localEnv,
      createExecutionContext(),
    );
    const afterBody = (await afterSignOut.json()) as { session?: unknown } | null;
    expect(afterBody?.session ?? null).toBeNull();

    // 8. DELETE /api/auth/session also succeeds on trusted alias origin
    const reSignIn = await worker.fetch(
      new Request(`${aliasOrigin}/api/auth/sign-in/email`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: aliasOrigin,
        },
        body: JSON.stringify({ email, password }),
      }),
      localEnv,
      createExecutionContext(),
    );
    expect(reSignIn.status).toBe(200);
    const reCookie = extractCookieHeader(reSignIn.headers);

    const deleteSessionRes = await worker.fetch(
      new Request(`${aliasOrigin}/api/auth/session`, {
        method: 'DELETE',
        headers: {
          origin: aliasOrigin,
          cookie: reCookie,
          accept: 'application/json',
        },
      }),
      localEnv,
      createExecutionContext(),
    );
    expect(deleteSessionRes.status).toBe(200);
  });

  it('ignores malformed and wildcard AUTH_TRUSTED_ORIGINS fail-closed on live auth endpoints', async () => {
    const baseOrigin = 'https://auth.example.com';
    const badConfigEnv: DomonAuthBindings = {
      ...env,
      PUBLIC_BASE_URL: baseOrigin,
      AUTH_TRUSTED_ORIGINS: '*,https://*.evil.example,https://user:pass@evil.example,https://evil.example/path',
    };

    for (const untrusted of ['https://sub.evil.example', 'https://evil.example']) {
      const res = await worker.fetch(
        new Request(`${baseOrigin}/api/auth/sign-in/email`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: untrusted,
          },
          body: JSON.stringify({ email: 'nobody@example.test', password: 'Password123!' }),
        }),
        badConfigEnv,
        createExecutionContext(),
      );
      expect(res.status).toBe(403);
      expect(await res.text()).toContain('Invalid origin');
    }
  });

  it('uses matching trusted alias origin for canonical URLs on /robots.txt, /sitemap.xml, /terms, /privacy, and /auth/login without leaking 127.0.0.1 or trusting unconfigured hosts', async () => {
    const baseOrigin = 'http://127.0.0.1:21082';
    const aliasOrigin = 'http://auth.aiapp.localhost:21089';
    const localEnv: DomonAuthBindings = {
      ...env,
      PUBLIC_BASE_URL: baseOrigin,
      AUTH_TRUSTED_ORIGINS: aliasOrigin,
    };

    const robotsRes = await worker.fetch(
      new Request(`${aliasOrigin}/robots.txt`),
      localEnv,
      createExecutionContext(),
    );
    expect(robotsRes.status).toBe(200);
    const robotsText = await robotsRes.text();
    expect(robotsText).toContain(`Sitemap: ${aliasOrigin}/sitemap.xml`);
    expect(robotsText).not.toContain('127.0.0.1');

    const sitemapRes = await worker.fetch(
      new Request(`${aliasOrigin}/sitemap.xml`),
      localEnv,
      createExecutionContext(),
    );
    expect(sitemapRes.status).toBe(200);
    const sitemapText = await sitemapRes.text();
    expect(sitemapText).toContain(`<loc>${aliasOrigin}/terms</loc>`);
    expect(sitemapText).toContain(`<loc>${aliasOrigin}/privacy</loc>`);
    expect(sitemapText).not.toContain('127.0.0.1');

    for (const path of ['/terms', '/privacy'] as const) {
      const res = await worker.fetch(
        new Request(`${aliasOrigin}${path}`),
        localEnv,
        createExecutionContext(),
      );
      expect(res.status).toBe(200);
      expect(res.headers.get('link')).toBe(`<${aliasOrigin}${path}>; rel="canonical"`);
      const html = await res.text();
      expect(html).toContain(`<link rel="canonical" href="${aliasOrigin}${path}" />`);
      expect(html).toContain(`<meta property="og:url" content="${aliasOrigin}${path}" />`);
      expect(html).not.toContain('127.0.0.1');
    }

    const authLoginRes = await worker.fetch(
      new Request(`${aliasOrigin}/auth/login`, { headers: { accept: 'text/html' } }),
      localEnv,
      createExecutionContext(),
    );
    expect(authLoginRes.status).toBe(200);
    expect(authLoginRes.headers.get('link')).toBe(`<${aliasOrigin}/auth/login>; rel="canonical"`);
    const loginHtml = await authLoginRes.text();
    expect(loginHtml).toContain(`<link rel="canonical" href="${aliasOrigin}/auth/login" />`);
    expect(loginHtml).not.toContain('127.0.0.1');

    // Non-loopback production base with explicit trusted alias origin
    const prodEnv: DomonAuthBindings = {
      ...env,
      PUBLIC_BASE_URL: 'https://auth.example.com',
      AUTH_TRUSTED_ORIGINS: 'https://id.example.com',
    };

    const prodAliasTerms = await worker.fetch(
      new Request('https://id.example.com/terms'),
      prodEnv,
      createExecutionContext(),
    );
    expect(prodAliasTerms.status).toBe(200);
    expect(prodAliasTerms.headers.get('link')).toBe('<https://id.example.com/terms>; rel="canonical"');
    expect(await prodAliasTerms.text()).toContain('<meta property="og:url" content="https://id.example.com/terms" />');

    // Untrusted host must NOT become canonical origin
    const untrustedTerms = await worker.fetch(
      new Request('https://evil.example/terms'),
      prodEnv,
      createExecutionContext(),
    );
    expect(untrustedTerms.status).toBe(200);
    expect(untrustedTerms.headers.get('link')).toBe('<https://auth.example.com/terms>; rel="canonical"');

    // Unconfigured *.localhost host must NOT become canonical when AUTH_TRUSTED_ORIGINS is explicitly configured
    const unconfiguredLocalhostSitemap = await worker.fetch(
      new Request('http://evil.localhost:21089/sitemap.xml'),
      localEnv,
      createExecutionContext(),
    );
    expect(unconfiguredLocalhostSitemap.status).toBe(200);
    expect(await unconfiguredLocalhostSitemap.text()).toContain(`<loc>${baseOrigin}/terms</loc>`);

    // OAuth app-identity context accepts configured trusted alias origin while rejecting unconfigured hosts
    const ssoEnv: DomonAuthBindings = {
      ...localEnv,
      APP_SSO_ENABLED: '1',
    };
    const aliasContextRes = await worker.fetch(
      new Request(`${aliasOrigin}/api/app-identity/context`, {
        method: 'POST',
        headers: {
          origin: aliasOrigin,
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify({ oauthQuery: 'invalid' }),
      }),
      ssoEnv,
      createExecutionContext(),
    );
    expect(aliasContextRes.status).toBe(400);

    const untrustedContextRes = await worker.fetch(
      new Request('http://evil.localhost:21089/api/app-identity/context', {
        method: 'POST',
        headers: {
          origin: 'http://evil.localhost:21089',
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify({ oauthQuery: 'invalid' }),
      }),
      ssoEnv,
      createExecutionContext(),
    );
    expect(untrustedContextRes.status).toBe(404);
  });
});
