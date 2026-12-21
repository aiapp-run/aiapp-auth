import type { D1Database } from '@cloudflare/workers-types';
import { Hono, type Context } from 'hono';
import { and, eq, gt, isNull, or } from 'drizzle-orm';
import { deleteCookie, getCookie } from 'hono/cookie';
import { symmetricDecrypt } from 'better-auth/crypto';
import { getDb } from '../db/client';
import { appOauthAccessTokens, appOauthClients, sessions } from '../db/schema';
import { revokeToken } from '../lib/jwt-denylist';
import { parseManagedClientId, readManagedOAuthClient } from '../lib/managed-clients';
import { APP_OAUTH_DISCOVERY_PATHS, appOAuthDiscoveryResponse } from '../lib/oauth-discovery';
import {
  cancelResponseBody,
  extractBearerHeaderToken,
  isJsonContentType,
  isRecord,
  jsonNoStoreResponse,
  methodNotAllowedResponse,
  readBoundedJsonResponse,
} from '../lib/request-guards';
import { signSessionJwt, verifySessionJwt } from '../lib/session-jwt';
import {
  type AuthRouteEnv,
  deleteUserEmbedTickets,
  readCookieWebSession,
  verifyWebSessionCsrf,
  webSessionOriginAllowed,
} from '../lib/web-session';
import { jsonBodyLimit, rateLimitedWrite, requireUser, resolveUser } from '../middleware/auth-guard';
import { webSessionRouter } from './web-session';

export const productAuthRouter = new Hono<AuthRouteEnv>();

for (const path of APP_OAUTH_DISCOVERY_PATHS) {
  productAuthRouter.all(path, (c) => appOAuthDiscoveryResponse(c.req.raw, c.env));
}

productAuthRouter.route('/api', webSessionRouter);

const authBodyLimit = jsonBodyLimit(64 * 1024);

productAuthRouter.post('/api/auth/session', authBodyLimit, async (c) => {
  if (!webSessionOriginAllowed(c)) {
    return c.json({ code: 'origin_invalid', message: 'Invalid origin' }, 403);
  }
  const user = await resolveUser(c);
  if (!user) return jsonNoStoreResponse({ message: 'Unauthorized' }, 401);
  return c.json({ ok: true, success: true });
});

productAuthRouter.delete('/api/auth/session', async (c) => {
  if (!webSessionOriginAllowed(c)) {
    return c.json({ code: 'origin_invalid', message: 'Invalid origin' }, 403);
  }
  const auth = c.get('auth');
  const context = await auth.$context;
  const current = await auth.api.getSession({ headers: c.req.raw.headers });

  const signedOut = await auth.handler(
    new Request(new URL('/api/auth/sign-out', c.req.url), {
      method: 'POST',
      headers: c.req.raw.headers,
    }),
  );
  if (!signedOut.ok) return signedOut;

  try {
    if (current) {
      await context.internalAdapter.deleteSession(current.session.token);
    }
    for (const cookie of signedOut.headers.getSetCookie()) {
      c.header('Set-Cookie', cookie, { append: true });
    }
  } finally {
    await cancelResponseBody(signedOut);
  }

  let revokedUserId: string | null = current?.user.id ?? null;
  const rawAuthHeader = c.req.header('authorization');
  const bearerToken = extractBearerHeaderToken(rawAuthHeader) ?? undefined;
  const token = bearerToken ?? getCookie(c, 'auth_token');
  if (token) {
    const claims = await verifySessionJwt(token, c.env);
    if (claims?.sub && revokedUserId === null) {
      revokedUserId = claims.sub;
    }
    if (claims?.sessionId) {
      const source = await getDb(c.env).query.sessions.findFirst({
        where: and(eq(sessions.id, claims.sessionId), eq(sessions.userId, claims.sub)),
      });
      if (source) {
        await context.internalAdapter.deleteSession(source.token);
      }
    }
    if (token.startsWith('eyJ') && c.env.KV) {
      try {
        await revokeToken(c.env.KV, token);
      } catch {
      }
    }
  }

  if (revokedUserId !== null) {
    await deleteUserEmbedTickets(c.env.DATABASE, revokedUserId);
  }

  deleteCookie(c, 'auth_token', { path: '/' });
  return c.json({ ok: true, success: true });
});

productAuthRouter.post(
  '/api/auth/token',
  async (c, next) => {
    const rawType = c.req.header('content-type');
    if (rawType !== undefined && !isJsonContentType(rawType)) {
      return jsonNoStoreResponse({ error: 'UNSUPPORTED_MEDIA_TYPE' }, 415);
    }
    await next();
  },
  authBodyLimit,
  requireUser,
  rateLimitedWrite('auth-token'),
  async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!webSessionOriginAllowed(c)) {
      return c.json({ code: 'origin_invalid', message: 'Invalid origin' }, 403);
    }
    const user = await resolveUser(c);
    if (!user) return c.json({ message: 'Unauthorized' }, 401);

    const source = await readCookieWebSession(c);
    const csrfHeader = c.req.header('X-CSRF-Token');
    if (
      csrfHeader !== undefined &&
      (!source || !webSessionOriginAllowed(c, true) || !(await verifyWebSessionCsrf(c, source)))
    ) {
      return c.json({ code: 'csrf_invalid', message: 'Invalid cookie session or CSRF token' }, 403);
    }

    const parsedBody = await readBoundedJsonResponse(c.req.raw, 4096, 64, true);
    if (!parsedBody.ok) {
      return c.json(
        {
          code: 'invalid_request',
          message: parsedBody.error === 'body_too_large' ? 'Body too large' : 'Invalid token request',
        },
        400,
      );
    }
    const body: unknown = parsedBody.value;

    if (
      !body ||
      typeof body !== 'object' ||
      Array.isArray(body) ||
      Object.getOwnPropertyNames(body).some((key) => key !== 'workspace_id')
    ) {
      return c.json({ code: 'invalid_request', message: 'Invalid token request' }, 400);
    }

    const hasWorkspaceId = Object.hasOwn(body, 'workspace_id');
    const rawWorkspaceId = hasWorkspaceId ? Reflect.get(body, 'workspace_id') : undefined;
    if (hasWorkspaceId && (typeof rawWorkspaceId !== 'string' || !rawWorkspaceId)) {
      return c.json({ code: 'invalid_request', message: 'Invalid token request' }, 400);
    }

    const requested = typeof rawWorkspaceId === 'string' ? rawWorkspaceId : undefined;
    if (requested !== undefined && requested !== user.id) {
      return c.json({ code: 'workspace_access_denied', message: 'Workspace unavailable' }, 403);
    }

    const expiresAt = Math.min(
      Date.now() + 3600 * 1000,
      source?.session.expiresAt.getTime() ?? Infinity,
    );
    const sessionId = c.get('sessionId');
    const token = await signSessionJwt(
      {
        sub: user.id,
        email: user.email,
        name: user.name,
        ...(sessionId ? { sessionId } : {}),
      },
      c.env,
      expiresAt,
    );

    return c.json({
      token,
      expires_at: new Date(expiresAt).toISOString(),
      workspace: { id: user.id, name: 'Personal', type: 'personal' as const },
      role: 'owner' as const,
      permissions: ['owner:*'],
    });
  },
);

const EMBED_TICKET_TTL_MS = 60_000;
const EMBED_AUDIENCE_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const EMBED_REDEEM_ALLOWED_KEYS = new Set(['ticket', 'audience', 'client_id', 'client_secret']);
const ensuredEmbedTicketDbs = new WeakSet<D1Database>();

function parseOptionalEmbedAudience(raw: unknown): { ok: true; audience: string | null } | { ok: false } {
  if (raw === undefined || raw === null) return { ok: true, audience: null };
  if (typeof raw !== 'string') return { ok: false };
  const trimmed = raw.trim();
  if (!EMBED_AUDIENCE_RE.test(trimmed)) return { ok: false };
  return { ok: true, audience: trimmed };
}

function audienceMatchesTarget(candidate: string, ticketAudience: string): boolean {
  return candidate === ticketAudience || candidate.startsWith(`${ticketAudience}_`);
}

function embedAudienceMatches(
  ticketAudience: string,
  presentedAudience: string | null,
  callerClientId: string | null,
): boolean {
  if (callerClientId !== null) {
    if (!audienceMatchesTarget(callerClientId, ticketAudience)) return false;
    return presentedAudience === null || audienceMatchesTarget(presentedAudience, ticketAudience);
  }
  if (presentedAudience !== null) {
    return audienceMatchesTarget(presentedAudience, ticketAudience);
  }
  return false;
}

async function ensureEmbedTicketsTable(db: D1Database): Promise<void> {
  if (ensuredEmbedTicketDbs.has(db)) return;
  await db
    .prepare(
      'CREATE TABLE IF NOT EXISTS embed_tickets (' +
        'ticket_hash TEXT PRIMARY KEY, ' +
        'user_id TEXT NOT NULL, ' +
        'scope TEXT NOT NULL, ' +
        'audience TEXT, ' +
        'expires_at_ms INTEGER NOT NULL, ' +
        'consumed_at_ms INTEGER' +
        ')',
    )
    .run();
  const cols = await db.prepare('PRAGMA table_info(embed_tickets)').all<{ name: string }>();
  if (!cols.results.some((c) => c.name === 'audience')) {
    try {
      await db.prepare('ALTER TABLE embed_tickets ADD COLUMN audience TEXT').run();
    } catch (err) {
      const recheck = await db.prepare('PRAGMA table_info(embed_tickets)').all<{ name: string }>();
      if (!recheck.results.some((c) => c.name === 'audience')) {
        throw err;
      }
    }
  }
  await db
    .prepare('CREATE INDEX IF NOT EXISTS idx_embed_tickets_exp ON embed_tickets(expires_at_ms)')
    .run();
  ensuredEmbedTicketDbs.add(db);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    bin += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(bin).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');
}

async function sha256DigestBytes(value: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return new Uint8Array(digest);
}

async function sha256Hex(value: string): Promise<string> {
  const bytes = await sha256DigestBytes(value);
  let hex = '';
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, '0');
  }
  return hex;
}

async function timingSafeStringEqual(a: string, b: string): Promise<boolean> {
  if (a.length === 0 || b.length === 0) return false;
  const [da, db] = await Promise.all([sha256DigestBytes(a), sha256DigestBytes(b)]);
  return crypto.subtle.timingSafeEqual(da, db);
}

async function resolveOAuthAccessTokenUserId(
  c: Context<AuthRouteEnv>,
  bearerToken: string,
): Promise<string | null> {
  const digestBytes = await sha256DigestBytes(bearerToken);
  const hashedB64Url = bytesToBase64Url(digestBytes);
  let hashedHex = '';
  for (const b of digestBytes) {
    hashedHex += b.toString(16).padStart(2, '0');
  }
  const row = await getDb(c.env)
    .select({ userId: appOauthAccessTokens.userId })
    .from(appOauthAccessTokens)
    .innerJoin(appOauthClients, eq(appOauthClients.clientId, appOauthAccessTokens.clientId))
    .where(
      and(
        or(
          eq(appOauthAccessTokens.token, hashedB64Url),
          eq(appOauthAccessTokens.token, hashedHex),
          eq(appOauthAccessTokens.token, bearerToken),
        ),
        isNull(appOauthAccessTokens.revoked),
        gt(appOauthAccessTokens.expiresAt, new Date()),
        or(isNull(appOauthClients.disabled), eq(appOauthClients.disabled, false)),
      ),
    )
    .get();
  return row?.userId ?? null;
}

const BASIC_AUTH_HEADER_MAX_CHARS = 8192;

export function parseBasicAuthHeader(headerValue: string | undefined): { clientId: string; clientSecret: string } | null {
  if (!headerValue || headerValue.length > BASIC_AUTH_HEADER_MAX_CHARS) return null;
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/iu.exec(headerValue.trim());
  if (!match?.[1]) return null;
  try {
    const bin = atob(match[1]);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    const decoded = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes);
    const colonIdx = decoded.indexOf(':');
    if (colonIdx <= 0) return null;
    const clientId = decodeURIComponent(decoded.slice(0, colonIdx));
    const clientSecret = decodeURIComponent(decoded.slice(colonIdx + 1));
    if (/[\u0000-\u001f\u007f]/.test(clientId) || /[\u0000-\u001f\u007f]/.test(clientSecret)) {
      return null;
    }
    return { clientId, clientSecret };
  } catch {
    return null;
  }
}

async function verifyEmbedRedeemCaller(
  c: Context<AuthRouteEnv>,
  body: Record<string, unknown>,
): Promise<{ readonly ok: true; readonly callerClientId: string | null } | { readonly ok: false }> {
  const configuredSecret = c.env.EMBED_TICKET_REDEEM_SECRET?.trim() ?? '';
  const presentedSecret = c.req.header('x-aiapp-embed-redeem-secret')?.trim() ?? '';
  if (configuredSecret.length >= 16 && presentedSecret.length > 0) {
    if (await timingSafeStringEqual(configuredSecret, presentedSecret)) {
      return { ok: true, callerClientId: null };
    }
  }

  const basic = parseBasicAuthHeader(c.req.header('authorization'));
  const rawClientId =
    basic?.clientId ??
    (typeof body['client_id'] === 'string' ? body['client_id'].trim() : '');
  const rawClientSecret =
    basic?.clientSecret ??
    (typeof body['client_secret'] === 'string' ? body['client_secret'].trim() : '');
  if (rawClientId.length === 0 || rawClientSecret.length === 0) {
    return { ok: false };
  }

  let clientRow = await getDb(c.env)
    .select({
      clientSecret: appOauthClients.clientSecret,
      disabled: appOauthClients.disabled,
    })
    .from(appOauthClients)
    .where(eq(appOauthClients.clientId, rawClientId))
    .get();
  if (!clientRow && parseManagedClientId(rawClientId) !== null) {
    try {
      await readManagedOAuthClient(c.env, rawClientId);
      clientRow = await getDb(c.env)
        .select({
          clientSecret: appOauthClients.clientSecret,
          disabled: appOauthClients.disabled,
        })
        .from(appOauthClients)
        .where(eq(appOauthClients.clientId, rawClientId))
        .get();
    } catch {
      // unadmitted managed family/source or unconfigured callback -> fall through to fail closed
    }
  }
  if (!clientRow || clientRow.disabled || !clientRow.clientSecret) {
    return { ok: false };
  }
  try {
    const decrypted = await symmetricDecrypt({
      key: c.env.BETTER_AUTH_SECRET,
      data: clientRow.clientSecret,
    });
    return (await timingSafeStringEqual(decrypted, rawClientSecret))
      ? { ok: true, callerClientId: rawClientId }
      : { ok: false };
  } catch {
    return { ok: false };
  }
}

productAuthRouter.post(
  '/api/auth/embed-ticket',
  authBodyLimit,
  rateLimitedWrite('embed-ticket'),
  async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const rawAuthHeader = c.req.header('authorization');
    const bearerToken = extractBearerHeaderToken(rawAuthHeader);
    if (rawAuthHeader !== undefined && bearerToken === null) {
      return jsonNoStoreResponse({ ok: false, error: 'unauthorized' }, 401);
    }

    if (bearerToken === null && !webSessionOriginAllowed(c, true)) {
      return jsonNoStoreResponse({ ok: false, error: 'origin_invalid' }, 403);
    }

    let userId: string | null = null;
    const resolved = await resolveUser(c);
    if (resolved) {
      userId = resolved.id;
    } else if (bearerToken !== null) {
      userId = await resolveOAuthAccessTokenUserId(c, bearerToken);
    }

    if (!userId) {
      return jsonNoStoreResponse({ ok: false, error: 'unauthorized' }, 401);
    }

    let audience: string | null = null;
    const rawType = c.req.header('content-type');
    if (rawType !== undefined && !isJsonContentType(rawType)) {
      return jsonNoStoreResponse({ ok: false, error: 'UNSUPPORTED_MEDIA_TYPE' }, 415);
    }
    if (rawType === undefined) {
      if (c.req.raw.body !== null) {
        const reader = c.req.raw.body.getReader();
        let hasBytes = false;
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value !== undefined && value.byteLength > 0) {
              hasBytes = true;
              await reader.cancel().catch(() => {});
              break;
            }
          }
        } finally {
          reader.releaseLock();
        }
        if (hasBytes) {
          return jsonNoStoreResponse({ ok: false, error: 'UNSUPPORTED_MEDIA_TYPE' }, 415);
        }
      }
    } else {
      const parsedIssueBody = await readBoundedJsonResponse(c.req.raw, 4096, 16, true);
      if (!parsedIssueBody.ok) {
        return jsonNoStoreResponse({ ok: false, error: 'invalid_request' }, 400);
      }
      if (parsedIssueBody.value !== undefined) {
        if (
          !isRecord(parsedIssueBody.value) ||
          Object.getOwnPropertyNames(parsedIssueBody.value).some((key) => key !== 'audience')
        ) {
          return jsonNoStoreResponse({ ok: false, error: 'invalid_request' }, 400);
        }
        const audParsed = parseOptionalEmbedAudience(parsedIssueBody.value['audience']);
        if (!audParsed.ok) {
          return jsonNoStoreResponse({ ok: false, error: 'invalid_audience' }, 400);
        }
        audience = audParsed.audience;
      }
    }

    await ensureEmbedTicketsTable(c.env.DATABASE);
    const ticketBytes = crypto.getRandomValues(new Uint8Array(32));
    const ticket = `etk_${bytesToBase64Url(ticketBytes)}`;
    const ticketHash = await sha256Hex(ticket);
    const nowMs = Date.now();
    await c.env.DATABASE.prepare('DELETE FROM embed_tickets WHERE expires_at_ms <= ?').bind(nowMs).run();
    await c.env.DATABASE.prepare(
      'INSERT INTO embed_tickets (ticket_hash, user_id, scope, audience, expires_at_ms, consumed_at_ms) VALUES (?, ?, ?, ?, ?, NULL)',
    )
      .bind(ticketHash, userId, 'app:identity', audience, nowMs + EMBED_TICKET_TTL_MS)
      .run();

    return jsonNoStoreResponse(
      { ok: true, ticket, expiresIn: 60, ...(audience !== null ? { audience } : {}) },
      200,
    );
  },
);

productAuthRouter.post(
  '/api/auth/embed-ticket/redeem',
  authBodyLimit,
  rateLimitedWrite('embed-ticket-redeem'),
  async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const rawType = c.req.header('content-type');
  if (rawType !== undefined && !isJsonContentType(rawType)) {
    return jsonNoStoreResponse({ ok: false, error: 'UNSUPPORTED_MEDIA_TYPE' }, 415);
  }
  const parsedBody = await readBoundedJsonResponse(c.req.raw, 4096, 16, false);
  if (!parsedBody.ok || !isRecord(parsedBody.value)) {
    return jsonNoStoreResponse({ ok: false, error: 'invalid_request' }, 400);
  }
  const body = parsedBody.value;
  if (Object.getOwnPropertyNames(body).some((key) => !EMBED_REDEEM_ALLOWED_KEYS.has(key))) {
    return jsonNoStoreResponse({ ok: false, error: 'invalid_request' }, 400);
  }
  const caller = await verifyEmbedRedeemCaller(c, body);
  if (!caller.ok) {
    return jsonNoStoreResponse({ ok: false, error: 'unauthorized_redeemer' }, 401);
  }
  const audParsed = parseOptionalEmbedAudience(body['audience']);
  if (!audParsed.ok) {
    return jsonNoStoreResponse({ ok: false, error: 'invalid_audience' }, 400);
  }

  const ticket = typeof body['ticket'] === 'string' ? body['ticket'].trim() : '';
  if (!ticket.startsWith('etk_') || ticket.length < 16 || ticket.length > 128) {
    return jsonNoStoreResponse({ ok: false, error: 'invalid_or_replayed_ticket' }, 401);
  }

  await ensureEmbedTicketsTable(c.env.DATABASE);
  const ticketHash = await sha256Hex(ticket);
  const nowMs = Date.now();
  const row = await c.env.DATABASE.prepare(
    'SELECT user_id, scope, audience FROM embed_tickets WHERE ticket_hash = ? AND consumed_at_ms IS NULL AND expires_at_ms > ?',
  )
    .bind(ticketHash, nowMs)
    .first<{ user_id: string; scope: string; audience: string | null }>();
  if (!row) {
    return jsonNoStoreResponse({ ok: false, error: 'invalid_or_replayed_ticket' }, 401);
  }
  if (
    row.audience !== null &&
    !embedAudienceMatches(row.audience, audParsed.audience, caller.callerClientId)
  ) {
    return jsonNoStoreResponse({ ok: false, error: 'audience_mismatch' }, 403);
  }

  const consumeRes = await c.env.DATABASE.prepare(
    'UPDATE embed_tickets SET consumed_at_ms = ? WHERE ticket_hash = ? AND consumed_at_ms IS NULL AND expires_at_ms > ?',
  )
    .bind(nowMs, ticketHash, nowMs)
    .run();
  if ((consumeRes.meta?.changes ?? 0) !== 1) {
    return jsonNoStoreResponse({ ok: false, error: 'invalid_or_replayed_ticket' }, 401);
  }

  return jsonNoStoreResponse(
    {
      ok: true,
      sub: row.user_id,
      userId: row.user_id,
      scope: row.scope,
      ...(row.audience !== null ? { audience: row.audience } : {}),
    },
    200,
  );
});

productAuthRouter.all('/api/auth/session', () =>
  methodNotAllowedResponse(['GET', 'HEAD', 'POST', 'DELETE']),
);
productAuthRouter.all('/api/auth/token', () => methodNotAllowedResponse(['POST']));
productAuthRouter.all('/api/auth/embed-ticket', () => methodNotAllowedResponse(['POST']));
productAuthRouter.all('/api/auth/embed-ticket/redeem', () => methodNotAllowedResponse(['POST']));
