import { Hono, type Handler } from 'hono';
import { verifyOAuthQueryParams } from '@better-auth/oauth-provider';
import { and, asc, eq, sql } from 'drizzle-orm';
import { getDb } from '../db/client';
import {
  appAuthRevocations,
  appOauthAccessTokens,
  appOauthClients,
  appOauthConsents,
  appOauthRefreshTokens,
} from '../db/schema';
import { readManagedOAuthClient } from '../lib/managed-clients';
import { APP_IDENTITY_SCOPE, appOAuthEnabled } from '../lib/oauth-provider';
import {
  computeWeakEtag,
  isCrossSiteFetch,
  isJsonContentType,
  isRecord,
  jsonNoStoreResponse,
  matchesIfNoneMatch,
  methodNotAllowedResponse,
  readBoundedJsonResponse,
} from '../lib/request-guards';
import type { AuthRouteEnv } from '../lib/web-session';
import { jsonBodyLimit, rateLimitedWrite, requireUser, resolveUser } from '../middleware/auth-guard';

export const appIdentityRouter = new Hono<AuthRouteEnv>();

appIdentityRouter.use('/api/app-identity/*', async (c, next) => {
  c.header('Cache-Control', 'no-store');
  c.header('Referrer-Policy', 'no-referrer');
  c.header('X-Content-Type-Options', 'nosniff');
  await next();
});

const appIdentityBodyLimit = jsonBodyLimit(64 * 1024);

function checkSameOriginJson(
  c: Parameters<Handler<AuthRouteEnv>>[0],
  origin: string = new URL(c.req.url).origin,
): Response | null {
  if (
    c.req.header('Origin') !== origin ||
    isCrossSiteFetch(c.req.header('Sec-Fetch-Site'))
  ) {
    return c.json({ error: 'SAME_ORIGIN_REQUIRED' }, 403);
  }
  if (!isJsonContentType(c.req.header('Content-Type'))) {
    return jsonNoStoreResponse({ error: 'UNSUPPORTED_MEDIA_TYPE' }, 415);
  }
  return null;
}

async function readJsonRecordBody(
  c: Parameters<Handler<AuthRouteEnv>>[0],
  maxBytes: number,
  errorCode: string,
): Promise<
  | { readonly ok: true; readonly value: Record<string, unknown> }
  | { readonly ok: false; readonly response: Response }
> {
  const parsedBody = await readBoundedJsonResponse(c.req.raw, maxBytes);
  if (!parsedBody.ok || !isRecord(parsedBody.value)) {
    return { ok: false, response: c.json({ error: errorCode }, 400) };
  }
  return { ok: true, value: parsedBody.value };
}

appIdentityRouter.post('/api/app-identity/context', appIdentityBodyLimit, async (c) => {
  const origin = new URL(c.req.url).origin;
  if (!appOAuthEnabled(c.env, origin)) {
    return c.json({ error: 'NOT_FOUND' }, 404);
  }
  const guardError = checkSameOriginJson(c, origin);
  if (guardError !== null) return guardError;

  const body = await readJsonRecordBody(c, 12_288, 'INVALID_LOGIN_CONTEXT');
  if (!body.ok) return body.response;
  const { value } = body;
  if (typeof value['oauthQuery'] !== 'string' || Object.getOwnPropertyNames(value).length !== 1) {
    return c.json({ error: 'INVALID_LOGIN_CONTEXT' }, 400);
  }

  const oauthQuery = value['oauthQuery'];
  try {
    const valid = await verifyOAuthQueryParams(oauthQuery, c.env.BETTER_AUTH_SECRET);
    if (!valid) return c.json({ error: 'INVALID_OR_EXPIRED_LOGIN' }, 400);

    const params = new URLSearchParams(oauthQuery);
    const clientId = params.get('client_id') ?? '';
    const redirectUri = params.get('redirect_uri') ?? '';
    const state = params.get('state') ?? '';
    const scope = params.get('scope') ?? '';
    const challenge = params.get('code_challenge') ?? '';
    const method = params.get('code_challenge_method') ?? '';
    const responseType = params.get('response_type') ?? '';
    const expRaw = params.get('exp');
    const parsedExp =
      expRaw !== null ? (/^\d+$/.test(expRaw) ? Number(expRaw) : NaN) : Date.now() + 300_000;
    const expiresAt =
      expRaw !== null && Number.isSafeInteger(parsedExp) && parsedExp > 0 && parsedExp < 1_000_000_000_000
        ? parsedExp * 1000
        : parsedExp;
    if (expRaw !== null && (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now())) {
      return c.json({ error: 'INVALID_OR_EXPIRED_LOGIN' }, 400);
    }

    if (
      !clientId ||
      !state ||
      state.length > 512 ||
      /[\x00-\x1f\x7f]/.test(state) ||
      scope !== APP_IDENTITY_SCOPE ||
      responseType !== 'code' ||
      method !== 'S256' ||
      !/^[A-Za-z0-9_-]{43}$/.test(challenge)
    ) {
      return c.json({ error: 'INVALID_OR_EXPIRED_LOGIN' }, 400);
    }

    const managed = await readManagedOAuthClient(c.env, clientId);
    if (!managed || !managed.callbacks.includes(redirectUri)) {
      return c.json({ error: 'INVALID_OR_EXPIRED_LOGIN' }, 400);
    }

    const authorizeParams = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: responseType,
      scope,
      code_challenge: challenge,
      code_challenge_method: method,
      state,
    });

    return c.json({
      appName: managed.family,
      appOrigin: new URL(redirectUri).origin,
      releaseId: managed.sourceId,
      state,
      authorizePath: `/api/auth/oauth2/authorize?${authorizeParams.toString()}`,
      expiresAt: Number.isSafeInteger(expiresAt) ? expiresAt : Date.now() + 300_000,
    });
  } catch {
    return c.json({ error: 'INVALID_OR_EXPIRED_LOGIN' }, 400);
  }
});

appIdentityRouter.get('/api/app-identity/authorizations', requireUser, async (c) => {
  const user = await resolveUser(c);
  if (!user) return c.json({ error: 'MAIN_SESSION_REQUIRED' }, 401);

  const rows = await getDb(c.env)
    .select({
      consentId: appOauthConsents.id,
      clientId: appOauthConsents.clientId,
      clientName: appOauthClients.name,
      scopes: appOauthConsents.scopes,
      createdAt: appOauthConsents.createdAt,
      updatedAt: appOauthConsents.updatedAt,
    })
    .from(appOauthConsents)
    .leftJoin(appOauthClients, eq(appOauthConsents.clientId, appOauthClients.clientId))
    .where(eq(appOauthConsents.userId, user.id))
    .orderBy(asc(appOauthConsents.id));

  const payload = {
    authorizations: rows.map((r) => {
      const trimmedName = typeof r.clientName === 'string' ? r.clientName.trim() : '';
      return {
        consentId: r.consentId,
        clientId: r.clientId,
        ...(trimmedName.length > 0 ? { clientName: trimmedName } : {}),
        scopes: r.scopes,
        createdAt: r.createdAt.toISOString(),
        updatedAt: r.updatedAt.toISOString(),
      };
    }),
  };

  const etag = await computeWeakEtag(payload);
  c.header('ETag', etag);
  if (matchesIfNoneMatch(c.req.header('If-None-Match'), etag)) {
    return c.body(null, 304);
  }
  return c.json(payload);
});

appIdentityRouter.post(
  '/api/app-identity/revoke',
  appIdentityBodyLimit,
  requireUser,
  rateLimitedWrite('app-revoke'),
  async (c) => {
    const guardError = checkSameOriginJson(c);
    if (guardError !== null) return guardError;
    const user = await resolveUser(c);
    if (!user) return c.json({ error: 'MAIN_SESSION_REQUIRED' }, 401);

    const body = await readJsonRecordBody(c, 2048, 'INVALID_REQUEST');
    if (!body.ok) return body.response;
    const { value } = body;

    if (
      Object.getOwnPropertyNames(value).length !== 2 ||
      typeof value['clientId'] !== 'string' ||
      typeof value['consentId'] !== 'string' ||
      value['clientId'].length === 0 ||
      value['clientId'].length > 128 ||
      value['consentId'].length === 0 ||
      value['consentId'].length > 128 ||
      /[\x00-\x1f\x7f\s]/.test(value['clientId']) ||
      /[\x00-\x1f\x7f\s]/.test(value['consentId'])
    ) {
      return c.json({ error: 'INVALID_REQUEST' }, 400);
    }

    const clientId = value['clientId'];
    const consentId = value['consentId'];
    const db = getDb(c.env);
    const now = Date.now();

    const [deleted] = await db.batch([
      db
        .delete(appOauthConsents)
        .where(
          and(
            eq(appOauthConsents.id, consentId),
            eq(appOauthConsents.userId, user.id),
            eq(appOauthConsents.clientId, clientId),
          ),
        ),
      db
        .delete(appOauthAccessTokens)
        .where(
          and(eq(appOauthAccessTokens.userId, user.id), eq(appOauthAccessTokens.clientId, clientId)),
        ),
      db
        .delete(appOauthRefreshTokens)
        .where(
          and(
            eq(appOauthRefreshTokens.userId, user.id),
            eq(appOauthRefreshTokens.clientId, clientId),
          ),
        ),
      db
        .insert(appAuthRevocations)
        .values({
          userId: user.id,
          clientId,
          sequenceCutoff: now,
          lastConsentId: consentId,
          mutationId: crypto.randomUUID(),
          updatedAt: now,
        })
        .onConflictDoUpdate({
          target: [appAuthRevocations.userId, appAuthRevocations.clientId],
          set: {
            sequenceCutoff: now,
            lastConsentId: consentId,
            mutationId: crypto.randomUUID(),
            updatedAt: now,
          },
          setWhere: sql`excluded.updated_at >= ${appAuthRevocations.updatedAt}`,
        }),
    ]);

    return c.json({
      revoked: true,
      clientId,
      consentId,
      deletedCount: deleted.meta.changes ?? 0,
    });
  },
);

appIdentityRouter.all('/api/app-identity/context', () => methodNotAllowedResponse(['POST']));
appIdentityRouter.all('/api/app-identity/authorizations', () =>
  methodNotAllowedResponse(['GET', 'HEAD']),
);
appIdentityRouter.all('/api/app-identity/revoke', () => methodNotAllowedResponse(['POST']));
