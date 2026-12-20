import { Hono, type Handler } from 'hono';
import {
  buildTimeoutSignal,
  cancelResponseBody,
  computeWeakEtag,
  isCrossSiteFetch,
  jsonNoStoreResponse,
  matchesIfNoneMatch,
} from '../lib/request-guards';
import type { AuthRouteEnv } from '../lib/web-session';
import { resolveUser } from '../middleware/auth-guard';

interface AiUsagePolicy {
  readonly version: 'domon-ai-policy/v1';
  readonly byokInferenceEnabled: boolean;
  readonly dataBoundary: {
    readonly customerDataTrainingAllowed: false;
    readonly serverSidePromptRetention: 'none';
    readonly executionMode: 'byok-client-or-user-bound';
  };
  readonly modelOwnership: {
    readonly providerKeyOwner: 'user';
    readonly modelAccessScope: 'user-configured-providers';
    readonly platformHostedModels: false;
  };
}

const AI_USAGE_POLICY: AiUsagePolicy = {
  version: 'domon-ai-policy/v1',
  byokInferenceEnabled: true,
  dataBoundary: {
    customerDataTrainingAllowed: false,
    serverSidePromptRetention: 'none',
    executionMode: 'byok-client-or-user-bound',
  },
  modelOwnership: {
    providerKeyOwner: 'user',
    modelAccessScope: 'user-configured-providers',
    platformHostedModels: false,
  },
};

export const dshRouter = new Hono<AuthRouteEnv>();

dshRouter.get('/api/usage/ai-policy', async (c) => {
  const etag = await computeWeakEtag(AI_USAGE_POLICY);
  c.header('ETag', etag);
  c.header('Cache-Control', 'public, max-age=300, must-revalidate');
  if (matchesIfNoneMatch(c.req.header('If-None-Match'), etag)) {
    return c.body(null, 304);
  }
  return c.json(structuredClone(AI_USAGE_POLICY));
});

const DSH_PROXY_TIMEOUT_MS = 30_000;
const DSH_STRIPPED_CLIENT_HEADERS = ['cookie', 'authorization', 'x-aiapp-session', 'x-csrf-token'] as const;

function isCrossOriginReferer(rawReferer: string | undefined, expectedOrigin: string): boolean {
  if (rawReferer === undefined) return false;
  try {
    return new URL(rawReferer).origin !== expectedOrigin;
  } catch {
    return true;
  }
}

const handleDsh: Handler<AuthRouteEnv> = async (c) => {
  if (c.env.DSH_ENABLED !== '1' || !c.env.DSH_PLATFORM_SERVICE) {
    return jsonNoStoreResponse({ error: 'NOT_FOUND' }, 404);
  }
  const upstreamUrl = new URL(c.req.url);
  if (c.req.method !== 'GET' && c.req.method !== 'HEAD') {
    const reqOrigin = c.req.header('origin');
    const crossOrigin =
      isCrossSiteFetch(c.req.header('sec-fetch-site')) ||
      (reqOrigin !== undefined
        ? reqOrigin !== upstreamUrl.origin
        : isCrossOriginReferer(c.req.header('referer'), upstreamUrl.origin));
    if (crossOrigin) {
      return jsonNoStoreResponse({ error: 'CROSS_ORIGIN_FORBIDDEN' }, 403);
    }
  }
  const user = await resolveUser(c);
  const sessionId = c.get('sessionId');
  const expiresAt = c.get('sessionExpiresAt');
  if (!user || !sessionId || !Number.isSafeInteger(expiresAt) || expiresAt! <= Date.now()) {
    return jsonNoStoreResponse({ error: 'AUTHENTICATION_REQUIRED' }, 401);
  }
  try {
    const headers = new Headers(c.req.raw.headers);
    for (const name of DSH_STRIPPED_CLIENT_HEADERS) {
      headers.delete(name);
    }
    for (const name of Array.from(headers.keys())) {
      if (name.toLowerCase().startsWith('x-domon-')) {
        headers.delete(name);
      }
    }
    headers.set('x-domon-dsh-user', user.id);
    headers.set('x-domon-dsh-session', sessionId);
    headers.set('x-domon-dsh-session-expires-at', String(expiresAt));
    headers.set('x-domon-request-id', c.get('requestId') ?? crypto.randomUUID());
    const init: RequestInit = {
      method: c.req.method,
      headers,
      redirect: 'manual',
      signal: buildTimeoutSignal(DSH_PROXY_TIMEOUT_MS, c.req.raw.signal),
    };
    if (c.req.method !== 'GET' && c.req.method !== 'HEAD' && c.req.raw.body) {
      init.body = c.req.raw.body;
    }
    const upstreamRes = await c.env.DSH_PLATFORM_SERVICE.fetch(
      new Request(`https://dsh.internal${upstreamUrl.pathname}${upstreamUrl.search}`, init),
    );
    if (upstreamRes.status === 101) {
      return upstreamRes;
    }
    if (String(upstreamRes.type) === 'opaqueredirect' || upstreamRes.status < 200 || upstreamRes.status > 599) {
      await cancelResponseBody(upstreamRes);
      return jsonNoStoreResponse({ error: 'DSH_UNEXPECTED_REDIRECT' }, 502, {
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff',
      });
    }
    const responseHeaders = new Headers(upstreamRes.headers);
    responseHeaders.set('Cache-Control', 'private, no-store');
    responseHeaders.set('X-Content-Type-Options', 'nosniff');
    if (c.req.method === 'HEAD') {
      await cancelResponseBody(upstreamRes);
      return new Response(null, {
        status: upstreamRes.status,
        statusText: upstreamRes.statusText,
        headers: responseHeaders,
      });
    }
    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: responseHeaders,
    });
  } catch {
    return jsonNoStoreResponse({ error: 'DSH_UNAVAILABLE' }, 503, {
      'Cache-Control': 'private, no-store',
    });
  }
};

dshRouter.all('/api/dsh/*', handleDsh);
dshRouter.all('/dsh/*', handleDsh);
