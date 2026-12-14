import { Hono, type Handler } from 'hono';
import { buildTimeoutSignal, computeWeakEtag, jsonNoStoreResponse, matchesIfNoneMatch } from '../lib/request-guards';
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

const handleDsh: Handler<AuthRouteEnv> = async (c) => {
  if (c.env.DSH_ENABLED !== '1' || !c.env.DSH_PLATFORM_SERVICE) {
    return jsonNoStoreResponse({ error: 'NOT_FOUND' }, 404);
  }
  const user = await resolveUser(c);
  const sessionId = c.get('sessionId');
  const expiresAt = c.get('sessionExpiresAt');
  if (!user || !sessionId || !Number.isSafeInteger(expiresAt) || expiresAt! <= Date.now()) {
    return jsonNoStoreResponse({ error: 'AUTHENTICATION_REQUIRED' }, 401);
  }
  try {
    const upstreamUrl = new URL(c.req.url);
    const headers = new Headers(c.req.raw.headers);
    headers.set('x-domon-dsh-user', user.id);
    headers.set('x-domon-dsh-session', sessionId);
    headers.set('x-domon-dsh-session-expires-at', String(expiresAt));
    headers.set('x-domon-request-id', c.get('requestId'));
    const init: RequestInit = {
      method: c.req.method,
      headers,
      redirect: 'manual',
      signal: buildTimeoutSignal(DSH_PROXY_TIMEOUT_MS, c.req.raw.signal),
    };
    if (c.req.method !== 'GET' && c.req.method !== 'HEAD' && c.req.raw.body) {
      init.body = c.req.raw.body;
    }
    return await c.env.DSH_PLATFORM_SERVICE.fetch(
      new Request(`https://dsh.internal${upstreamUrl.pathname}${upstreamUrl.search}`, init),
    );
  } catch {
    return jsonNoStoreResponse({ error: 'DSH_UNAVAILABLE' }, 503, {
      'Cache-Control': 'private, no-store',
    });
  }
};

dshRouter.all('/api/dsh/*', handleDsh);
dshRouter.all('/dsh/*', handleDsh);
