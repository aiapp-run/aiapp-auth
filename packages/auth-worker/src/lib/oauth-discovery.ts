import { oauthProviderAuthServerMetadata } from '@better-auth/oauth-provider';
import type { DomonAuthBindings } from '../env';
import { createAuth } from '../auth';
import { appOAuthEnabled } from './oauth-provider';
import { jsonNoStoreResponse } from './request-guards';

export const APP_OAUTH_DISCOVERY_PATHS = [
  '/.well-known/oauth-authorization-server/api/auth',
  '/.well-known/oauth-authorization-server',
  '/api/auth/.well-known/oauth-authorization-server',
] as const;

export async function appOAuthDiscoveryResponse(
  request: Request,
  env: DomonAuthBindings,
): Promise<Response> {
  const url = new URL(request.url);
  const headers = new Headers({
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
  });
  const fail = (status: number, error: string, extraHeaders?: Record<string, string>) =>
    jsonNoStoreResponse(request.method === 'HEAD' ? null : { error }, status, {
      Pragma: 'no-cache',
      'Referrer-Policy': 'no-referrer',
      ...extraHeaders,
    });

  if (
    !APP_OAUTH_DISCOVERY_PATHS.some((path) => path === url.pathname) ||
    url.search ||
    !appOAuthEnabled(env, url.origin)
  ) {
    return fail(404, 'NOT_FOUND');
  }
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return fail(405, 'METHOD_NOT_ALLOWED', { Allow: 'GET, HEAD' });
  }

  try {
    const auth = createAuth(env, undefined, url.origin);
    const response = await oauthProviderAuthServerMetadata(auth as never, { headers })(request);
    return request.method === 'HEAD'
      ? new Response(null, { status: response.status, headers: response.headers })
      : response;
  } catch {
    return fail(503, 'DISCOVERY_UNAVAILABLE');
  }
}
