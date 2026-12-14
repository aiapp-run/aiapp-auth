import { oauthProvider } from '@better-auth/oauth-provider';
import type { DomonAuthBindings } from '../env';
import { isAllowedHttpOriginOrCallbackUrl } from './request-guards';

export const APP_IDENTITY_SCOPE = 'app:identity';

export async function appOAuthAuthResponse(
  request: Request,
  handle: () => Promise<Response>,
): Promise<Response> {
  const response = await handle();
  if (!/^\/api\/auth\/(?:oauth2|admin\/oauth2)(?:\/|$)/.test(new URL(request.url).pathname)) {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.set('Cache-Control', 'no-store');
  headers.set('Pragma', 'no-cache');
  headers.set('Referrer-Policy', 'no-referrer');
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function appOAuthEnabled(
  env: Pick<DomonAuthBindings, 'APP_SSO_ENABLED' | 'BETTER_AUTH_SECRET' | 'PUBLIC_BASE_URL'> | undefined,
  origin: string,
): boolean {
  if (
    env?.APP_SSO_ENABLED !== '1' ||
    !env.BETTER_AUTH_SECRET ||
    env.PUBLIC_BASE_URL !== origin ||
    !isAllowedHttpOriginOrCallbackUrl(origin)
  ) {
    return false;
  }
  try {
    return new URL(origin).origin === origin;
  } catch {
    return false;
  }
}

export function appOAuthProvider() {
  return oauthProvider({
    disableJwtPlugin: true,
    scopes: [APP_IDENTITY_SCOPE],
    grantTypes: ['authorization_code'],
    codeExpiresIn: 60,
    accessTokenExpiresIn: 300,
    storeTokens: 'hashed',
    storeClientSecret: 'encrypted',
    allowDynamicClientRegistration: false,
    allowUnauthenticatedClientRegistration: false,
    allowPublicClientPrelogin: false,
    clientPrivileges: async () => false,
    loginPage: '/auth/app-login',
    consentPage: '/auth/app-consent',
    schema: {
      oauthClient: { modelName: 'appOauthClient' },
      oauthAccessToken: { modelName: 'appOauthAccessToken' },
      oauthRefreshToken: { modelName: 'appOauthRefreshToken' },
      oauthConsent: { modelName: 'appOauthConsent' },
    },
  });
}
