import type { D1Database, IncomingRequestCfProperties } from '@cloudflare/workers-types';
import { APIError, createAuthMiddleware, getSessionFromCtx } from 'better-auth/api';
import { betterAuth, type BetterAuthOptions } from 'better-auth';
import { withCloudflare } from 'better-auth-cloudflare';
import { drizzleAdapter } from '@better-auth/drizzle-adapter';
import { eq } from 'drizzle-orm';
import { drizzle, type DrizzleD1Database } from 'drizzle-orm/d1';
import * as schema from './db/schema';
import type { DomonAuthBindings } from './env';
import { createAuthSecondaryStorage } from './lib/auth-secondary-storage';
import { dshSessionRevocationEnabled, revokeDshSession } from './lib/dsh-session';
import { appOAuthEnabled, appOAuthProvider } from './lib/oauth-provider';
import { assertManagedAppOAuthRequest, synthesizeFirstPartyOAuthConsent } from './lib/managed-clients';
import { resolveRecoveryEmailLocale, sendAuthRecoveryEmail } from './lib/recovery-email';
import { isCrossSiteFetch, isLoopbackHostname } from './lib/request-guards';
import { parseStrictAuthOrigin, resolveTrustedAuthOrigins } from './lib/trusted-origins';
import { deleteUserEmbedTickets } from './lib/web-session';

export { parseStrictAuthOrigin, resolveTrustedAuthOrigins };

const PUBLIC_SUFFIX_DISALLOWED = new Set(['localhost', 'com', 'net', 'org', 'io', 'run', 'local']);

export function resolveDomonCookieDomain(raw: string | undefined): string | null {
  if (raw === undefined || /[\x00-\x1f\x7f]/.test(raw)) return null;
  const trimmed = raw.trim().toLowerCase().replace(/^\.+/, '');
  if (trimmed.length === 0 || trimmed.length > 253) return null;
  if (/[\s\x00-\x1f\x7f:/]/.test(trimmed)) return null;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(trimmed)) return null;
  if (!trimmed.includes('.') || PUBLIC_SUFFIX_DISALLOWED.has(trimmed)) return null;
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function isLoopbackPublicBaseUrl(rawUrl: string): boolean {
  try {
    return isLoopbackHostname(new URL(rawUrl).hostname, true);
  } catch {
    return false;
  }
}

function hasOwnRecordProp<K extends PropertyKey>(
  obj: object,
  key: K,
): obj is Record<K, unknown> {
  return Object.hasOwn(obj, key);
}

export function createAuth(
  env: DomonAuthBindings | undefined,
  cf: IncomingRequestCfProperties | undefined,
  baseURL: string,
) {
  const db = drizzle(env?.DATABASE ?? ({} as D1Database), {
    schema,
    logger: false,
  }) as DrizzleD1Database<typeof schema>;

  const { plugins: cloudflarePlugins, ...cloudflareOptions } = withCloudflare(
    {
      autoDetectIpAddress: true,
      geolocationTracking: true,
      cf: cf ?? {},
      ...(env ? { d1: { db, options: { usePlural: true } } as never } : {}),
    },
    {
      emailAndPassword: {
        enabled: true,
        requireEmailVerification: false,
        resetPasswordTokenExpiresIn: 30 * 60,
        revokeSessionsOnPasswordReset: true,
        async sendResetPassword({ user, url, token }, request) {
          await sendAuthRecoveryEmail(env, {
            kind: 'password_reset',
            to: user.email,
            url,
            token,
            brandName: env?.AUTH_BRAND_NAME?.trim() || 'AI App Auth',
            locale: resolveRecoveryEmailLocale(request),
          });
        },
      },
      emailVerification: {
        sendOnSignUp: false,
        autoSignInAfterVerification: false,
        async sendVerificationEmail({ user, url, token }, request) {
          await sendAuthRecoveryEmail(env, {
            kind: 'email_verification',
            to: user.email,
            url,
            token,
            brandName: env?.AUTH_BRAND_NAME?.trim() || 'AI App Auth',
            locale: resolveRecoveryEmailLocale(request),
          });
        },
      },
      plugins: [...(appOAuthEnabled(env, baseURL) ? [appOAuthProvider() as never] : [])],
      verification: { storeInDatabase: true },
      session: {
        disableSessionRefresh: true,
        storeSessionInDatabase: true,
      },
      ...(env?.KV ? { secondaryStorage: createAuthSecondaryStorage(env.KV, env.DATABASE) } : {}),
      rateLimit: {
        enabled: Boolean(env?.KV) && !isLoopbackPublicBaseUrl(baseURL),
        window: 60,
        max: 100,
      },
    },
  );

  const cookieDomain = resolveDomonCookieDomain(env?.AUTH_COOKIE_DOMAIN);
  const trustedOrigins = resolveTrustedAuthOrigins(baseURL, env?.AUTH_TRUSTED_ORIGINS);
  const trustedOriginSet = new Set(trustedOrigins);

  return betterAuth({
    baseURL,
    trustedOrigins: [...trustedOrigins],
    secret: env?.BETTER_AUTH_SECRET,
    hooks: {
      before: createAuthMiddleware(async (ctx) => {
        if (ctx.path === '/sign-out' && env) {
          const origin = ctx.headers?.get('origin');
          if (
            isCrossSiteFetch(ctx.headers?.get('sec-fetch-site')) ||
            (origin && !trustedOriginSet.has(origin))
          ) {
            throw new APIError('FORBIDDEN', { message: 'Invalid origin' });
          }
          const current = await getSessionFromCtx(ctx);
          if (current) {
            await ctx.context.internalAdapter.deleteSession(current.session.token);
          }
        }
        if (env && appOAuthEnabled(env, baseURL)) {
          await assertManagedAppOAuthRequest(env, {
            path: ctx.path,
            query: ctx.query,
            body: ctx.body,
          });
          await synthesizeFirstPartyOAuthConsent(env, {
            path: ctx.path,
            method: ctx.method,
            query: ctx.query,
            getSession: () => getSessionFromCtx(ctx),
          });
        }
        if (ctx.path === '/update-user' && ctx.body?.name !== undefined) {
          if (
            typeof ctx.body.name !== 'string' ||
            !ctx.body.name.trim() ||
            ctx.body.name.trim().length > 80 ||
            /[\x00-\x1f\x7f-\x9f]/.test(ctx.body.name)
          ) {
            throw new APIError('BAD_REQUEST', {
              message: 'Invalid display name',
              code: 'INVALID_DISPLAY_NAME',
            });
          }
          ctx.body.name = ctx.body.name.trim();
        }
      }),
    },
    ...cloudflareOptions,
    ...(cookieDomain !== null
      ? {
          advanced: {
            ...(hasOwnRecordProp(cloudflareOptions, 'advanced') &&
            typeof cloudflareOptions.advanced === 'object' &&
            cloudflareOptions.advanced !== null
              ? cloudflareOptions.advanced
              : {}),
            crossSubDomainCookies: {
              enabled: true,
              domain: cookieDomain,
            },
          },
        }
      : {}),
    plugins: cloudflarePlugins as BetterAuthOptions['plugins'],
    databaseHooks: {
      session: {
        delete: {
          before: async (session) => {
            if (!env) return;
            await db.batch([
              db
                .delete(schema.appOauthAccessTokens)
                .where(eq(schema.appOauthAccessTokens.sessionId, session.id)),
              db
                .delete(schema.appOauthRefreshTokens)
                .where(eq(schema.appOauthRefreshTokens.sessionId, session.id)),
            ]);
            await deleteUserEmbedTickets(env.DATABASE, session.userId);
            if (dshSessionRevocationEnabled(env)) {
              try {
                await revokeDshSession(env, session.userId, session.id);
              } catch {
                throw new APIError('SERVICE_UNAVAILABLE', {
                  message: 'Session revocation unavailable',
                  code: 'DSH_REVOCATION_UNAVAILABLE',
                });
              }
            }
          },
        },
      },
    },
    ...(env
      ? {}
      : {
          database: drizzleAdapter({} as D1Database, {
            provider: 'sqlite',
            usePlural: true,
            schema,
          }),
        }),
  });
}

export type DomonAuth = ReturnType<typeof createAuth>;
