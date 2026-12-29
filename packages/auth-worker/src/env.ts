import type { D1Database, Fetcher, KVNamespace, RateLimit } from '@cloudflare/workers-types';

export interface DomonAuthBindings {
  DATABASE: D1Database;
  KV?: KVNamespace;
  ASSETS?: Fetcher;
  BETTER_AUTH_SECRET: string;
  PUBLIC_BASE_URL: string;
  AUTH_TRUSTED_ORIGINS?: string;
  APP_SSO_ENABLED?: string;
  STORE_OAUTH_CLIENT_SOURCES?: string;
  STORE_OAUTH_CALLBACKS?: string;
  DSH_OAUTH_CLIENT_SOURCES?: string;
  DSH_OAUTH_CALLBACKS?: string;
  GITCELL_OAUTH_CLIENT_SOURCES?: string;
  GITCELL_OAUTH_CALLBACKS?: string;
  COMFYUI_OAUTH_CLIENT_SOURCES?: string;
  COMFYUI_OAUTH_CALLBACKS?: string;
  DSH_ENABLED?: string;
  DSH_PLATFORM_SERVICE?: Fetcher;
  AUTH_BRAND_NAME?: string;
  AUTH_BRAND_SUBTITLE?: string;
  AUTH_BRAND_ACCENT?: string;
  AUTH_BRAND_TERMS_URL?: string;
  AUTH_BRAND_PRIVACY_URL?: string;
  COMPLIANCE_HUB_ORIGIN?: string;
  AUTH_SUPPORT_EMAIL?: string;
  AUTH_OPERATOR_NAME?: string;
  AUTH_OPERATOR_ADDRESS?: string;
  AUTH_COOKIE_DOMAIN?: string;
  RESEND_API_KEY?: string;
  AUTH_EMAIL_FROM?: string;
  RESEND_API_BASE?: string;
  WRITE_RATE_LIMITER?: RateLimit;
  POLL_RATE_LIMITER?: RateLimit;
  EMBED_TICKET_REDEEM_SECRET?: string;
}

export interface AppVariables {
  requestId: string;
  userId?: string;
  sessionId?: string;
  sessionExpiresAt?: number;
}

export interface AppEnv {
  Bindings: DomonAuthBindings;
  Variables: AppVariables;
}
