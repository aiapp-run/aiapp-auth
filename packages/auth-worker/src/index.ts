import { Hono } from 'hono';
import { HTTPException } from 'hono/http-exception';
import { createAuth } from './auth';
import type { DomonAuthBindings } from './env';
import {
  resolveAuthBrandPayload,
  resolveAuthCanonicalOrigin,
  resolveAuthLegalCanonicalUrl,
  resolveExplicitAuthLegalLocale,
  safeComplianceHubOrigin,
  type AuthLegalLocale,
} from './lib/brand';
import { appOAuthAuthResponse } from './lib/oauth-provider';
import {
  acceptsMediaType,
  hasDuplicateAuthCookie,
  isCrossSiteFetch,
  isFormUrlEncodedContentType,
  isJsonContentType,
  jsonNoStoreResponse,
  methodNotAllowedResponse,
  notAcceptableResponse,
  validateContentLength,
  validateQueryParams,
  validateRequestHeaders,
} from './lib/request-guards';
import type { AuthRouteEnv } from './lib/web-session';
import { appIdentityRouter } from './routes/app-identity';
import { authUiRouter } from './routes/auth-ui';
import { dshRouter } from './routes/dsh';
import { dshConfigSnapshotRouter } from './routes/dsh-config-snapshot';
import { productAuthRouter } from './routes/product-auth';

export type { DomonAuthBindings, AppEnv, AppVariables } from './env';
export {
  createAuth,
  parseStrictAuthOrigin,
  resolveTrustedAuthOrigins,
  type DomonAuth,
} from './auth';
export {
  APP_IDENTITY_SCOPE,
  appOAuthAuthResponse,
  appOAuthEnabled,
  appOAuthProvider,
} from './lib/oauth-provider';
export {
  assertManagedAppOAuthRequest,
  ensureManagedOAuthClient,
  managedClientRegistrationSecret,
  managedOAuthClientId,
  parseManagedClientId,
  readManagedOAuthClient,
  synthesizeFirstPartyOAuthConsent,
  type ManagedAppFamily,
  type ManagedOAuthClient,
} from './lib/managed-clients';
export {
  createAiappSessionVerifier,
  type AiappSessionVerifierOptions,
  type AiappVerifiedUser,
} from './verify-session';

export function readRequestCf(raw: unknown): Parameters<typeof createAuth>[1] {
  if (raw instanceof Request) {
    const cf = raw.cf;
    if (typeof cf === 'object' && cf !== null && !Array.isArray(cf)) {
      return cf as Parameters<typeof createAuth>[1];
    }
  }
  return undefined;
}

const BASE_SECURITY_HEADERS: readonly (readonly [string, string])[] = [
  ['x-content-type-options', 'nosniff'],
  ['x-frame-options', 'DENY'],
  ['referrer-policy', 'no-referrer'],
];

function isJsonApiRoute(pathname: string): boolean {
  return (
    pathname === '/health' ||
    pathname === '/api/usage/ai-policy' ||
    pathname === '/api/dsh/config-snapshot' ||
    pathname.startsWith('/api/dsh/config-snapshot/') ||
    pathname.startsWith('/api/app-identity/') ||
    pathname === '/api/auth/session' ||
    pathname === '/api/auth/brand' ||
    pathname === '/api/auth/sessions' ||
    pathname.startsWith('/api/auth/sessions/') ||
    pathname === '/api/auth/token' ||
    pathname === '/api/auth/embed-ticket' ||
    pathname === '/api/auth/embed-ticket/redeem' ||
    pathname === '/api/auth/oauth2/token' ||
    pathname === '/api/auth/oauth2/revoke' ||
    pathname === '/.well-known/oauth-authorization-server' ||
    pathname === '/.well-known/oauth-authorization-server/api/auth' ||
    pathname === '/api/auth/.well-known/oauth-authorization-server'
  );
}

function isSensitiveApiPath(pathname: string): boolean {
  if (pathname === '/api/auth/brand') return false;
  return (
    pathname === '/api/auth' ||
    pathname.startsWith('/api/auth/') ||
    pathname === '/api/app-identity' ||
    pathname.startsWith('/api/app-identity/')
  );
}

function applySecurityHeaders(res: Response, pathname: string): Response {
  const needsNoStore =
    isSensitiveApiPath(pathname) || (res.status >= 400 && !res.headers.has('cache-control'));
  const entries = needsNoStore
    ? [...BASE_SECURITY_HEADERS, ['cache-control', 'no-store'] as const]
    : BASE_SECURITY_HEADERS;

  try {
    for (const [name, value] of entries) {
      res.headers.set(name, value);
    }
    return res;
  } catch {
    const headers = new Headers(res.headers);
    for (const [name, value] of entries) {
      headers.set(name, value);
    }
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  }
}

const MAX_REQUEST_PATHNAME_LENGTH = 2048;

function isSafeRequestPathname(pathname: string): boolean {
  if (pathname.length > MAX_REQUEST_PATHNAME_LENGTH) return false;
  if (/%(?:25|2e|5c|0[0-9a-f]|1[0-9a-f]|7f)/i.test(pathname)) return false;
  let current = pathname;
  for (let round = 0; round < 4; round += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return false;
    }
    if (next.length > MAX_REQUEST_PATHNAME_LENGTH || /[\u0000-\u001f\u007f\\]/.test(next)) {
      return false;
    }
    if (next.split('/').some((seg) => seg === '.' || seg === '..')) {
      return false;
    }
    if (next === current) {
      return !next.includes('%');
    }
    current = next;
  }
  return !current.includes('%');
}

const LOG_SECRET_REDACT_RE =
  /\b(?:Bearer\s+[A-Za-z0-9._-]+|sk-(?:ant-)?[A-Za-z0-9_-]{6,})\b|https?:\/\/[^\s/@]+:[^\s/@]+@/gi;

function redactErrorForLog(error: unknown): string {
  const raw = error instanceof Error ? error.message : String(error);
  return raw.replace(LOG_SECRET_REDACT_RE, '[redacted]').slice(0, 256);
}

export function createDomonAuthApp() {
  const app = new Hono<AuthRouteEnv>();

  app.use('*', async (c, next) => {
    const requestUrl = new URL(c.req.url);
    const pathname = requestUrl.pathname;
    if (!isSafeRequestPathname(pathname)) {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'INVALID_REQUEST_PATH' }, 400),
        pathname,
      );
    }
    const headerStatus = validateRequestHeaders(c.req.raw.headers);
    if (headerStatus === 'invalid') {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'INVALID_REQUEST_HEADERS' }, 400),
        pathname,
      );
    }
    if (headerStatus === 'too_large') {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'REQUEST_HEADER_FIELDS_TOO_LARGE' }, 431),
        pathname,
      );
    }
    const reqOriginHeader = c.req.header('origin');
    const secFetchSite = c.req.header('sec-fetch-site');
    const isCrossOrigin =
      isCrossSiteFetch(secFetchSite) ||
      (reqOriginHeader !== undefined && reqOriginHeader !== requestUrl.origin);
    if (
      isCrossOrigin &&
      ((c.req.method === 'OPTIONS' && pathname.startsWith('/api/')) ||
        (c.req.method !== 'GET' &&
          c.req.method !== 'HEAD' &&
          (pathname === '/api/dsh' ||
            pathname.startsWith('/api/dsh/') ||
            pathname === '/dsh' ||
            pathname.startsWith('/dsh/'))))
    ) {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'CROSS_ORIGIN_FORBIDDEN' }, 403),
        pathname,
      );
    }
    if (
      (pathname === '/health' ||
        pathname === '/auth' ||
        pathname === '/account' ||
        pathname.startsWith('/account/') ||
        pathname.startsWith('/auth/account') ||
        pathname === '/api/dsh' ||
        pathname.startsWith('/api/dsh/') ||
        pathname.startsWith('/api/app-identity/') ||
        pathname === '/api/auth/session' ||
    pathname === '/api/auth/brand' ||
        pathname === '/api/auth/sessions' ||
        pathname.startsWith('/api/auth/sessions/') ||
        pathname === '/api/auth/token' ||
        pathname === '/api/auth/embed-ticket' ||
        pathname === '/api/auth/embed-ticket/redeem' ||
        pathname === '/api/usage/ai-policy') &&
      !validateQueryParams(requestUrl)
    ) {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'INVALID_QUERY_PARAMS' }, 400),
        pathname,
      );
    }
    if (isJsonApiRoute(pathname) && !acceptsMediaType(c.req.header('accept'), 'application/json')) {
      return applySecurityHeaders(notAcceptableResponse(c.req.method), pathname);
    }
    if (hasDuplicateAuthCookie(c.req.header('cookie'))) {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'INVALID_COOKIE' }, 400),
        pathname,
      );
    }
    if (
      (c.req.method === 'POST' ||
        c.req.method === 'PUT' ||
        c.req.method === 'PATCH' ||
        c.req.method === 'DELETE') &&
      (isSensitiveApiPath(pathname) ||
        pathname === '/api/dsh/config-snapshot' ||
        pathname.startsWith('/api/dsh/config-snapshot/'))
    ) {
      const maxBytes =
        pathname === '/api/dsh/config-snapshot' || pathname.startsWith('/api/dsh/config-snapshot/')
          ? 96 * 1024
          : 64 * 1024;
      const lenStatus = validateContentLength(c.req.header('content-length'), maxBytes);
      if (lenStatus === 'invalid') {
        return applySecurityHeaders(
          jsonNoStoreResponse({ error: 'INVALID_CONTENT_LENGTH' }, 400),
          pathname,
        );
      }
      if (lenStatus === 'too_large') {
        return applySecurityHeaders(
          jsonNoStoreResponse({ error: 'PAYLOAD_TOO_LARGE' }, 413),
          pathname,
        );
      }
    }
    const requestId = c.req.header('x-request-id') ?? crypto.randomUUID();
    c.set('requestId', requestId);
    const origin = c.env.PUBLIC_BASE_URL || new URL(c.req.url).origin;
    const cf = readRequestCf(c.req.raw);
    c.set('auth', createAuth(c.env, cf, origin));
    await next();
    c.res = applySecurityHeaders(c.res, pathname);
  });

  app.onError((error, c) => {
    const pathname = new URL(c.req.url).pathname;
    if (error instanceof HTTPException) {
      if (error.res !== undefined) {
        return applySecurityHeaders(error.res, pathname);
      }
      console.error('[aiapp-auth-worker] HTTPException:', redactErrorForLog(error));
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'REQUEST_FAILED' }, error.status),
        pathname,
      );
    }
    console.error('[aiapp-auth-worker] unhandled error:', redactErrorForLog(error));
    return applySecurityHeaders(jsonNoStoreResponse({ error: 'INTERNAL_ERROR' }, 500), pathname);
  });

  app.on(['GET', 'HEAD'], '/health', (c) => {
    c.header('Cache-Control', 'no-store');
    if (c.req.method === 'HEAD') {
      return c.body(null, 200, { 'content-type': 'application/json; charset=UTF-8' });
    }
    return c.json({ ok: true, service: 'aiapp-auth-worker' });
  });
  app.all('/health', () => methodNotAllowedResponse(['GET', 'HEAD']));

function escapeLegalHtml(raw: string): string {
  return raw
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function readAuthLocaleCookie(cookieHeader: string | undefined): 'zh-CN' | 'en' | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    if (part.slice(0, eq).trim() !== 'aiapp_locale') continue;
    const val = part.slice(eq + 1).trim().toLowerCase();
    if (val === 'zh' || val.startsWith('zh-')) return 'zh-CN';
    if (val === 'en' || val.startsWith('en-')) return 'en';
  }
  return null;
}

function resolveAuthLegalLocale(
  reqUrl: URL,
  acceptLangHeader: string | undefined,
  cookieHeader?: string | undefined,
): AuthLegalLocale {
  const fromQuery = resolveExplicitAuthLegalLocale(reqUrl);
  if (fromQuery !== null) return fromQuery;
  const fromCookie = readAuthLocaleCookie(cookieHeader);
  if (fromCookie !== null) return fromCookie;
  return (acceptLangHeader ?? '').toLowerCase().includes('zh') ? 'zh-CN' : 'en';
}

interface AuthLegalRenderOptions {
  readonly brandName: string;
  readonly locale: AuthLegalLocale;
  readonly baseUrl: string;
  readonly canonicalUrl: string;
  readonly hubOrigin?: string | undefined;
  readonly supportEmail?: string | undefined;
  readonly operatorName?: string | undefined;
  readonly operatorAddress?: string | undefined;
}

function readSafeLegalField(raw: string | undefined, maxLen: number): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    return undefined;
  }
  return trimmed;
}

const SAFE_SUPPORT_EMAIL_RE = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;

function readSafeSupportEmail(raw: string | undefined): string | undefined {
  const trimmed = readSafeLegalField(raw, 254);
  if (!trimmed || !SAFE_SUPPORT_EMAIL_RE.test(trimmed)) return undefined;
  return trimmed;
}

function renderAuthLegalHtml(
  kind: 'terms' | 'privacy',
  opts: AuthLegalRenderOptions,
): string {
  const { brandName, locale, baseUrl, canonicalUrl, hubOrigin, supportEmail, operatorName, operatorAddress } = opts;
  const isZh = locale === 'zh-CN';
  const safeEmail = readSafeSupportEmail(supportEmail);
  const hasContactChannel = Boolean(safeEmail || hubOrigin);
  const title =
    kind === 'terms'
      ? isZh
        ? `${brandName} 服务条款`
        : `${brandName} Terms of Service`
      : isZh
        ? `${brandName} 隐私政策`
        : `${brandName} Privacy Policy`;
  const heading = escapeLegalHtml(title);
  const operatorLineHtml = isZh
    ? operatorName
      ? `运营主体：${escapeLegalHtml(operatorName)}${operatorAddress ? `（注册地址：${escapeLegalHtml(operatorAddress)}）` : ''}`
      : '运营主体：独立部署的身份认证实例（由当前部署方负责运营与合规）'
    : operatorName
      ? `Operating entity: ${escapeLegalHtml(operatorName)}${operatorAddress ? ` (Address: ${escapeLegalHtml(operatorAddress)})` : ''}`
      : 'Operating entity: Self-hosted identity instance (operated by the deploying organization)';
  const emailLinkHtml = safeEmail
    ? safeEmail.toLowerCase().endsWith('.local')
      ? escapeLegalHtml(safeEmail) + (isZh ? '（沙箱示例，不接收邮件。请勿发送敏感资料。）' : ' (sandbox example; this address does not receive email. Do not send sensitive information.)')
      : `<a href="mailto:${escapeLegalHtml(safeEmail)}">${escapeLegalHtml(safeEmail)}</a>`
    : '';
  const hubSupportLinkHtml = hubOrigin
    ? `<a href="${escapeLegalHtml(`${hubOrigin}/support?lang=${isZh ? 'zh' : 'en'}`)}">${isZh ? '支持与合规中心' : 'Support &amp; Compliance Center'}</a>`
    : '';
  const contactLineHtml = isZh
    ? emailLinkHtml && hubSupportLinkHtml
      ? `支持与隐私联系：${emailLinkHtml} · ${hubSupportLinkHtml}`
      : emailLinkHtml
        ? `支持与隐私联系邮箱：${emailLinkHtml}`
        : hubSupportLinkHtml
          ? `支持与隐私合规入口：${hubSupportLinkHtml}`
          : '支持与隐私联系：当前自托管实例尚未配置对外支持邮箱或合规中心；部署运营方可通过环境变量 <code>AUTH_SUPPORT_EMAIL</code> 或 <code>COMPLIANCE_HUB_ORIGIN</code> 配置实际联系渠道'
    : emailLinkHtml && hubSupportLinkHtml
      ? `Support &amp; privacy contact: ${emailLinkHtml} · ${hubSupportLinkHtml}`
      : emailLinkHtml
        ? `Support &amp; privacy contact: ${emailLinkHtml}`
        : hubSupportLinkHtml
          ? `Support &amp; privacy inquiries: ${hubSupportLinkHtml}`
          : 'Support &amp; privacy contact: Not configured on this self-hosted deployment; the deployment operator configures the support channel via <code>AUTH_SUPPORT_EMAIL</code> and/or <code>COMPLIANCE_HUB_ORIGIN</code>';
  const hubLinkLabel =
    kind === 'terms'
      ? isZh
        ? '查看平台服务条款'
        : 'View Platform Terms'
      : isZh
        ? '查看平台隐私政策'
        : 'View Platform Privacy Policy';
  const hubLinkHtml = hubOrigin
    ? isZh
      ? `<p class="hub-banner">完整平台商户条款、退款与合规文档请参阅：<a href="${escapeLegalHtml(`${hubOrigin}/${kind}?lang=zh`)}">${hubLinkLabel}</a></p>`
      : `<p class="hub-banner">For full platform merchant terms, refund, and compliance disclosures, see: <a href="${escapeLegalHtml(`${hubOrigin}/${kind}?lang=en`)}">${hubLinkLabel}</a></p>`
    : '';

  const sections: readonly { readonly h2: string; readonly pHtml: string; readonly plainText?: string }[] =
    kind === 'terms'
      ? isZh
        ? [
            {
              h2: '1. 服务范围与账号责任',
              plainText: `${brandName} 提供统一身份认证、OAuth2/PKCE 应用授权与活跃会话管理。您须年满 13 周岁（或达到所在司法管辖区规定的更高最低使用年龄，并在适用法律要求时获得父母或法定监护人同意）方可使用本认证服务；本服务不面向 13 周岁以下儿童提供。使用本服务即表示您同意妥善保管登录凭证、不实施未授权访问或撞库攻击，并在授权第三方 AI 应用时核对所请求权限（如 app:identity）。`,
              pHtml: escapeLegalHtml(
                `${brandName} 提供统一身份认证、OAuth2/PKCE 应用授权与活跃会话管理。您须年满 13 周岁（或达到所在司法管辖区规定的更高最低使用年龄，并在适用法律要求时获得父母或法定监护人同意）方可使用本认证服务；本服务不面向 13 周岁以下儿童提供。使用本服务即表示您同意妥善保管登录凭证、不实施未授权访问或撞库攻击，并在授权第三方 AI 应用时核对所请求权限（如 app:identity）。`,
              ),
            },
            {
              h2: '2. 授权管理与安全终止',
              pHtml: escapeLegalHtml(
                '您可随时在登录后进入账户管理页（/auth/apps）查看并撤销已授权应用或登出所有活跃会话。如发现欺诈、凭证滥用或危害平台安全的行为，运营方有权立即吊销会话并暂停账号访问。',
              ),
            },
            {
              h2: '3. 主体与联系方式',
              pHtml: `${operatorLineHtml}。${contactLineHtml}。`,
            },
          ]
        : [
            {
              h2: '1. Scope, Eligibility & Account Responsibilities',
              plainText: `${brandName} provides unified authentication, OAuth2/PKCE app authorization, and active session management. You must be at least 13 years old (or the higher minimum age required in your jurisdiction, with parental or legal guardian consent where required by law) to use this service; this service is not directed to children under 13. By using this service, you agree to safeguard credentials against unauthorized access or abuse and to review requested permission scopes (such as app:identity) before authorizing AI Apps.`,
              pHtml: escapeLegalHtml(
                `${brandName} provides unified authentication, OAuth2/PKCE app authorization, and active session management. You must be at least 13 years old (or the higher minimum age required in your jurisdiction, with parental or legal guardian consent where required by law) to use this service; this service is not directed to children under 13. By using this service, you agree to safeguard credentials against unauthorized access or abuse and to review requested permission scopes (such as app:identity) before authorizing AI Apps.`,
              ),
            },
            {
              h2: '2. Authorization Control & Security Enforcement',
              pHtml: escapeLegalHtml(
                'You may review connected apps, revoke OAuth2 grants, or sign out all active sessions at any time in account settings (/auth/apps). We may suspend access or revoke sessions for fraud, credential abuse, or security threats.',
              ),
            },
            {
              h2: '3. Operator & Contact',
              pHtml: `${operatorLineHtml}. ${contactLineHtml}.`,
            },
          ]
      : isZh
        ? [
            {
              h2: '1. 数据最小化处理范围与 Cookie 说明',
              plainText: `${brandName} 仅在身份验证、会话安全、密码找回与应用授权确认所需的最小范围内处理账号邮箱、加密口令摘要、会话标识及授权记录，绝不出售个人数据。仅使用维持登录态所需的必要 HttpOnly Cookie 与语言偏好 Cookie（aiapp_locale），无广告追踪。`,
              pHtml: escapeLegalHtml(
                `${brandName} 仅在身份验证、会话安全、密码找回与应用授权确认所需的最小范围内处理账号邮箱、加密口令摘要、会话标识及授权记录，绝不出售个人数据。仅使用维持登录态所需的必要 HttpOnly Cookie 与语言偏好 Cookie（aiapp_locale），无广告追踪。`,
              ),
            },
            {
              h2: '2. 数据留存与您的权利（GDPR / CCPA / PIPL）',
              pHtml: escapeLegalHtml(
                hasContactChannel
                  ? '账户与授权记录在账户存续期间保留；您可随时登录 /auth/apps 撤销已授权应用及活跃会话。如需导出或删除个人数据，请通过下方联系方式提交请求，经核验后将在 15 个工作日内处理（法定安全审计留存除外）。'
                  : '账户与授权记录在账户存续期间保留；您可随时登录 /auth/apps 撤销已授权应用及活跃会话。经核验的数据导出或删除请求由部署运营方在 15 个工作日内处理（法定安全审计留存除外）。',
              ),
            },
            {
              h2: '3. 数据控制者与联系方式',
              pHtml: `${operatorLineHtml}。${contactLineHtml}。`,
            },
          ]
        : [
            {
              h2: '1. Minimal Data Processing & Strictly Necessary Cookies',
              plainText: `${brandName} processes only the minimum account email, salted password hash, session identifiers, and OAuth2 consent records required for sign-in, session security, and app authorization. We never sell or share personal data for advertising. Only strictly necessary HttpOnly session cookies and locale preference cookies (aiapp_locale) are used.`,
              pHtml: escapeLegalHtml(
                `${brandName} processes only the minimum account email, salted password hash, session identifiers, and OAuth2 consent records required for sign-in, session security, and app authorization. We never sell or share personal data for advertising. Only strictly necessary HttpOnly session cookies and locale preference cookies (aiapp_locale) are used.`,
              ),
            },
            {
              h2: '2. Retention & Your Rights (GDPR / CCPA / PIPL)',
              pHtml: escapeLegalHtml(
                hasContactChannel
                  ? 'Account and consent records are retained while your account remains active. You may revoke app authorizations and active sessions directly at /auth/apps at any time. To request data export or erasure, use the contact channel below; verified requests are fulfilled within 15 business days subject to statutory security/audit retention.'
                  : 'Account and consent records are retained while your account remains active. You may revoke app authorizations and active sessions directly at /auth/apps at any time. Verified data export or erasure requests are fulfilled by the deploying operator within 15 business days subject to statutory security/audit retention.',
              ),
            },
            {
              h2: '3. Data Controller & Contact',
              pHtml: `${operatorLineHtml}. ${contactLineHtml}.`,
            },
          ];

  const escapedDesc = escapeLegalHtml((sections[0]!.plainText ?? '').slice(0, 200));
  const escapedCanonical = escapeLegalHtml(canonicalUrl);
  const escapedBaseUrl = escapeLegalHtml(baseUrl);
  const backLabel = isZh ? '← 返回登录' : '← Back to Sign In';
  const accountLabel = isZh ? '账户与已授权应用' : 'Account & Connected Apps';
  const otherHref = kind === 'terms' ? `/privacy?lang=${locale}` : `/terms?lang=${locale}`;
  const otherLabel =
    kind === 'terms' ? (isZh ? '隐私政策' : 'Privacy Policy') : isZh ? '服务条款' : 'Terms of Service';
  const toggleHref = `/${kind}?lang=${isZh ? 'en' : 'zh-CN'}`;
  const toggleLabel = isZh ? 'English' : '中文';
  const effectiveLabel = isZh ? '生效日期：2026-01-01' : 'Effective Date: 2026-01-01';
  const sectionsHtml = sections
    .map((s) => `<section class="card"><h2>${escapeLegalHtml(s.h2)}</h2><p>${s.pHtml}</p></section>`)
    .join('\n  ');
  const enAlt = escapeLegalHtml(`${baseUrl}?lang=en`);
  const zhAlt = escapeLegalHtml(`${baseUrl}?lang=zh-CN`);
  const ogImage = (() => {
    try {
      return escapeLegalHtml(`${new URL(baseUrl).origin}/og-image.svg`);
    } catch {
      return '';
    }
  })();
  return `<!doctype html>
<html lang="${locale}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%232563EB'/%3E%3Ctext x='16' y='22' text-anchor='middle' font-family='system-ui,sans-serif' font-weight='700' font-size='17' fill='%23FFFFFF'%3EA%3C/text%3E%3C/svg%3E" />
  <title>${heading}</title>
  <meta name="description" content="${escapedDesc}" />
  <meta name="robots" content="index, follow" />
  <link rel="canonical" href="${escapedCanonical}" />
  <link rel="alternate" hreflang="en" href="${enAlt}" />
  <link rel="alternate" hreflang="zh-CN" href="${zhAlt}" />
  <link rel="alternate" hreflang="x-default" href="${escapedBaseUrl}" />
  <meta property="og:type" content="website" />
  <meta property="og:title" content="${heading}" />
  <meta property="og:description" content="${escapedDesc}" />
  <meta property="og:url" content="${escapedCanonical}" />
  ${ogImage ? `<meta property="og:image" content="${ogImage}" />\n  <meta name="twitter:image" content="${ogImage}" />` : ''}
  <meta name="twitter:card" content="summary" />
  <meta name="twitter:title" content="${heading}" />
  <meta name="twitter:description" content="${escapedDesc}" />
  <style>
    :root { color-scheme: light dark; }
    *, *::before, *::after { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; max-width: 760px; margin-inline: auto; padding: 36px 20px; line-height: 1.7; background: #f8fafc; color: #0f172a; }
    main { max-width: 100%; overflow-wrap: anywhere; word-break: break-word; }
    h1, h2 { max-width: 100%; overflow-wrap: anywhere; word-break: break-word; }
    a { color: #1d4ed8; text-decoration: none; font-weight: 500; overflow-wrap: anywhere; word-break: break-word; max-width: 100%; }
    a:hover { text-decoration: underline; }
    p { overflow-wrap: anywhere; word-break: break-word; max-width: 100%; }
    .meta { color: #475569; font-size: 0.9rem; margin-top: -6px; margin-bottom: 18px; }
    .hub-banner { padding: 12px 16px; border-radius: 10px; border: 1px solid rgba(37, 99, 235, 0.35); background: rgba(37, 99, 235, 0.08); margin-bottom: 16px; overflow-wrap: anywhere; word-break: break-word; max-width: 100%; }
    .card { padding: 18px 20px; border-radius: 10px; border: 1px solid rgba(148, 163, 184, 0.35); margin-bottom: 14px; overflow-wrap: anywhere; word-break: break-word; max-width: 100%; }
    .card h2 { margin: 0 0 8px; font-size: 1.05rem; }
    .card p { margin: 0; overflow-wrap: anywhere; word-break: break-word; max-width: 100%; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88em; overflow-wrap: anywhere; word-break: break-word; max-width: 100%; }
    nav { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px; font-size: 0.92rem; max-width: 100%; }
    @media (prefers-color-scheme: dark) {
      body { background: #0b1120; color: #f1f5f9; }
      a { color: #60a5fa; }
      .meta { color: #94a3b8; }
      .hub-banner { border-color: rgba(96, 165, 250, 0.45); background: rgba(59, 130, 246, 0.14); }
      .card { background: #111827; border-color: #1e293b; }
    }
  </style>
</head>
<body>
  <main>
    <nav aria-label="Legal navigation"><a href="/auth?lang=${locale}">${escapeLegalHtml(backLabel)}</a><a href="/auth/apps?lang=${locale}">${escapeLegalHtml(accountLabel)}</a><a href="${escapeLegalHtml(otherHref)}">${escapeLegalHtml(otherLabel)}</a><a href="${escapeLegalHtml(toggleHref)}">${escapeLegalHtml(toggleLabel)}</a></nav>
    <h1>${heading}</h1>
    <p class="meta">${escapeLegalHtml(effectiveLabel)}</p>
    ${hubLinkHtml}
    ${sectionsHtml}
  </main>
</body>
</html>`;
}

  app.on(['GET', 'HEAD'], '/api/auth/brand', (c) => {
    c.header('Cache-Control', 'public, max-age=300');
    if (c.req.method === 'HEAD') {
      return c.body(null, 200, { 'content-type': 'application/json; charset=UTF-8' });
    }
    return c.json(resolveAuthBrandPayload(c.env));
  });
  app.all('/api/auth/brand', () => methodNotAllowedResponse(['GET', 'HEAD']));

  for (const legalKind of ['terms', 'privacy'] as const) {
    const routePath = `/${legalKind}`;
    app.on(['GET', 'HEAD'], routePath, (c) => {
      const reqUrl = new URL(c.req.url);
      const rawName = c.env.AUTH_BRAND_NAME?.trim() ?? '';
      const brandName = rawName.length > 0 && rawName.length <= 80 ? rawName : 'AI App Auth';
      const cookieHeader = c.req.header('cookie');
      const cookieLocale = readAuthLocaleCookie(cookieHeader);
      const locale = resolveAuthLegalLocale(reqUrl, c.req.header('accept-language'), cookieHeader);
      const canonicalOrigin = resolveAuthCanonicalOrigin(
        reqUrl,
        c.env.PUBLIC_BASE_URL,
        c.req.raw.headers,
        c.env.AUTH_TRUSTED_ORIGINS,
      );
      const { baseUrl, canonicalUrl } = resolveAuthLegalCanonicalUrl(canonicalOrigin, legalKind, reqUrl);
      const html = renderAuthLegalHtml(legalKind, {
        brandName,
        locale,
        baseUrl,
        canonicalUrl,
        hubOrigin: safeComplianceHubOrigin(c.env.COMPLIANCE_HUB_ORIGIN),
        supportEmail: readSafeLegalField(c.env.AUTH_SUPPORT_EMAIL, 254),
        operatorName: readSafeLegalField(c.env.AUTH_OPERATOR_NAME, 160),
        operatorAddress: readSafeLegalField(c.env.AUTH_OPERATOR_ADDRESS, 280),
      });
      const headers: Record<string, string> = {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': cookieLocale !== null ? 'private, no-store' : 'public, max-age=300',
        link: `<${canonicalUrl}>; rel="canonical"`,
        vary: 'Accept-Language, Cookie',
        'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      };
      return c.req.method === 'HEAD' ? c.body(null, 200, headers) : c.body(html, 200, headers);
    });
    app.all(routePath, () => methodNotAllowedResponse(['GET', 'HEAD']));
  }

  app.on(['GET', 'HEAD'], '/robots.txt', (c) => {
    const reqUrl = new URL(c.req.url);
    const canonicalOrigin = resolveAuthCanonicalOrigin(
      reqUrl,
      c.env.PUBLIC_BASE_URL,
      c.req.raw.headers,
      c.env.AUTH_TRUSTED_ORIGINS,
    );
    const body = `User-agent: *\nDisallow: /api/\nDisallow: /auth/\nAllow: /terms\nAllow: /privacy\nSitemap: ${canonicalOrigin}/sitemap.xml\n`;
    const headers: Record<string, string> = {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'public, max-age=300',
    };
    return c.req.method === 'HEAD' ? c.body(null, 200, headers) : c.body(body, 200, headers);
  });
  app.all('/robots.txt', () => methodNotAllowedResponse(['GET', 'HEAD']));

  app.on(['GET', 'HEAD'], '/favicon.ico', (c) => {
    const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#2563EB"/><text x="16" y="22" text-anchor="middle" font-family="system-ui,sans-serif" font-weight="700" font-size="17" fill="#FFFFFF">A</text></svg>';
    const headers: Record<string, string> = {
      'content-type': 'image/svg+xml; charset=utf-8',
      'cache-control': 'public, max-age=86400',
      'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
    };
    return c.req.method === 'HEAD' ? c.body(null, 200, headers) : c.body(svg, 200, headers);
  });
  app.all('/favicon.ico', () => methodNotAllowedResponse(['GET', 'HEAD']));

  app.on(['GET', 'HEAD'], '/og-image.svg', (c) => {
    const brand = resolveAuthBrandPayload(c.env);
    const safeBrand = escapeLegalHtml(brand.name);
    const safeSubtitle = escapeLegalHtml(brand.subtitle);
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630"><rect width="1200" height="630" fill="#0B1120"/><rect x="64" y="64" width="1072" height="502" rx="28" fill="#111827" stroke="#1E293B" stroke-width="2"/><text x="120" y="270" font-family="system-ui,sans-serif" font-weight="700" font-size="64" fill="#F8FAFC">${safeBrand}</text><text x="120" y="345" font-family="system-ui,sans-serif" font-size="30" fill="#94A3B8">${safeSubtitle}</text></svg>`;
    const headers: Record<string, string> = {
      'content-type': 'image/svg+xml; charset=utf-8',
      'cache-control': 'public, max-age=3600',
      'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
    };
    return c.req.method === 'HEAD' ? c.body(null, 200, headers) : c.body(svg, 200, headers);
  });
  app.all('/og-image.svg', () => methodNotAllowedResponse(['GET', 'HEAD']));

  app.on(['GET', 'HEAD'], '/sitemap.xml', (c) => {
    const reqUrl = new URL(c.req.url);
    const canonicalOrigin = resolveAuthCanonicalOrigin(
      reqUrl,
      c.env.PUBLIC_BASE_URL,
      c.req.raw.headers,
      c.env.AUTH_TRUSTED_ORIGINS,
    );
    const xml =
      `<?xml version="1.0" encoding="UTF-8"?>\n` +
      `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
      `  <url><loc>${escapeLegalHtml(`${canonicalOrigin}/terms`)}</loc></url>\n` +
      `  <url><loc>${escapeLegalHtml(`${canonicalOrigin}/privacy`)}</loc></url>\n` +
      `</urlset>\n`;
    const headers: Record<string, string> = {
      'content-type': 'application/xml; charset=utf-8',
      'cache-control': 'public, max-age=300',
    };
    return c.req.method === 'HEAD' ? c.body(null, 200, headers) : c.body(xml, 200, headers);
  });
  app.all('/sitemap.xml', () => methodNotAllowedResponse(['GET', 'HEAD']));

  app.route('/', authUiRouter);
  app.route('/', productAuthRouter);
  app.route('/', appIdentityRouter);
  app.route('/', dshConfigSnapshotRouter);
  app.route('/', dshRouter);

  app.options('/api/auth/oauth2/authorize', () =>
    applySecurityHeaders(methodNotAllowedResponse(['GET']), '/api/auth/oauth2/authorize'),
  );

  app.all('/api/auth/*', (c) => {
    const pathname = new URL(c.req.url).pathname;
    if (pathname === '/api/auth/oauth2/token' || pathname === '/api/auth/oauth2/revoke') {
      if (c.req.method !== 'POST') {
        return methodNotAllowedResponse(['POST']);
      }
      const rawType = c.req.header('content-type');
      if (!isFormUrlEncodedContentType(rawType) && !isJsonContentType(rawType)) {
        return jsonNoStoreResponse({ error: 'UNSUPPORTED_MEDIA_TYPE' }, 415);
      }
    }
    return appOAuthAuthResponse(c.req.raw, () => c.get('auth').handler(c.req.raw), c.env.DATABASE);
  });

  return app;
}

const workerApp = createDomonAuthApp();

export default {
  fetch: (request: Request, env: DomonAuthBindings, ctx: ExecutionContext) =>
    workerApp.fetch(request, env, ctx),
};
