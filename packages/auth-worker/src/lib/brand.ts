import type { DomonAuthBindings } from '../env';
import { parseStrictAuthOrigin } from './trusted-origins';

export interface AuthWorkerBrandPayload {
  readonly name: string;
  readonly subtitle: string;
  readonly accentColor: string;
  readonly termsUrl?: string;
  readonly privacyUrl?: string;
}

export function safeBrandLegalUrl(raw: string | undefined): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 256 || /[\u0000-\u0020\u007f-\u009f]/.test(trimmed)) {
    return undefined;
  }
  if (trimmed.startsWith('/')) {
    return trimmed.startsWith('//') ? undefined : trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '') {
      return undefined;
    }
    return parsed.href;
  } catch {
    return undefined;
  }
}

export function safeComplianceHubOrigin(raw: string | undefined): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (trimmed.length === 0 || trimmed.length > 256 || /[\u0000-\u0020\u007f-\u009f]/.test(trimmed)) {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    const isLoopback =
      host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host.endsWith('.localhost');
    if (
      (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) ||
      parsed.username !== '' ||
      parsed.password !== ''
    ) {
      return undefined;
    }
    return parsed.origin;
  } catch {
    return undefined;
  }
}

export function resolveAuthBrandPayload(
  env: Pick<
    DomonAuthBindings,
    | 'AUTH_BRAND_NAME'
    | 'AUTH_BRAND_SUBTITLE'
    | 'AUTH_BRAND_ACCENT'
    | 'AUTH_BRAND_TERMS_URL'
    | 'AUTH_BRAND_PRIVACY_URL'
    | 'COMPLIANCE_HUB_ORIGIN'
  >,
): AuthWorkerBrandPayload {
  const rawName = env.AUTH_BRAND_NAME?.trim() ?? '';
  const rawSubtitle = env.AUTH_BRAND_SUBTITLE?.trim() ?? '';
  const rawAccent = env.AUTH_BRAND_ACCENT?.trim() ?? '';
  const hubOrigin = safeComplianceHubOrigin(env.COMPLIANCE_HUB_ORIGIN);
  const termsUrl = safeBrandLegalUrl(env.AUTH_BRAND_TERMS_URL) ?? (hubOrigin ? `${hubOrigin}/terms` : undefined);
  const privacyUrl = safeBrandLegalUrl(env.AUTH_BRAND_PRIVACY_URL) ?? (hubOrigin ? `${hubOrigin}/privacy` : undefined);
  return {
    name: rawName.length > 0 && rawName.length <= 80 ? rawName : 'AI App Auth',
    subtitle: rawSubtitle.length > 0 && rawSubtitle.length <= 160 ? rawSubtitle : 'Open AI App Identity & OAuth2',
    accentColor: /^#[0-9a-fA-F]{6}$/.test(rawAccent) ? rawAccent : '#2563eb',
    ...(termsUrl !== undefined ? { termsUrl } : {}),
    ...(privacyUrl !== undefined ? { privacyUrl } : {}),
  };
}

function escapeHtmlAttr(raw: string): string {
  return raw
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

function escapeHtmlText(raw: string): string {
  return raw.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    normalized === '[::1]' ||
    normalized.endsWith('.localhost')
  );
}

function parseForwardedLocalhostOrigin(headers?: Headers): string | null {
  const rawForwardedHost = headers?.get('x-forwarded-host');
  if (typeof rawForwardedHost !== 'string') {
    return null;
  }
  const firstHop = rawForwardedHost.split(',')[0]?.trim() ?? '';
  if (
    firstHop.length === 0 ||
    firstHop.length > 255 ||
    /[\u0000-\u0020\u007f/\\@#?]/.test(firstHop)
  ) {
    return null;
  }
  try {
    const parsed = new URL(`http://${firstHop}`);
    const host = parsed.hostname.toLowerCase();
    if (
      parsed.username === '' &&
      parsed.password === '' &&
      (host === 'localhost' || host.endsWith('.localhost'))
    ) {
      return parsed.origin;
    }
  } catch {
    return null;
  }
  return null;
}

function parseTrustedOriginAliases(rawTrustedOrigins?: string): ReadonlySet<string> {
  const aliases = new Set<string>();
  if (
    typeof rawTrustedOrigins !== 'string' ||
    rawTrustedOrigins.length === 0 ||
    /[\u0000-\u001f\u007f]/.test(rawTrustedOrigins)
  ) {
    return aliases;
  }
  for (const part of rawTrustedOrigins.split(',')) {
    if (aliases.size >= 16) break;
    const parsed = parseStrictAuthOrigin(part);
    if (parsed !== null) {
      aliases.add(parsed);
    }
  }
  return aliases;
}

export function resolveAuthCanonicalOrigin(
  reqUrl: URL,
  configuredBaseUrl?: string,
  headers?: Headers,
  rawTrustedOrigins?: string,
): string {
  const hasExplicitTrustedOrigins =
    typeof rawTrustedOrigins === 'string' && rawTrustedOrigins.trim().length > 0;
  const trustedAliasSet = parseTrustedOriginAliases(rawTrustedOrigins);
  const raw = typeof configuredBaseUrl === 'string' ? configuredBaseUrl.trim() : '';
  if (raw.length > 0 && !/[\u0000-\u001f\u007f]/.test(raw)) {
    try {
      const parsed = new URL(raw);
      if (
        (parsed.protocol === 'https:' || parsed.protocol === 'http:') &&
        parsed.username === '' &&
        parsed.password === ''
      ) {
        if (trustedAliasSet.has(reqUrl.origin)) {
          return reqUrl.origin;
        }
        if (!isLoopbackHostname(parsed.hostname)) {
          return parsed.origin;
        }
        const forwardedLocalhost = parseForwardedLocalhostOrigin(headers);
        if (hasExplicitTrustedOrigins) {
          if (forwardedLocalhost !== null && trustedAliasSet.has(forwardedLocalhost)) {
            return forwardedLocalhost;
          }
          return parsed.origin;
        }
        if (forwardedLocalhost !== null) {
          return forwardedLocalhost;
        }
        const reqHost = reqUrl.hostname.toLowerCase();
        if (reqHost === 'localhost' || reqHost.endsWith('.localhost')) {
          return reqUrl.origin;
        }
        return parsed.origin;
      }
    } catch {
      // fall through to request origin
    }
  }
  if (trustedAliasSet.has(reqUrl.origin)) {
    return reqUrl.origin;
  }
  if (isLoopbackHostname(reqUrl.hostname)) {
    const forwardedLocalhost = parseForwardedLocalhostOrigin(headers);
    if (forwardedLocalhost !== null) {
      return forwardedLocalhost;
    }
  }
  return reqUrl.origin;
}

export type AuthLegalLocale = 'zh-CN' | 'en';

export function normalizeAuthLegalLocale(raw: string | null | undefined): AuthLegalLocale | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 64 || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    return null;
  }
  const primary = trimmed.toLowerCase().split(/[-_]/)[0];
  if (primary === 'zh') return 'zh-CN';
  if (primary === 'en') return 'en';
  return null;
}

export function resolveExplicitAuthLegalLocale(reqUrl: URL): AuthLegalLocale | null {
  return (
    normalizeAuthLegalLocale(reqUrl.searchParams.get('lang')) ??
    normalizeAuthLegalLocale(reqUrl.searchParams.get('locale'))
  );
}

export function resolveAuthLegalCanonicalUrl(
  canonicalOrigin: string,
  legalKind: 'terms' | 'privacy',
  reqUrl: URL,
): { readonly baseUrl: string; readonly canonicalUrl: string; readonly explicitLocale: AuthLegalLocale | null } {
  const baseUrl = `${canonicalOrigin}/${legalKind}`;
  const explicitLocale = resolveExplicitAuthLegalLocale(reqUrl);
  const canonicalUrl = explicitLocale !== null ? `${baseUrl}?lang=${explicitLocale}` : baseUrl;
  return { baseUrl, canonicalUrl, explicitLocale };
}

export function stampAuthUiBrandHtml(
  html: string,
  brand: AuthWorkerBrandPayload,
  canonicalUrl?: string,
): string {
  const result = html.replace(/<title>[\s\S]*?<\/title>/i, () => `<title>${escapeHtmlText(brand.name)}</title>`);
  const headCloseIdx = result.search(/<\/head>/i);
  if (headCloseIdx === -1) {
    return result;
  }
  const tags: string[] = [];
  if (!result.includes('name="aiapp-auth-brand"')) {
    tags.push(`  <meta name="aiapp-auth-brand" content="${escapeHtmlAttr(JSON.stringify(brand))}" />`);
  }
  if (!/<meta\s[^>]*name=["']description["']/i.test(result)) {
    tags.push(`  <meta name="description" content="${escapeHtmlAttr(`${brand.name} — ${brand.subtitle}`)}" />`);
  }
  if (!/<meta\s[^>]*name=["']robots["']/i.test(result)) {
    tags.push('  <meta name="robots" content="noindex, nofollow" />');
  }
  if (
    typeof canonicalUrl === 'string' &&
    canonicalUrl.length > 0 &&
    !/<link\s[^>]*rel=["']canonical["']/i.test(result)
  ) {
    tags.push(`  <link rel="canonical" href="${escapeHtmlAttr(canonicalUrl)}" />`);
  }
  if (tags.length === 0) {
    return result;
  }
  return `${result.slice(0, headCloseIdx)}${tags.join('\n')}\n${result.slice(headCloseIdx)}`;
}
