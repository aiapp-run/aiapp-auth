import type { DomonAuthBindings } from '../env';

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
    const isLoopback =
      parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '[::1]';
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

export function resolveAuthCanonicalOrigin(reqUrl: URL, configuredBaseUrl?: string): string {
  const raw = typeof configuredBaseUrl === 'string' ? configuredBaseUrl.trim() : '';
  if (raw.length > 0 && !/[\u0000-\u001f\u007f]/.test(raw)) {
    try {
      const parsed = new URL(raw);
      if ((parsed.protocol === 'https:' || parsed.protocol === 'http:') && parsed.username === '' && parsed.password === '') {
        return parsed.origin;
      }
    } catch {
      // fall through to request origin
    }
  }
  return reqUrl.origin;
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
