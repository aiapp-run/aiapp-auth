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

export function resolveAuthBrandPayload(
  env: Pick<
    DomonAuthBindings,
    'AUTH_BRAND_NAME' | 'AUTH_BRAND_SUBTITLE' | 'AUTH_BRAND_ACCENT' | 'AUTH_BRAND_TERMS_URL' | 'AUTH_BRAND_PRIVACY_URL'
  >,
): AuthWorkerBrandPayload {
  const rawName = env.AUTH_BRAND_NAME?.trim() ?? '';
  const rawSubtitle = env.AUTH_BRAND_SUBTITLE?.trim() ?? '';
  const rawAccent = env.AUTH_BRAND_ACCENT?.trim() ?? '';
  const termsUrl = safeBrandLegalUrl(env.AUTH_BRAND_TERMS_URL);
  const privacyUrl = safeBrandLegalUrl(env.AUTH_BRAND_PRIVACY_URL);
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

export function stampAuthUiBrandHtml(html: string, brand: AuthWorkerBrandPayload): string {
  const result = html.replace(/<title>[\s\S]*?<\/title>/i, () => `<title>${escapeHtmlText(brand.name)}</title>`);
  if (result.includes('name="aiapp-auth-brand"')) {
    return result;
  }
  const headCloseIdx = result.search(/<\/head>/i);
  if (headCloseIdx === -1) {
    return result;
  }
  const metaTag = `  <meta name="aiapp-auth-brand" content="${escapeHtmlAttr(JSON.stringify(brand))}" />\n`;
  return `${result.slice(0, headCloseIdx)}${metaTag}${result.slice(headCloseIdx)}`;
}
