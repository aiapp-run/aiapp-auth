import { hasControlOrBidiChars, isSafeObjectRecord } from './boundary-safety.ts';
import { authUiTimeoutSignal, cancelResponseBody, readBoundedJsonResponse } from './bounded-json.ts';

export interface AuthBrandConfig {
  readonly name: string;
  readonly subtitle: string;
  readonly accentColor: string;
  readonly termsUrl?: string;
  readonly privacyUrl?: string;
}

export const DEFAULT_AUTH_BRAND: AuthBrandConfig = {
  name: 'AI App Auth',
  subtitle: 'Open AI App Identity & OAuth2',
  accentColor: '#2563eb',
};

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

function safeBoundedBrandText(raw: unknown, maxLen: number, fallback: string): string {
  if (typeof raw !== 'string' || hasControlOrBidiChars(raw)) return fallback;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) return fallback;
  return trimmed;
}

function safeBrandLegalUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string' || hasControlOrBidiChars(raw)) return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 256 || /\s/.test(trimmed)) return undefined;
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

export function parseAuthBrandPayload(raw: unknown): AuthBrandConfig {
  if (!isSafeObjectRecord(raw)) return DEFAULT_AUTH_BRAND;
  const name = safeBoundedBrandText(Reflect.get(raw, 'name'), 80, DEFAULT_AUTH_BRAND.name);
  const subtitle = safeBoundedBrandText(Reflect.get(raw, 'subtitle'), 160, DEFAULT_AUTH_BRAND.subtitle);
  const rawAccent = Reflect.get(raw, 'accentColor');
  const accentColor =
    typeof rawAccent === 'string' && HEX_COLOR_RE.test(rawAccent.trim())
      ? rawAccent.trim()
      : DEFAULT_AUTH_BRAND.accentColor;
  const termsUrl = safeBrandLegalUrl(Reflect.get(raw, 'termsUrl'));
  const privacyUrl = safeBrandLegalUrl(Reflect.get(raw, 'privacyUrl'));
  return {
    name,
    subtitle,
    accentColor,
    ...(termsUrl !== undefined ? { termsUrl } : {}),
    ...(privacyUrl !== undefined ? { privacyUrl } : {}),
  };
}

export function readInitialAuthBrand(): AuthBrandConfig {
  if (typeof document === 'undefined') {
    return DEFAULT_AUTH_BRAND;
  }
  const rawMeta = document.querySelector('meta[name="aiapp-auth-brand"]')?.getAttribute('content');
  if (!rawMeta) {
    return DEFAULT_AUTH_BRAND;
  }
  try {
    return parseAuthBrandPayload(JSON.parse(rawMeta));
  } catch {
    return DEFAULT_AUTH_BRAND;
  }
}

export async function fetchAuthBrand(
  fetchImpl: typeof fetch = globalThis.fetch,
  fallback: AuthBrandConfig = readInitialAuthBrand(),
): Promise<AuthBrandConfig> {
  const signal = authUiTimeoutSignal(5_000);
  try {
    const res = await fetchImpl('/api/auth/brand', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'manual',
      ...(signal !== null ? { signal } : {}),
    });
    if (!res.ok) {
      cancelResponseBody(res);
      return fallback;
    }
    const parsed = await readBoundedJsonResponse(res, 16 * 1024);
    return parseAuthBrandPayload(parsed);
  } catch {
    return fallback;
  }
}

export function localizedBrandLegalUrl(rawUrl: string, locale: string): string {
  const primaryLocale = locale.trim().toLowerCase().split(/[-_]/)[0];
  if (primaryLocale !== 'zh' || !rawUrl.startsWith('/') || rawUrl.startsWith('//')) {
    return rawUrl;
  }
  const hashIdx = rawUrl.indexOf('#');
  const base = hashIdx === -1 ? rawUrl : rawUrl.slice(0, hashIdx);
  const hash = hashIdx === -1 ? '' : rawUrl.slice(hashIdx);
  if (/(?:^|[?&])lang=/.test(base)) {
    return rawUrl;
  }
  const sep = base.includes('?') ? '&' : '?';
  return `${base}${sep}lang=zh-CN${hash}`;
}

const KNOWN_SUBTITLE_ZH: Readonly<Record<string, string>> = {
  'Open AI App Identity & OAuth2': '开放 AI 应用身份认证与 OAuth2',
  'DomonAI Account & OAuth2': 'DomonAI 账号与 OAuth2 认证',
};

export function localizeAuthBrandSubtitle(subtitle: string, locale: string): string {
  if (!locale.toLowerCase().startsWith('zh')) {
    return subtitle;
  }
  return KNOWN_SUBTITLE_ZH[subtitle] ?? subtitle;
}
