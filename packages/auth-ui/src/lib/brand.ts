import { hasControlOrBidiChars, isSafeObjectRecord } from './boundary-safety.ts';
import { authUiTimeoutSignal, cancelResponseBody, readBoundedJsonResponse } from './bounded-json.ts';

export interface AuthBrandConfig {
  readonly name: string;
  readonly subtitle: string;
  readonly accentColor: string;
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

export function parseAuthBrandPayload(raw: unknown): AuthBrandConfig {
  if (!isSafeObjectRecord(raw)) return DEFAULT_AUTH_BRAND;
  const name = safeBoundedBrandText(Reflect.get(raw, 'name'), 80, DEFAULT_AUTH_BRAND.name);
  const subtitle = safeBoundedBrandText(Reflect.get(raw, 'subtitle'), 160, DEFAULT_AUTH_BRAND.subtitle);
  const rawAccent = Reflect.get(raw, 'accentColor');
  const accentColor =
    typeof rawAccent === 'string' && HEX_COLOR_RE.test(rawAccent.trim())
      ? rawAccent.trim()
      : DEFAULT_AUTH_BRAND.accentColor;
  return { name, subtitle, accentColor };
}

export async function fetchAuthBrand(fetchImpl: typeof fetch = globalThis.fetch): Promise<AuthBrandConfig> {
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
      return DEFAULT_AUTH_BRAND;
    }
    const parsed = await readBoundedJsonResponse(res, 16 * 1024);
    return parseAuthBrandPayload(parsed);
  } catch {
    return DEFAULT_AUTH_BRAND;
  }
}
