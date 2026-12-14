import { hasControlOrBidiChars } from './boundary-safety.ts';

const MAX_REDIRECT_DECODE_ROUNDS = 4;

function hasUnsafeDecodedRedirectPath(pathPart: string): boolean {
  let current = pathPart;
  for (let round = 0; round < MAX_REDIRECT_DECODE_ROUNDS; round += 1) {
    if (
      current.includes('\\') ||
      current.startsWith('//') ||
      hasControlOrBidiChars(current) ||
      current.split('/').some((seg) => seg === '..')
    ) {
      return true;
    }
    if (!current.includes('%')) return false;
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (next === current) return false;
    current = next;
  }
  return (
    current.includes('%') ||
    current.includes('\\') ||
    current.startsWith('//') ||
    hasControlOrBidiChars(current) ||
    current.split('/').some((seg) => seg === '..')
  );
}

export function safeRedirectTarget(raw: unknown): string {
  if (typeof raw !== 'string' || raw.length > 2048 || !raw.startsWith('/') || raw.startsWith('//')) {
    return '/';
  }
  if (hasControlOrBidiChars(raw)) return '/';
  const pathPart = raw.split(/[?#]/, 1)[0] ?? '';
  if (hasUnsafeDecodedRedirectPath(pathPart)) return '/';
  try {
    const base = 'https://internal.invalid';
    const parsed = new URL(raw, base);
    if (parsed.origin !== base || parsed.username || parsed.password) return '/';
  } catch {
    return '/';
  }
  return raw;
}

export function redirectFromLocation(): string {
  const params = new URLSearchParams(window.location.search);
  const targets = params.getAll('redirect');
  return targets.length === 1 ? safeRedirectTarget(targets[0]) : '/';
}

const selfTargetPaths: ReadonlySet<string> = new Set(['/auth', '/auth/', '/auth/login']);

export function entryRedirectTarget(raw: unknown): string {
  const target = safeRedirectTarget(raw);
  if (selfTargetPaths.has(new URL(target, 'https://internal.invalid').pathname)) return '/';
  return target;
}

export function navigateToTarget(target: string): void {
  window.location.href = safeRedirectTarget(target);
}
