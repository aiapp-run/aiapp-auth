const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const MAX_TRUSTED_ALIAS_ORIGINS = 16;

/**
 * Strictly parses a single explicit `http://` or `https://` origin.
 * Rejects wildcards, credentials, paths (including trailing slashes),
 * queries, fragments, backslashes, whitespace, control characters, and malformed URLs.
 */
export function parseStrictAuthOrigin(raw: string): string | null {
  if (typeof raw !== 'string' || CONTROL_CHARS_RE.test(raw)) {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 256 || /[\s*]/.test(trimmed)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.origin === 'null' ||
    parsed.pathname !== '/' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    return null;
  }
  const afterScheme = trimmed.slice(parsed.protocol.length + 2);
  if (afterScheme.length === 0 || /[/?#\\@]/.test(afterScheme)) {
    return null;
  }
  return parsed.origin;
}

/**
 * Resolves the explicit trusted origin list `[baseOrigin, ...validAliases]`.
 * Any malformed, wildcard, credentialed, or path-bearing entry in `rawTrustedOrigins`
 * is ignored fail-closed.
 */
export function resolveTrustedAuthOrigins(
  baseURL: string,
  rawTrustedOrigins?: string,
): readonly string[] {
  const origins: string[] = [];
  const seen = new Set<string>();
  const pushUnique = (origin: string) => {
    if (!seen.has(origin)) {
      seen.add(origin);
      origins.push(origin);
    }
  };

  if (typeof baseURL === 'string' && baseURL.trim().length > 0 && !CONTROL_CHARS_RE.test(baseURL)) {
    try {
      const parsedBase = new URL(baseURL.trim());
      if (
        (parsedBase.protocol === 'http:' || parsedBase.protocol === 'https:') &&
        parsedBase.username === '' &&
        parsedBase.password === '' &&
        parsedBase.origin !== 'null'
      ) {
        pushUnique(parsedBase.origin);
      }
    } catch {
      // ignore malformed baseURL
    }
  }

  if (
    typeof rawTrustedOrigins === 'string' &&
    rawTrustedOrigins.length > 0 &&
    !CONTROL_CHARS_RE.test(rawTrustedOrigins)
  ) {
    let addedAliases = 0;
    for (const part of rawTrustedOrigins.split(',')) {
      if (addedAliases >= MAX_TRUSTED_ALIAS_ORIGINS) break;
      const parsed = parseStrictAuthOrigin(part);
      if (parsed !== null && !seen.has(parsed)) {
        pushUnique(parsed);
        addedAliases += 1;
      }
    }
  }

  return origins;
}
