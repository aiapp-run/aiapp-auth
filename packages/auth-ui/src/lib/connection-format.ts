const MAX_SCOPES_INPUT_LEN = 4096;
const MAX_CLIENT_NAME_LEN = 128;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

/**
 * Brand-neutral client display name resolver.
 * Uses the registered OAuth client name returned by the auth server when valid;
 * never guesses product brands from clientId prefixes.
 */
export function formatConnectedClientName(
  clientId: string,
  registeredName?: string | null,
): string {
  if (
    typeof registeredName === 'string' &&
    registeredName.length <= MAX_CLIENT_NAME_LEN &&
    !CONTROL_CHAR_RE.test(registeredName)
  ) {
    const trimmed = registeredName.trim();
    if (trimmed.length > 0) return trimmed;
  }
  return clientId;
}

export function parseScopeTokens(rawScopes: string): readonly string[] {
  if (rawScopes.length === 0 || rawScopes.length > MAX_SCOPES_INPUT_LEN) {
    return [];
  }
  const trimmed = rawScopes.trim();
  if (trimmed.length === 0 || CONTROL_CHAR_RE.test(trimmed)) {
    return [];
  }
  const unwrapped =
    trimmed.startsWith('[') && trimmed.endsWith(']')
      ? trimmed.slice(1, -1)
      : trimmed;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of unwrapped.split(/[\s,]+/)) {
    const cleaned = part.trim().replace(/^["']+|["']+$/g, '');
    if (cleaned.length > 0 && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
}

export function formatConnectedScopes(
  rawScopes: string,
  labels: {
    readonly identity: string;
    readonly profile: string;
    readonly email: string;
  },
): string {
  const trimmed = rawScopes.trim();
  const tokens = parseScopeTokens(rawScopes);
  if (tokens.length === 0) {
    return trimmed === '' || trimmed === '[]' ? '' : rawScopes;
  }
  return tokens
    .map((scope) => {
      if (scope === 'app:identity' || scope === 'openid') return labels.identity;
      if (scope === 'profile') return labels.profile;
      if (scope === 'email') return labels.email;
      return scope;
    })
    .join(' · ');
}
