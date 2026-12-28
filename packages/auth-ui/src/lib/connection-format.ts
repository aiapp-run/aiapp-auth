const MAX_SCOPES_INPUT_LEN = 4096;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export function formatConnectedClientName(clientId: string): string {
  const normalized = clientId.trim().toLowerCase();
  if (normalized.startsWith('comfyui')) return 'ComfyUI Studio';
  if (normalized.startsWith('domon')) return 'DomonAI Workspace';
  if (normalized.startsWith('store') || normalized.includes('app-store') || normalized.includes('app_store')) return 'AI App Store';
  if (normalized.startsWith('dsh')) return 'DSH Workspace';
  if (normalized.startsWith('vivari')) return 'Vivari Studio';
  if (normalized.startsWith('gitcell')) return 'GitCell';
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
