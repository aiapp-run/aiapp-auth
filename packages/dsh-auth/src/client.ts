// @ts-expect-error -- react is provided at runtime by DSH __ModuleLoader__
import * as React from 'react';
import { readBoundedJsonResponse } from './boundary.ts';

const h = React.createElement;

export const name = '@aiapp-run/dsh-auth';
export const inject = ['slots'] as const;

const SSO_FOOTER_SLOT_ID = 'aiapp-dsh-auth-sso';
const SESSION_FETCH_TIMEOUT_MS = 8_000;
const SESSION_JSON_MAX_BYTES = 64 * 1024;
const UNSAFE_TEXT_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;

interface SessionSnapshot {
  readonly loading: boolean;
  readonly authenticated: boolean;
  readonly displayName?: string;
  readonly userId?: string;
  readonly loginUrl: string;
  readonly logoutUrl: string;
}

function isZhLocale(): boolean {
  if (typeof document === 'undefined') return false;
  const lang = document.documentElement?.lang ?? '';
  return lang.toLowerCase().startsWith('zh');
}

export function sanitizeSameOriginPath(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 2048 ||
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('/\\') ||
    trimmed.includes('\\') ||
    UNSAFE_TEXT_CHARS_RE.test(trimmed)
  ) {
    return fallback;
  }
  return trimmed;
}

function sanitizeSessionText(raw: unknown, maxLen: number): string | undefined {
  if (typeof raw !== 'string' || UNSAFE_TEXT_CHARS_RE.test(raw)) return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) return undefined;
  return trimmed;
}

export function parseSessionPayload(raw: unknown): SessionSnapshot {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return {
      loading: false,
      authenticated: false,
      loginUrl: '/auth/login',
      logoutUrl: '/auth/logout',
    };
  }
  const record = raw as Record<string, unknown>;
  if (record['authenticated'] !== true) {
    return {
      loading: false,
      authenticated: false,
      loginUrl: sanitizeSameOriginPath(record['loginUrl'], '/auth/login'),
      logoutUrl: '/auth/logout',
    };
  }
  const rawUser = record['user'];
  const userRecord =
    typeof rawUser === 'object' && rawUser !== null && !Array.isArray(rawUser)
      ? (rawUser as Record<string, unknown>)
      : null;
  const userId = userRecord ? sanitizeSessionText(userRecord['id'], 128) : undefined;
  const displayName = userRecord ? sanitizeSessionText(userRecord['displayName'], 128) : undefined;
  return {
    loading: false,
    authenticated: true,
    ...(userId !== undefined ? { userId } : {}),
    ...(displayName !== undefined ? { displayName } : {}),
    loginUrl: '/auth/login',
    logoutUrl: sanitizeSameOriginPath(record['logoutUrl'], '/auth/logout'),
  };
}

export function buildLoginHref(loginUrl: string): string {
  const safeLoginUrl = sanitizeSameOriginPath(loginUrl, '/auth/login');
  if (typeof window === 'undefined') return safeLoginUrl;
  let returnTo = `${window.location.pathname}${window.location.search}`;
  try {
    const params = new URLSearchParams(window.location.search);
    if (
      !params.has('panel') &&
      typeof document !== 'undefined' &&
      typeof document.querySelector === 'function' &&
      document.querySelector('[data-store-panel]') !== null
    ) {
      params.set('panel', 'store');
      const suffix = params.toString();
      returnTo = `${window.location.pathname || '/'}${suffix ? `?${suffix}` : ''}`;
    }
  } catch {
    // keep raw pathname + search on invalid URLSearchParams environments
  }
  const sep = safeLoginUrl.includes('?') ? '&' : '?';
  const lang = isZhLocale() ? 'zh-CN' : 'en';
  return `${safeLoginUrl}${sep}return_to=${encodeURIComponent(returnTo || '/')}&lang=${lang}`;
}

function renderLegalLinksRow(zh: boolean): unknown {
  const lang = zh ? 'zh-CN' : 'en';
  const linkStyle = {
    color: 'inherit',
    opacity: 0.75,
    textDecoration: 'underline',
    fontSize: '11px',
  };
  return h(
    'div',
    {
      'data-testid': 'dsh-sso-legal-links',
      style: {
        display: 'flex',
        justifyContent: 'center',
        gap: '10px',
        flexWrap: 'wrap',
        padding: '0 4px',
      },
    },
    h(
      'a',
      {
        href: `/terms?lang=${lang}`,
        target: '_blank',
        rel: 'noopener noreferrer',
        style: linkStyle,
      },
      zh ? '服务条款' : 'Terms',
    ),
    h(
      'a',
      {
        href: `/privacy?lang=${lang}`,
        target: '_blank',
        rel: 'noopener noreferrer',
        style: linkStyle,
      },
      zh ? '隐私政策' : 'Privacy',
    ),
  );
}

export function DshSsoSidebarFooterAction(): unknown {
  const [session, setSession] = React.useState<SessionSnapshot>({
    loading: true,
    authenticated: false,
    loginUrl: '/auth/login',
    logoutUrl: '/auth/logout',
  });
  const [busy, setBusy] = React.useState(false);
  const [signOutError, setSignOutError] = React.useState<string | null>(null);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, SESSION_FETCH_TIMEOUT_MS);

    void fetch('/api/auth/session', {
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'manual',
      signal: controller.signal,
    })
      .then(async (res) => {
        if (String(res.type) === 'opaqueredirect' || !res.ok) {
          void res.body?.cancel().catch(() => {});
          return null;
        }
        const parsed = await readBoundedJsonResponse(res, SESSION_JSON_MAX_BYTES);
        return parsed.ok ? parsed.value : null;
      })
      .then((data) => {
        if (!mountedRef.current) return;
        setSession(parseSessionPayload(data));
      })
      .catch(() => {
        if (!mountedRef.current) return;
        setSession({
          loading: false,
          authenticated: false,
          loginUrl: '/auth/login',
          logoutUrl: '/auth/logout',
        });
      })
      .finally(() => {
        clearTimeout(timer);
      });

    return () => {
      mountedRef.current = false;
      clearTimeout(timer);
      controller.abort();
    };
  }, []);

  const zh = isZhLocale();
  const handleSignIn = (): void => {
    if (typeof window === 'undefined') return;
    window.location.assign(buildLoginHref(session.loginUrl));
  };

  const handleSignOut = (): void => {
    if (busy) return;
    setBusy(true);
    setSignOutError(null);
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, SESSION_FETCH_TIMEOUT_MS);

    void fetch(sanitizeSameOriginPath(session.logoutUrl, '/auth/logout'), {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'manual',
      signal: controller.signal,
    })
      .then((res) => {
        void res.body?.cancel().catch(() => {});
        const signedOut =
          res.ok || String(res.type) === 'opaqueredirect' || (res.status >= 300 && res.status < 400);
        if (!mountedRef.current) return;
        if (!signedOut) {
          setSignOutError(zh ? '退出登录失败，请重试' : 'Sign-out failed. Please retry.');
          return;
        }
        setSession({
          loading: false,
          authenticated: false,
          loginUrl: '/auth/login',
          logoutUrl: '/auth/logout',
        });
      })
      .catch(() => {
        if (!mountedRef.current) return;
        setSignOutError(zh ? '退出登录超时或网络异常，请重试' : 'Sign-out failed. Please retry.');
      })
      .finally(() => {
        clearTimeout(timer);
        if (mountedRef.current) {
          setBusy(false);
        }
      });
  };

  if (session.authenticated) {
    const label = session.displayName ?? session.userId ?? (zh ? '已登录' : 'Signed in');
    return h(
      'div',
      {
        style: {
          display: 'flex',
          flexDirection: 'column',
          gap: '6px',
          width: '100%',
        },
      },
      h(
        'div',
        {
          'data-testid': 'dsh-sso-footer',
          style: {
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '8px',
            width: '100%',
            padding: '6px 8px',
            borderRadius: '8px',
            fontSize: '13px',
          },
        },
        h(
          'span',
          {
            style: {
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
              fontWeight: 500,
            },
            title: label,
          },
          label,
        ),
        h(
          'button',
          {
            type: 'button',
            disabled: busy,
            onClick: handleSignOut,
            'data-testid': 'dsh-sso-logout-button',
            style: {
              border: '1px solid currentColor',
              background: 'transparent',
              color: 'inherit',
              borderRadius: '6px',
              padding: '4px 8px',
              fontSize: '12px',
              cursor: busy ? 'wait' : 'pointer',
              flexShrink: 0,
            },
          },
          zh ? '退出登录' : 'Sign out',
        ),
      ),
      signOutError !== null
        ? h(
            'div',
            {
              role: 'alert',
              'data-testid': 'dsh-sso-logout-error',
              style: {
                fontSize: '11px',
                color: '#dc2626',
                padding: '0 4px',
                textAlign: 'center',
              },
            },
            signOutError,
          )
        : null,
      renderLegalLinksRow(zh),
    );
  }

  return h(
    'div',
    {
      style: {
        display: 'flex',
        flexDirection: 'column',
        gap: '6px',
        width: '100%',
      },
    },
    h(
      'button',
      {
        type: 'button',
        disabled: session.loading,
        onClick: handleSignIn,
        'data-testid': 'dsh-sso-login-button',
        style: {
          width: '100%',
          padding: '8px 12px',
          borderRadius: '8px',
          border: '1px solid currentColor',
          background: 'transparent',
          color: 'inherit',
          fontSize: '13px',
          fontWeight: 500,
          cursor: 'pointer',
        },
      },
      zh ? 'SSO 登录' : 'Sign in with SSO',
    ),
    renderLegalLinksRow(zh),
  );
}

export interface DshAuthClientContext {
  readonly effect?: (fn: () => (() => void) | void) => void;
  readonly slots?: {
    inject(slotName: string, factory: () => unknown): () => void;
    register(meta: Record<string, unknown>, component: unknown): unknown;
  };
}

export function apply(ctx: DshAuthClientContext): void {
  if (!ctx?.slots || typeof ctx.slots.inject !== 'function' || typeof ctx.slots.register !== 'function') {
    return;
  }
  const registerFooter = (): () => void =>
    ctx.slots!.inject('sidebar.footer.action', () =>
      ctx.slots!.register(
        {
          name: 'sidebar.footer.action',
          id: SSO_FOOTER_SLOT_ID,
        },
        DshSsoSidebarFooterAction,
      ),
    );
  if (typeof ctx.effect === 'function') {
    ctx.effect(registerFooter);
  } else {
    registerFooter();
  }
}
