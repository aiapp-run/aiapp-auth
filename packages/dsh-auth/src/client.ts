// @ts-expect-error -- react is provided at runtime by DSH __ModuleLoader__
import * as React from 'react';

const h = React.createElement;

export const name = '@aiapp-run/dsh-auth';
export const inject = ['slots'] as const;

const SSO_FOOTER_SLOT_ID = 'aiapp-dsh-auth-sso';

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
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('/\\') ||
    /[\x00-\x1f\x7f\\]/.test(trimmed)
  ) {
    return fallback;
  }
  return trimmed;
}

export function buildLoginHref(loginUrl: string): string {
  const safeLoginUrl = sanitizeSameOriginPath(loginUrl, '/auth/login');
  if (typeof window === 'undefined') return safeLoginUrl;
  const returnTo = `${window.location.pathname}${window.location.search}`;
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

  React.useEffect(() => {
    let active = true;
    void fetch('/api/auth/session', {
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'manual',
    })
      .then(async (res) => {
        if (String(res.type) === 'opaqueredirect' || !res.ok) {
          void res.body?.cancel().catch(() => {});
          return null;
        }
        return (await res.json()) as {
          authenticated?: unknown;
          user?: { id?: unknown; displayName?: unknown };
          loginUrl?: unknown;
          logoutUrl?: unknown;
        };
      })
      .then((data) => {
        if (!active) return;
        if (!data || data.authenticated !== true) {
          setSession({
            loading: false,
            authenticated: false,
            loginUrl: sanitizeSameOriginPath(data?.loginUrl, '/auth/login'),
            logoutUrl: '/auth/logout',
          });
          return;
        }
        const userId = typeof data.user?.id === 'string' ? data.user.id : undefined;
        const displayName = typeof data.user?.displayName === 'string' ? data.user.displayName : undefined;
        setSession({
          loading: false,
          authenticated: true,
          ...(userId !== undefined ? { userId } : {}),
          ...(displayName !== undefined ? { displayName } : {}),
          loginUrl: '/auth/login',
          logoutUrl: sanitizeSameOriginPath(data.logoutUrl, '/auth/logout'),
        });
      })
      .catch(() => {
        if (!active) return;
        setSession({
          loading: false,
          authenticated: false,
          loginUrl: '/auth/login',
          logoutUrl: '/auth/logout',
        });
      });
    return () => {
      active = false;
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
    void fetch(sanitizeSameOriginPath(session.logoutUrl, '/auth/logout'), {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'manual',
    })
      .then((res) => {
        void res.body?.cancel().catch(() => {});
      })
      .catch(() => {})
      .finally(() => {
        setBusy(false);
        setSession({
          loading: false,
          authenticated: false,
          loginUrl: '/auth/login',
          logoutUrl: '/auth/logout',
        });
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
