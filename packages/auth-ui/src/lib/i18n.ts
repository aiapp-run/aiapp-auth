import { computed, ref } from 'vue';

export type AuthLocale = 'zh-CN' | 'en';

export const AUTH_LOCALE_COOKIE_KEY = 'aiapp_locale';
export const AUTH_LOCALE_STORAGE_KEYS = [
  'aiapp_locale',
  'domon:locale',
  'dsh-shell-locale',
  'domon-store-locale',
] as const;

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;

export function normalizeAuthLocale(raw: unknown): AuthLocale | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 64 || CONTROL_CHARS_RE.test(trimmed)) return null;
  const primary = trimmed.toLowerCase().split(/[-_]/)[0];
  if (primary === 'zh') return 'zh-CN';
  if (primary === 'en') return 'en';
  return null;
}

function readCookieLocale(cookieHeader: string | undefined): AuthLocale | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key !== AUTH_LOCALE_COOKIE_KEY) continue;
    const val = part.slice(eqIdx + 1).trim();
    try {
      return normalizeAuthLocale(decodeURIComponent(val));
    } catch {
      return normalizeAuthLocale(val);
    }
  }
  return null;
}

export function resolveInitialAuthLocale(input?: {
  readonly search?: string;
  readonly cookie?: string;
  readonly storage?: Pick<Storage, 'getItem'> | null;
  readonly languages?: readonly string[];
  readonly language?: string;
}): AuthLocale {
  const search = input?.search ?? (typeof window !== 'undefined' ? window.location.search : '');
  if (search) {
    try {
      const params = new URLSearchParams(search);
      const rawUiLocales = params.get('ui_locales');
      const firstUiLocale = rawUiLocales !== null ? (rawUiLocales.trim().split(/\s+/)[0] ?? null) : null;
      const fromQuery = normalizeAuthLocale(params.get('lang') ?? params.get('locale') ?? firstUiLocale);
      if (fromQuery !== null) return fromQuery;
    } catch {
      // ignore malformed query
    }
  }

  const cookieStr = input?.cookie ?? (typeof document !== 'undefined' ? document.cookie : '');
  const fromCookie = readCookieLocale(cookieStr);
  if (fromCookie !== null) return fromCookie;

  const storage =
    input?.storage !== undefined
      ? input.storage
      : typeof window !== 'undefined'
        ? (() => {
            try {
              return window.localStorage;
            } catch {
              return null;
            }
          })()
        : null;

  if (storage) {
    for (const key of AUTH_LOCALE_STORAGE_KEYS) {
      try {
        const fromStorage = normalizeAuthLocale(storage.getItem(key));
        if (fromStorage !== null) return fromStorage;
      } catch {
        // ignore storage error
      }
    }
  }

  const langs =
    input?.languages ??
    (typeof navigator !== 'undefined' && Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : typeof navigator !== 'undefined' && navigator.language
        ? [navigator.language]
        : []);

  for (const candidate of langs) {
    const normalized = normalizeAuthLocale(candidate);
    if (normalized !== null) return normalized;
  }

  if (input?.language) {
    const normalized = normalizeAuthLocale(input.language);
    if (normalized !== null) return normalized;
  }

  return 'en';
}

export function persistAuthLocale(locale: AuthLocale): void {
  if (typeof document !== 'undefined') {
    document.documentElement.lang = locale;
    const hostname = typeof window !== 'undefined' ? window.location.hostname : '';
    const isAiappSubdomain =
      hostname.endsWith('.aiapp.run') && hostname !== 'aiapp.run';
    const domainAttr = isAiappSubdomain ? '; Domain=.aiapp.run' : '';
    const secureAttr =
      typeof window !== 'undefined' && window.location.protocol === 'https:' ? '; Secure' : '';
    try {
      document.cookie = `${AUTH_LOCALE_COOKIE_KEY}=${locale}; Path=/; SameSite=Lax; Max-Age=31536000${domainAttr}${secureAttr}`;
    } catch {
      // ignore cookie write failure
    }
  }
  if (typeof window !== 'undefined') {
    Reflect.set(window, '__INITIAL_LOCALE__', locale);
    try {
      const currentHref = window.location?.href;
      if (typeof currentHref === 'string' && currentHref.length > 0 && typeof window.history?.replaceState === 'function') {
        const currentUrl = new URL(currentHref);
        if (currentUrl.searchParams.has('lang') || currentUrl.searchParams.has('locale')) {
          currentUrl.searchParams.set('lang', locale);
          currentUrl.searchParams.delete('locale');
          window.history.replaceState(
            window.history.state,
            '',
            `${currentUrl.pathname}${currentUrl.search}${currentUrl.hash}`,
          );
        }
      }
    } catch {
      // ignore history update failure
    }
    try {
      window.localStorage.setItem('aiapp_locale', locale);
      window.localStorage.setItem('domon:locale', locale === 'zh-CN' ? 'zh' : 'en');
      window.localStorage.setItem('dsh-shell-locale', locale);
    } catch {
      // ignore storage write failure
    }
  }
}

export const AUTH_MESSAGES = {
  en: {
    'app.titleAccountSuffix': 'Account',
    'app.titleRecoverySuffix': 'Account Recovery',
    'app.titleAuthorizePrefix': 'Authorize App',
    'lang.switchToZh': '中文',
    'lang.switchToEn': 'EN',
    'lang.switchAria': 'Switch language',
    'auth.signInTab': 'Sign in',
    'auth.registerTab': 'Register',
    'auth.checkingSession': 'Checking session…',
    'auth.displayName': 'Display name',
    'auth.email': 'Email',
    'auth.password': 'Password',
    'auth.passwordHint': 'Minimum 8 characters.',
    'auth.acceptTerms': 'Please agree to the Terms of Service and acknowledge the Privacy Policy.',
    'auth.acceptTermsPrefix': 'I agree to the ',
    'auth.acceptTermsAnd': ' and acknowledge the ',
    'auth.acceptTermsSuffix': '.',
    'auth.createAccount': 'Create account',
    'auth.signInButton': 'Sign in',
    'auth.forgotPassword': 'Forgot password?',
    'auth.termsLink': 'Terms',
    'auth.privacyLink': 'Privacy',
    'auth.privacyPolicyLink': 'Privacy Policy',
    'auth.legalNavLabel': 'Legal',
    'auth.registerFailed': 'Registration failed',
    'auth.signInFailed': 'Sign in failed',
    'auth.requestFailed': 'Authentication request failed',
    'auth.invalidEmail': 'Please enter a valid email address.',
    'auth.passwordRequired': 'Please enter your password.',
    'auth.passwordTooShort': 'Password must be at least 8 characters.',
    'recovery.titleReset': 'Reset password',
    'recovery.titleVerified': 'Email verification',
    'recovery.titleRecover': 'Account recovery',
    'recovery.invalidVerification': 'This verification link is invalid or has expired.',
    'recovery.emailVerified': 'Your email address has been verified.',
    'recovery.continueSignIn': 'Continue to sign in',
    'recovery.passwordUpdated': 'Your password has been updated. Please sign in with your new password.',
    'recovery.signIn': 'Sign in',
    'recovery.invalidResetLink': 'This password reset link is invalid or has expired.',
    'recovery.requestNewLink': 'Request a new link',
    'recovery.backToSignIn': 'Back to sign in',
    'recovery.newPassword': 'New password',
    'recovery.confirmPassword': 'Confirm password',
    'recovery.updating': 'Updating…',
    'recovery.updatePassword': 'Update password',
    'recovery.resetSent': 'If an eligible account exists for this email, a password reset link has been sent.',
    'recovery.accountEmail': 'Account email',
    'recovery.sending': 'Sending…',
    'recovery.sendResetLink': 'Send reset link',
    'recovery.passwordTooShort': 'Password must be at least 8 characters.',
    'recovery.passwordMismatch': 'Passwords do not match.',
    'recovery.invalidEmail': 'Please enter a valid account email address.',
    'recovery.sendResetFailed': 'Unable to send password reset email. Please try again later.',
    'recovery.resetFailed': 'Unable to reset password. The link may be invalid or expired.',
    'recovery.continueToAppSignIn': 'Continue sign in to {app}',
    'recovery.backToAppSignIn': 'Back to {app} sign in',
    'recovery.returnToApp': 'Return to {app}',
    'recovery.appContextExpired': 'Your sign-in request for {app} has expired. Return to {app} to restart sign-in, or sign in to your account below.',
    'recovery.appContextExpiredGeneric': 'Your previous app sign-in request has expired or is no longer available in this tab. Return to the app to restart sign-in, or sign in to your account below.',
    'recovery.appContextInvalid': 'The previous app sign-in link could not be restored. You can still complete account recovery and sign in below.',
    'appAuth.title': 'Authorize Application',
    'appAuth.loading': 'Loading authorization request…',
    'appAuth.unableConfirm': 'Unable to confirm authorization.',
    'appAuth.invalidRequest': 'Invalid or expired authorization request.',
    'appAuth.signedInAs': 'Signed in as {account}',
    'appAuth.scopeNotice': 'This application requests identity verification only (scope: app:identity).',
    'appAuth.deny': 'Deny',
    'appAuth.allow': 'Allow',
    'appAuth.signInContinue': 'Sign in to continue',
    'appAuth.manageConnected': 'Manage connected apps',
    'appAuth.continueToApp': 'Continue to {app}',
    'appAuth.chooseAccount': 'Choose an account',
    'appAuth.continueAs': 'Continue as {account}',
    'appAuth.useAnotherAccount': 'Use another account',
    'appAuth.switchingAccount': 'Switching account…',
    'appAuth.signInSubtitle': 'Sign in with your {brand} account to continue to {app}.',
    'appAuth.registerSubtitle': 'Create a {brand} account to continue to {app}.',
    'appAuth.unifiedNotice': 'One account works across all connected AI Apps.',
    'connections.title': 'Connected Applications',
    'connections.aiPolicy': 'AI Policy: {byok} · {boundary} · {ownership}',
    'connections.byokEnabled': 'BYOK enabled',
    'connections.byokDisabled': 'BYOK disabled',
    'connections.loading': 'Loading…',
    'connections.emptyApps': 'No connected applications.',
    'connections.revoke': 'Revoke',
    'connections.disconnectApp': 'Disconnect app',
    'connections.signOutThisDevice': 'Sign out this device',
    'connections.revokeSession': 'Revoke session',
    'connections.scopeIdentity': 'Basic identity verification',
    'connections.scopeProfile': 'Profile info',
    'connections.scopeEmail': 'Email address',
    'connections.activeSessions': 'Active Sessions',
    'connections.loadingSessions': 'Loading sessions…',
    'connections.emptySessions': 'No active sessions.',
    'connections.currentSession': 'Current session',
    'connections.activeSession': 'Active',
    'connections.createdAt': 'Created {date}',
    'connections.revoking': 'Revoking…',
    'connections.signingOut': 'Signing out…',
    'connections.signOutAll': 'Sign out all sessions',
    'connections.sessionRevoked': 'Session revoked.',
    'connections.signedOutAllGeneric': 'Signed out of all sessions.',
    'connections.signedOutCount': 'Signed out of {count} session(s).',
    'connections.signInAgain': 'Sign in again',
    'connections.errLoadApps': 'Unable to load connected apps',
    'connections.errLoadSessions': 'Unable to load active sessions',
    'connections.errRevokeApp': 'Unable to revoke application',
    'connections.errRevokeSession': 'Unable to revoke session',
    'connections.errSignOutAll': 'Unable to sign out all sessions',
  },
  'zh-CN': {
    'app.titleAccountSuffix': '账号',
    'app.titleRecoverySuffix': '账号找回',
    'app.titleAuthorizePrefix': '授权应用',
    'lang.switchToZh': '中文',
    'lang.switchToEn': 'EN',
    'lang.switchAria': '切换语言',
    'auth.signInTab': '登录',
    'auth.registerTab': '注册',
    'auth.checkingSession': '正在检查登录状态…',
    'auth.displayName': '显示名称',
    'auth.email': '邮箱',
    'auth.password': '密码',
    'auth.passwordHint': '密码至少 8 位字符。',
    'auth.acceptTerms': '请先同意《服务条款》并阅读《隐私政策》。',
    'auth.acceptTermsPrefix': '我同意',
    'auth.acceptTermsAnd': '，并已阅读',
    'auth.acceptTermsSuffix': '。',
    'auth.createAccount': '创建账号',
    'auth.signInButton': '登录',
    'auth.forgotPassword': '忘记密码？',
    'auth.termsLink': '服务条款',
    'auth.privacyLink': '隐私政策',
    'auth.privacyPolicyLink': '隐私政策',
    'auth.legalNavLabel': '法律条款',
    'auth.registerFailed': '注册失败',
    'auth.signInFailed': '登录失败',
    'auth.requestFailed': '认证请求失败',
    'auth.invalidEmail': '请输入有效的邮箱地址。',
    'auth.passwordRequired': '请输入密码。',
    'auth.passwordTooShort': '密码长度至少为 8 位。',
    'recovery.titleReset': '重置密码',
    'recovery.titleVerified': '邮箱验证',
    'recovery.titleRecover': '账号找回',
    'recovery.invalidVerification': '该验证链接无效或已过期。',
    'recovery.emailVerified': '您的邮箱地址已完成验证。',
    'recovery.continueSignIn': '继续登录',
    'recovery.passwordUpdated': '密码已更新，请使用新密码登录。',
    'recovery.signIn': '登录',
    'recovery.invalidResetLink': '该密码重置链接无效或已过期。',
    'recovery.requestNewLink': '重新发送链接',
    'recovery.backToSignIn': '返回登录',
    'recovery.newPassword': '新密码',
    'recovery.confirmPassword': '确认密码',
    'recovery.updating': '正在更新…',
    'recovery.updatePassword': '更新密码',
    'recovery.resetSent': '如果该邮箱对应有效账号，重置密码链接已发送。',
    'recovery.accountEmail': '账号邮箱',
    'recovery.sending': '正在发送…',
    'recovery.sendResetLink': '发送重置链接',
    'recovery.passwordTooShort': '密码长度至少为 8 位。',
    'recovery.passwordMismatch': '两次输入的密码不一致。',
    'recovery.invalidEmail': '请输入有效的账号邮箱地址。',
    'recovery.sendResetFailed': '无法发送密码重置邮件，请稍后重试。',
    'recovery.resetFailed': '无法重置密码，链接可能无效或已过期。',
    'recovery.continueToAppSignIn': '继续登录前往 {app}',
    'recovery.backToAppSignIn': '返回 {app} 登录',
    'recovery.returnToApp': '返回 {app}',
    'recovery.appContextExpired': '前往 {app} 的登录授权请求已过期。您可以返回 {app} 重新发起登录，或直接登录账号。',
    'recovery.appContextExpiredGeneric': '此前的来源应用登录请求已过期或在当前标签页中不可用。您可以返回原应用重新发起登录，或直接登录账号。',
    'recovery.appContextInvalid': '无法恢复此前的来源应用登录请求。您仍可完成账号找回，并在下方直接登录。',
    'appAuth.title': '授权应用访问',
    'appAuth.loading': '正在加载授权请求…',
    'appAuth.unableConfirm': '无法确认此次授权。',
    'appAuth.invalidRequest': '授权请求无效或已过期。',
    'appAuth.signedInAs': '当前登录账号：{account}',
    'appAuth.scopeNotice': '该应用仅请求身份校验权限（作用域：app:identity）。',
    'appAuth.deny': '拒绝',
    'appAuth.allow': '允许',
    'appAuth.signInContinue': '登录后继续',
    'appAuth.manageConnected': '管理已授权应用',
    'appAuth.continueToApp': '继续前往 {app}',
    'appAuth.chooseAccount': '选择账号',
    'appAuth.continueAs': '以 {account} 继续',
    'appAuth.useAnotherAccount': '使用其他账号',
    'appAuth.switchingAccount': '正在切换账号…',
    'appAuth.signInSubtitle': '使用您的 {brand} 账号登录以继续前往 {app}。',
    'appAuth.registerSubtitle': '创建 {brand} 账号以继续前往 {app}。',
    'appAuth.unifiedNotice': '一个账号即可通行所有已接入的 AI 应用。',
    'connections.title': '已授权应用',
    'connections.aiPolicy': 'AI 策略：{byok} · {boundary} · {ownership}',
    'connections.byokEnabled': '已启用 BYOK',
    'connections.byokDisabled': '未启用 BYOK',
    'connections.loading': '加载中…',
    'connections.emptyApps': '暂无已授权应用。',
    'connections.revoke': '撤销授权',
    'connections.disconnectApp': '解除应用授权',
    'connections.signOutThisDevice': '退出此设备',
    'connections.revokeSession': '注销此会话',
    'connections.scopeIdentity': '基础身份验证',
    'connections.scopeProfile': '个人资料',
    'connections.scopeEmail': '邮箱地址',
    'connections.activeSessions': '活跃会话',
    'connections.loadingSessions': '正在加载会话…',
    'connections.emptySessions': '暂无活跃会话。',
    'connections.currentSession': '当前会话',
    'connections.activeSession': '活跃',
    'connections.createdAt': '创建于 {date}',
    'connections.revoking': '正在撤销…',
    'connections.signingOut': '正在退出…',
    'connections.signOutAll': '退出所有会话',
    'connections.sessionRevoked': '会话已撤销。',
    'connections.signedOutAllGeneric': '已退出所有会话。',
    'connections.signedOutCount': '已退出 {count} 个会话。',
    'connections.signInAgain': '重新登录',
    'connections.errLoadApps': '无法加载已授权应用',
    'connections.errLoadSessions': '无法加载活跃会话',
    'connections.errRevokeApp': '无法撤销应用授权',
    'connections.errRevokeSession': '无法撤销该会话',
    'connections.errSignOutAll': '无法退出所有会话',
  },
} as const satisfies Record<AuthLocale, Record<string, string>>;

export type AuthMessageKey = keyof (typeof AUTH_MESSAGES)['en'];

// Type-level check ensuring zh-CN has every key in en
const _parityCheck: Record<AuthMessageKey, string> = AUTH_MESSAGES['zh-CN'];
void _parityCheck;

export const authLocale = ref<AuthLocale>(resolveInitialAuthLocale());
if (typeof document !== 'undefined') {
  document.documentElement.lang = authLocale.value;
}

export function setAuthLocale(next: AuthLocale): void {
  authLocale.value = next;
  persistAuthLocale(next);
}

export function toggleAuthLocale(): void {
  setAuthLocale(authLocale.value === 'zh-CN' ? 'en' : 'zh-CN');
}

export const isZhLocale = computed(() => authLocale.value === 'zh-CN');

export function t(key: AuthMessageKey, params?: Readonly<Record<string, string | number>>): string {
  const dict = AUTH_MESSAGES[authLocale.value];
  let text: string = dict[key];
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      text = text.replaceAll(`{${k}}`, String(v));
    }
  }
  return text;
}
