import type { DomonAuthBindings } from '../env';

export interface RecoveryEmailMessage {
  readonly kind: 'password_reset' | 'email_verification';
  readonly to: string;
  readonly url: string;
  readonly token: string;
  readonly brandName: string;
  readonly locale?: 'zh-CN' | 'en';
}

export function resolveRecoveryEmailLocale(request: Request | undefined): 'zh-CN' | 'en' {
  if (!request) return 'en';
  const cookieHeader = request.headers.get('cookie') ?? '';
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    if (part.slice(0, eqIdx).trim() === 'aiapp_locale') {
      const val = part.slice(eqIdx + 1).trim().toLowerCase();
      if (val.startsWith('zh')) return 'zh-CN';
      if (val.startsWith('en')) return 'en';
    }
  }
  const acceptLang = request.headers.get('accept-language') ?? '';
  for (const entry of acceptLang.split(',')) {
    const tag = (entry.split(';')[0] ?? '').trim().toLowerCase();
    if (tag === 'zh' || tag.startsWith('zh-')) return 'zh-CN';
    if (tag === 'en' || tag.startsWith('en-')) return 'en';
  }
  return 'en';
}

export interface RecoveryEmailSendResult {
  readonly sent: boolean;
  readonly adapter: 'resend' | 'sink' | 'noop';
}

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(['127.0.0.1', 'localhost']);
const DEFAULT_RESEND_BASE = 'https://api.resend.com';
const DEFAULT_EMAIL_FROM = 'no-reply@aiapp.run';

let activeTestSink: ((msg: RecoveryEmailMessage) => void) | null = null;

/** Registers an in-process test sink for deterministic password-reset & verification tests. */
export function registerRecoveryEmailTestSink(
  sink: ((msg: RecoveryEmailMessage) => void) | null,
): void {
  activeTestSink = sink;
}

function resolveResendBaseUrl(raw: string | undefined): string | null {
  if (raw === undefined) return DEFAULT_RESEND_BASE;
  if (CONTROL_CHARS_RE.test(raw)) return null;
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (trimmed.length === 0) return DEFAULT_RESEND_BASE;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username !== '' || parsed.password !== '') return null;
  if (parsed.protocol === 'https:') return parsed.origin;
  if (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname)) return parsed.origin;
  return null;
}

function resolveEmailFrom(raw: string | undefined): string {
  if (raw === undefined || CONTROL_CHARS_RE.test(raw)) return DEFAULT_EMAIL_FROM;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= 320 ? trimmed : DEFAULT_EMAIL_FROM;
}

export async function sendAuthRecoveryEmail(
  env: DomonAuthBindings | undefined,
  msg: RecoveryEmailMessage,
): Promise<RecoveryEmailSendResult> {
  if (activeTestSink !== null) {
    activeTestSink(msg);
  }

  const rawKey = env?.RESEND_API_KEY;
  if (typeof rawKey !== 'string' || CONTROL_CHARS_RE.test(rawKey) || rawKey.trim().length === 0) {
    return activeTestSink !== null
      ? { sent: true, adapter: 'sink' }
      : { sent: false, adapter: 'noop' };
  }

  const baseUrl = resolveResendBaseUrl(env?.RESEND_API_BASE);
  if (baseUrl === null) {
    return { sent: false, adapter: 'resend' };
  }

  const from = resolveEmailFrom(env?.AUTH_EMAIL_FROM);
  const isZh = msg.locale === 'zh-CN';
  const subject = isZh
    ? msg.kind === 'password_reset'
      ? `${msg.brandName}：重置您的密码`
      : `${msg.brandName}：验证您的邮箱`
    : msg.kind === 'password_reset'
      ? `${msg.brandName}: Reset your password`
      : `${msg.brandName}: Verify your email`;
  const text = isZh
    ? msg.kind === 'password_reset'
      ? `请打开下方链接重置您的 ${msg.brandName} 密码（30 分钟内有效）：\n\n${msg.url}\n`
      : `请打开下方链接验证您的 ${msg.brandName} 邮箱地址：\n\n${msg.url}\n`
    : msg.kind === 'password_reset'
      ? `Reset your ${msg.brandName} password by opening the link below (expires in 30 minutes):\n\n${msg.url}\n`
      : `Verify your ${msg.brandName} email address by opening the link below:\n\n${msg.url}\n`;

  try {
    const res = await fetch(`${baseUrl}/emails`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${rawKey.trim()}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        from,
        to: [msg.to],
        subject,
        text,
      }),
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });
    void res.body?.cancel().catch(() => {});
    if (!res.ok) {
      console.error(
        JSON.stringify({
          event: 'recovery_email_delivery_failed',
          kind: msg.kind,
          status: res.status,
        }),
      );
    }
    return { sent: res.ok, adapter: 'resend' };
  } catch {
    console.error(
      JSON.stringify({
        event: 'recovery_email_delivery_failed',
        kind: msg.kind,
        status: 0,
      }),
    );
    return { sent: false, adapter: 'resend' };
  }
}
