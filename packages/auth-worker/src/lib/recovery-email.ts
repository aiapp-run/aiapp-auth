import type { DomonAuthBindings } from '../env';

export interface RecoveryEmailMessage {
  readonly kind: 'password_reset' | 'email_verification';
  readonly to: string;
  readonly url: string;
  readonly token: string;
  readonly brandName: string;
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
  const subject =
    msg.kind === 'password_reset'
      ? `${msg.brandName}: Reset your password`
      : `${msg.brandName}: Verify your email`;
  const text =
    msg.kind === 'password_reset'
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
