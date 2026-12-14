import { buildTimeoutSignal, cancelResponseBody } from './request-guards';

type DshSessionEnv = {
  DSH_ENABLED?: string | undefined;
  DSH_PLATFORM_SERVICE?: {
    fetch(input: Request): Promise<Response>;
  } | undefined;
};

export function dshSessionRevocationEnabled(env: DshSessionEnv): boolean {
  return env.DSH_ENABLED === '1' && env.DSH_PLATFORM_SERVICE !== undefined;
}

const DSH_SESSION_REVOKE_TIMEOUT_MS = 5_000;

export async function revokeDshSession(env: DshSessionEnv, userId: string, sessionId: string): Promise<void> {
  if (!dshSessionRevocationEnabled(env)) return;
  const response = await env.DSH_PLATFORM_SERVICE!.fetch(
    new Request('https://dsh.internal/internal/revoke-session', {
      method: 'POST',
      redirect: 'manual',
      signal: buildTimeoutSignal(DSH_SESSION_REVOKE_TIMEOUT_MS),
      headers: {
        'x-domon-dsh-user': userId,
        'x-domon-dsh-session': sessionId,
      },
    }),
  );
  await cancelResponseBody(response);
  if (response.status !== 204) {
    throw new Error('DSH session revocation unavailable');
  }
}
