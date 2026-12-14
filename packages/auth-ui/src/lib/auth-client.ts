import { createAuthClient } from 'better-auth/client';

export const authClient = createAuthClient({
  baseURL: typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1',
  disableDefaultFetchPlugins: true,
});

export const { signIn, signUp, signOut, useSession, getSession } = authClient;
