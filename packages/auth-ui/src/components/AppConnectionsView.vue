<script setup lang="ts">
import { onMounted, ref } from 'vue';
import {
  parseAccountPanel,
  parseAiPolicy,
  type AccountPanel,
  type AiPolicySummary,
} from '../lib/account-panel';
import {
  cancelResponseBody,
  fetchAuthUiResponse,
  fetchBoundedJson,
  sanitizeUiErrorMessage,
} from '../lib/bounded-json';
import { isSafeObjectRecord } from '../lib/boundary-safety';

interface AuthorizationItem {
  consentId: string;
  clientId: string;
  scopes: string;
  createdAt: string;
}

interface SessionItem {
  id: string;
  createdAt: string;
  expiresAt: string;
  current: boolean;
}

const items = ref<AuthorizationItem[]>([]);
const loading = ref(true);
const error = ref('');
const activeSessions = ref<SessionItem[]>([]);
const sessionsLoading = ref(true);
const sessionsError = ref('');
const revokingSessionId = ref<string | null>(null);
const revokingAll = ref(false);
const revokeStatus = ref('');
const revokeError = ref('');
const activePanel = ref<AccountPanel>('connections');
const aiPolicy = ref<AiPolicySummary | null>(null);

function isAuthorizationItem(value: unknown): value is AuthorizationItem {
  if (!isSafeObjectRecord(value)) return false;
  return (
    typeof Reflect.get(value, 'consentId') === 'string' &&
    typeof Reflect.get(value, 'clientId') === 'string' &&
    typeof Reflect.get(value, 'scopes') === 'string' &&
    typeof Reflect.get(value, 'createdAt') === 'string'
  );
}

function parseAuthorizations(raw: unknown): AuthorizationItem[] {
  if (!isSafeObjectRecord(raw)) return [];
  const list = Reflect.get(raw, 'authorizations');
  if (!Array.isArray(list)) return [];
  return list.filter(isAuthorizationItem);
}

function isSessionItem(value: unknown): value is SessionItem {
  if (!isSafeObjectRecord(value)) return false;
  return (
    typeof Reflect.get(value, 'id') === 'string' &&
    typeof Reflect.get(value, 'createdAt') === 'string' &&
    typeof Reflect.get(value, 'expiresAt') === 'string' &&
    typeof Reflect.get(value, 'current') === 'boolean'
  );
}

function parseSessions(raw: unknown): SessionItem[] {
  if (!isSafeObjectRecord(raw)) return [];
  const list = Reflect.get(raw, 'sessions');
  if (!Array.isArray(list)) return [];
  return list.filter(isSessionItem);
}

function parseCsrfToken(raw: unknown): string | null {
  if (!isSafeObjectRecord(raw)) return null;
  const token = Reflect.get(raw, 'csrf_token');
  return typeof token === 'string' && token.length > 0 ? token : null;
}

function parseRevokedCount(raw: unknown): number | null {
  if (!isSafeObjectRecord(raw)) return null;
  const revoked = Reflect.get(raw, 'revoked');
  return typeof revoked === 'number' && Number.isSafeInteger(revoked) && revoked >= 0 ? revoked : null;
}

async function fetchCsrfToken(): Promise<string> {
  const sessionRaw: unknown = await fetchBoundedJson('/api/auth/session', 'Unable to verify active session');
  const csrfToken = parseCsrfToken(sessionRaw);
  if (!csrfToken) {
    throw new Error('Missing CSRF token');
  }
  return csrfToken;
}

async function loadAuthorizations() {
  loading.value = true;
  error.value = '';
  try {
    const raw: unknown = await fetchBoundedJson('/api/app-identity/authorizations', 'Failed to load');
    items.value = parseAuthorizations(raw);
  } catch {
    error.value = 'Unable to load connected apps';
  } finally {
    loading.value = false;
  }
}

async function loadSessions() {
  sessionsLoading.value = true;
  sessionsError.value = '';
  try {
    const raw: unknown = await fetchBoundedJson('/api/auth/sessions', 'Failed to load sessions');
    activeSessions.value = parseSessions(raw);
  } catch {
    sessionsError.value = 'Unable to load active sessions';
  } finally {
    sessionsLoading.value = false;
  }
}

async function loadAiPolicy() {
  try {
    const raw: unknown = await fetchBoundedJson('/api/usage/ai-policy', 'Failed to load AI policy');
    aiPolicy.value = parseAiPolicy(raw);
  } catch {
    aiPolicy.value = null;
  }
}

async function load() {
  const params = new URLSearchParams(window.location.search);
  const parsedPanel = parseAccountPanel(params.get('panel'));
  if (parsedPanel !== null) {
    activePanel.value = parsedPanel;
  }
  await Promise.all([loadAuthorizations(), loadSessions(), loadAiPolicy()]);
}

async function revoke(clientId: string, consentId: string) {
  error.value = '';
  try {
    const res = await fetchAuthUiResponse('/api/app-identity/revoke', 'Failed to revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clientId, consentId }),
    });
    cancelResponseBody(res);
    items.value = items.value.filter((item) => item.consentId !== consentId);
  } catch {
    error.value = 'Unable to revoke application';
  }
}

async function revokeSession(sessionId: string) {
  if (revokingSessionId.value !== null || revokingAll.value) return;
  revokingSessionId.value = sessionId;
  revokeStatus.value = '';
  revokeError.value = '';
  try {
    const csrfToken = await fetchCsrfToken();
    const res = await fetchAuthUiResponse(
      `/api/auth/sessions/${encodeURIComponent(sessionId)}`,
      'Unable to revoke session',
      {
        method: 'DELETE',
        headers: {
          'X-CSRF-Token': csrfToken,
        },
      },
    );
    cancelResponseBody(res);
    revokeStatus.value = 'Session revoked.';
    await loadSessions();
  } catch (err) {
    revokeError.value = sanitizeUiErrorMessage(err, 'Unable to revoke session');
  } finally {
    revokingSessionId.value = null;
  }
}

async function signOutAllSessions() {
  if (revokingAll.value || revokingSessionId.value !== null) return;
  revokingAll.value = true;
  revokeStatus.value = '';
  revokeError.value = '';
  try {
    const csrfToken = await fetchCsrfToken();
    const revokeRaw: unknown = await fetchBoundedJson(
      '/api/auth/sessions/revoke-all',
      'Unable to sign out all sessions',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken,
        },
        body: JSON.stringify({}),
      },
    );
    const revoked = parseRevokedCount(revokeRaw);
    activeSessions.value = [];
    revokeStatus.value =
      revoked === null
        ? 'Signed out of all sessions.'
        : `Signed out of ${revoked} session${revoked === 1 ? '' : 's'}.`;
  } catch (err) {
    revokeError.value = sanitizeUiErrorMessage(err, 'Unable to sign out all sessions');
  } finally {
    revokingAll.value = false;
  }
}

onMounted(load);
</script>

<template>
  <main class="domon-auth-shell" :data-active-panel="activePanel">
    <section class="domon-auth-card">
      <h1>Connected Applications</h1>
      <p v-if="aiPolicy" class="domon-ai-policy" data-testid="ai-policy-notice">
        AI Policy: {{ aiPolicy.byokInferenceEnabled ? 'BYOK enabled' : 'BYOK disabled' }} · {{ aiPolicy.dataBoundary }} · {{ aiPolicy.modelOwnership }}
      </p>
      <p v-if="loading">Loading…</p>
      <p v-else-if="error" role="alert">{{ error }}</p>
      <p v-else-if="items.length === 0">No connected applications.</p>
      <ul v-else>
        <li v-for="item in items" :key="item.consentId">
          <span>{{ item.clientId }} ({{ item.scopes }})</span>
          <button type="button" @click="revoke(item.clientId, item.consentId)">Revoke</button>
        </li>
      </ul>
      <section class="domon-auth-sessions">
        <h2>Active Sessions</h2>
        <p v-if="sessionsLoading">Loading sessions…</p>
        <p v-else-if="sessionsError" role="alert">{{ sessionsError }}</p>
        <p v-else-if="activeSessions.length === 0">No active sessions.</p>
        <ul v-else data-testid="active-sessions-list">
          <li
            v-for="session in activeSessions"
            :key="session.id"
            :data-session-id="session.id"
            :data-current-session="session.current ? 'true' : 'false'"
          >
            <span>
              {{ session.current ? 'Current session' : 'Active' }} · Created {{ session.createdAt }}
            </span>
            <button
              type="button"
              :disabled="revokingSessionId === session.id || revokingAll"
              :data-testid="`revoke-session-${session.id}`"
              @click="revokeSession(session.id)"
            >
              {{ revokingSessionId === session.id ? 'Revoking…' : 'Revoke' }}
            </button>
          </li>
        </ul>
      </section>
      <div class="domon-auth-actions">
        <button
          type="button"
          :disabled="revokingAll || revokingSessionId !== null"
          data-testid="sign-out-all-sessions"
          @click="signOutAllSessions"
        >
          {{ revokingAll ? 'Signing out…' : 'Sign out all sessions' }}
        </button>
        <p v-if="revokeStatus" role="status">{{ revokeStatus }}</p>
        <p v-else-if="revokeError" role="alert">{{ revokeError }}</p>
      </div>
    </section>
  </main>
</template>
