<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import { getSession } from '../lib/auth-client';
import { fetchAuthBrand, localizedBrandLegalUrl, readInitialAuthBrand, type AuthBrandConfig } from '../lib/brand';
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
import { authLocale, t } from '../lib/i18n';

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

const router = useRouter();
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
const brand = ref<AuthBrandConfig>(readInitialAuthBrand());
const currentUserName = ref('');
const currentUserEmail = ref('');
const signedOutAll = ref(false);
let cancelled = false;

function formatSessionTimestamp(raw: string): string {
  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed)) return raw;
  try {
    return new Intl.DateTimeFormat(authLocale.value === 'zh-CN' ? 'zh-CN' : 'en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(parsed));
  } catch {
    return raw.slice(0, 16).replace('T', ' ');
  }
}

function formatClientName(clientId: string): string {
  const normalized = clientId.trim().toLowerCase();
  if (normalized.startsWith('comfyui')) return 'ComfyUI Studio';
  if (normalized.startsWith('domon')) return 'DomonAI Workspace';
  if (normalized.startsWith('store') || normalized.includes('app-store')) return 'AI App Store';
  if (normalized.startsWith('dsh')) return 'DSH Workspace';
  if (normalized.startsWith('vivari')) return 'Vivari Studio';
  if (normalized.startsWith('gitcell')) return 'GitCell';
  return clientId;
}

function formatScopes(rawScopes: string): string {
  const trimmed = rawScopes.trim();
  let tokens: string[] = [];
  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        tokens = parsed.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
      }
    } catch {
      tokens = [];
    }
  }
  if (tokens.length === 0) {
    tokens = trimmed
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  if (tokens.length === 0) return rawScopes;
  return tokens
    .map((scope) => {
      if (scope === 'app:identity' || scope === 'openid') return t('connections.scopeIdentity');
      if (scope === 'profile') return t('connections.scopeProfile');
      if (scope === 'email') return t('connections.scopeEmail');
      return scope;
    })
    .join(' · ');
}
onUnmounted(() => {
  cancelled = true;
});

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
    error.value = t('connections.errLoadApps');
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
    sessionsError.value = t('connections.errLoadSessions');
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
  const currentTarget = `${window.location.pathname}${window.location.search}` || '/auth/apps';
  try {
    const { data } = await getSession();
    if (cancelled) return;
    if (!data || !isSafeObjectRecord(data.user) || Reflect.get(data.user, 'isAnonymous') === true) {
      await router.replace({ path: '/', query: { redirect: currentTarget } });
      return;
    }
    const rawName = Reflect.get(data.user, 'name');
    const rawEmail = Reflect.get(data.user, 'email');
    currentUserName.value = typeof rawName === 'string' ? rawName.trim() : '';
    currentUserEmail.value = typeof rawEmail === 'string' ? rawEmail.trim() : '';
  } catch {
    if (cancelled) return;
    await router.replace({ path: '/', query: { redirect: currentTarget } });
    return;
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
    error.value = t('connections.errRevokeApp');
  }
}

async function revokeSession(sessionId: string) {
  if (revokingSessionId.value !== null || revokingAll.value) return;
  const revokingCurrent = activeSessions.value.some((s) => s.id === sessionId && s.current);
  revokingSessionId.value = sessionId;
  revokeStatus.value = '';
  revokeError.value = '';
  try {
    const csrfToken = await fetchCsrfToken();
    const res = await fetchAuthUiResponse(
      `/api/auth/sessions/${encodeURIComponent(sessionId)}`,
      t('connections.errRevokeSession'),
      {
        method: 'DELETE',
        headers: {
          'X-CSRF-Token': csrfToken,
        },
      },
    );
    cancelResponseBody(res);
    revokeStatus.value = t('connections.sessionRevoked');
    if (revokingCurrent) {
      activeSessions.value = [];
      items.value = [];
      signedOutAll.value = true;
    } else {
      await loadSessions();
    }
  } catch (err) {
    revokeError.value = sanitizeUiErrorMessage(err, t('connections.errRevokeSession'));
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
      t('connections.errSignOutAll'),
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
    items.value = [];
    signedOutAll.value = true;
    revokeStatus.value =
      revoked === null
        ? t('connections.signedOutAllGeneric')
        : t('connections.signedOutCount', { count: revoked });
  } catch (err) {
    revokeError.value = sanitizeUiErrorMessage(err, t('connections.errSignOutAll'));
  } finally {
    revokingAll.value = false;
  }
}

onMounted(() => {
  void fetchAuthBrand().then((loaded) => {
    if (cancelled) return;
    brand.value = loaded;
    document.documentElement.style.setProperty('--color-primary', loaded.accentColor);
  });
  void load();
});
</script>

<template>
  <main class="domon-auth-shell" :data-active-panel="activePanel">
    <section class="domon-auth-card">
      <h1>{{ t('connections.title') }}</h1>
      <div v-if="currentUserEmail || currentUserName" class="domon-auth-account-card" data-testid="account-summary">
        <span class="domon-auth-avatar" aria-hidden="true">
          {{ (currentUserName || currentUserEmail).slice(0, 1).toUpperCase() }}
        </span>
        <div class="domon-auth-account-info">
          <span v-if="currentUserName" class="domon-auth-account-name">{{ currentUserName }}</span>
          <span v-if="currentUserEmail" class="domon-auth-account-email">{{ currentUserEmail }}</span>
        </div>
      </div>
      <p v-if="aiPolicy" class="domon-ai-policy" data-testid="ai-policy-notice">
        {{
          t('connections.aiPolicy', {
            byok: aiPolicy.byokInferenceEnabled ? t('connections.byokEnabled') : t('connections.byokDisabled'),
            boundary: aiPolicy.dataBoundary,
            ownership: aiPolicy.modelOwnership,
          })
        }}
      </p>
      <p v-if="loading">{{ t('connections.loading') }}</p>
      <p v-else-if="error" role="alert">{{ error }}</p>
      <p v-else-if="items.length === 0">{{ t('connections.emptyApps') }}</p>
      <ul v-else>
        <li v-for="item in items" :key="item.consentId">
          <span>
            <strong>{{ formatClientName(item.clientId) }}</strong>
            <template v-if="formatClientName(item.clientId) !== item.clientId"> ({{ item.clientId }})</template>
            · {{ formatScopes(item.scopes) }}
          </span>
          <button type="button" @click="revoke(item.clientId, item.consentId)">{{ t('connections.disconnectApp') }}</button>
        </li>
      </ul>
      <section class="domon-auth-sessions">
        <h2>{{ t('connections.activeSessions') }}</h2>
        <p v-if="sessionsLoading">{{ t('connections.loadingSessions') }}</p>
        <p v-else-if="sessionsError" role="alert">{{ sessionsError }}</p>
        <p v-else-if="activeSessions.length === 0">{{ t('connections.emptySessions') }}</p>
        <ul v-else data-testid="active-sessions-list">
          <li
            v-for="session in activeSessions"
            :key="session.id"
            :data-session-id="session.id"
            :data-current-session="session.current ? 'true' : 'false'"
          >
            <span>
              {{ session.current ? t('connections.currentSession') : t('connections.activeSession') }} · {{ t('connections.createdAt', { date: formatSessionTimestamp(session.createdAt) }) }}
            </span>
            <button
              type="button"
              :disabled="revokingSessionId === session.id || revokingAll"
              :data-testid="`revoke-session-${session.id}`"
              @click="revokeSession(session.id)"
            >
              {{
                revokingSessionId === session.id
                  ? t('connections.revoking')
                  : session.current
                    ? t('connections.signOutThisDevice')
                    : t('connections.revokeSession')
              }}
            </button>
          </li>
        </ul>
      </section>
      <div class="domon-auth-actions">
        <button
          v-if="!signedOutAll"
          type="button"
          :disabled="revokingAll || revokingSessionId !== null"
          data-testid="sign-out-all-sessions"
          @click="signOutAllSessions"
        >
          {{ revokingAll ? t('connections.signingOut') : t('connections.signOutAll') }}
        </button>
        <router-link
          v-if="signedOutAll || (!sessionsLoading && activeSessions.length === 0)"
          :to="authLocale === 'zh-CN' ? { path: '/', query: { lang: 'zh-CN' } } : '/'"
          class="domon-auth-submit"
          data-testid="sign-in-again-link"
        >
          {{ t('connections.signInAgain') }}
        </router-link>
        <p v-if="revokeStatus" role="status">{{ revokeStatus }}</p>
        <p v-else-if="revokeError" class="domon-auth-error" role="alert">{{ revokeError }}</p>
      </div>
      <nav class="domon-auth-legal" :aria-label="t('auth.legalNavLabel')">
        <a :href="localizedBrandLegalUrl(brand.termsUrl ?? '/terms', authLocale)">{{ t('auth.termsLink') }}</a>
        <a :href="localizedBrandLegalUrl(brand.privacyUrl ?? '/privacy', authLocale)">{{ t('auth.privacyLink') }}</a>
      </nav>
    </section>
  </main>
</template>
