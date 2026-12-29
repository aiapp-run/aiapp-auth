<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import { getSession, signOut } from '../lib/auth-client';
import { fetchAuthBrand, localizeAuthBrandSubtitle, localizedBrandLegalUrl, readInitialAuthBrand, type AuthBrandConfig } from '../lib/brand';
import { fetchBoundedJson } from '../lib/bounded-json';
import { isSafeObjectRecord } from '../lib/boundary-safety';
import { authLocale, t } from '../lib/i18n';
import {
  appAuthorizationCallback,
  navigateAppAuthorization,
  parseAppLoginContext,
  type AppLoginContext,
} from '../lib/app-authorization';
import {
  buildRecoveryRouteWithContext,
  clearRecoveryAppContext,
  saveRecoveryAppContext,
} from '../lib/recovery-context';
import { navigateToTarget } from '../lib/redirect';
import EmailPasswordAuthForm from './EmailPasswordAuthForm.vue';

const route = useRoute();
const consent = computed(() => route.path === '/app-consent');
const brand = ref<AuthBrandConfig>(readInitialAuthBrand());
const context = ref<AppLoginContext | null>(null);
const recoveryFlowId = ref<string | null>(null);
const loading = ref(true);
const busy = ref(false);
const error = ref(false);
const unconfirmed = ref(false);
const visitor = ref<string | null>(null);
const account = ref('');
const displayName = ref('');
const authTab = ref<'login' | 'register'>('login');
const authFormRef = ref<InstanceType<typeof EmailPasswordAuthForm> | null>(null);
const oauthQuery = window.location.search.slice(1);
const selectAccountPrompt = new URLSearchParams(oauthQuery).get('prompt') === 'select_account';

const brandInitial = computed(() => brand.value.name.trim().slice(0, 1).toUpperCase() || 'A');
const accountInitial = computed(
  () => (displayName.value || account.value || brand.value.name).trim().slice(0, 1).toUpperCase() || 'U',
);
const appHostLabel = computed(() => {
  if (!context.value) return '';
  try {
    return new URL(context.value.appOrigin).host;
  } catch {
    return context.value.appOrigin;
  }
});
const recoveryTarget = computed(() =>
  buildRecoveryRouteWithContext(recoveryFlowId.value, authLocale.value),
);

watch(
  [brand, authLocale],
  ([loaded]) => {
    document.title = `${t('app.titleAuthorizePrefix')} · ${loaded.name}`;
  },
  { immediate: true },
);

let cancelled = false;
onUnmounted(() => {
  cancelled = true;
});

onMounted(async () => {
  void fetchAuthBrand().then((loaded) => {
    if (cancelled) return;
    brand.value = loaded;
    document.documentElement.style.setProperty('--color-primary', loaded.accentColor);
  });
  try {
    const raw = await fetchBoundedJson('/api/app-identity/context', 'Unavailable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ oauthQuery }),
    });
    const loaded = parseAppLoginContext(raw, oauthQuery);
    const session = await getSession();
    const user = session.data?.user;
    context.value = loaded;
    visitor.value = user && !('isAnonymous' in user && user.isAnonymous === true) ? user.id : null;
    account.value = visitor.value ? user?.email ?? '' : '';
    displayName.value = visitor.value ? user?.name ?? '' : '';
    if (!consent.value && visitor.value && !selectAccountPrompt) {
      clearRecoveryAppContext();
      navigateToTarget(loaded.authorizePath);
      return;
    }
    recoveryFlowId.value = saveRecoveryAppContext({
      context: loaded,
      oauthQuery,
    });
  } catch {
    error.value = true;
  } finally {
    loading.value = false;
  }
});

function handleInlineAuthenticated(): void {
  if (!context.value) return;
  clearRecoveryAppContext();
  navigateToTarget(context.value.authorizePath);
}

async function switchAccount() {
  if (busy.value) return;
  busy.value = true;
  authFormRef.value?.clearError();
  try {
    await signOut();
  } catch {
  } finally {
    visitor.value = null;
    account.value = '';
    displayName.value = '';
    if (context.value && !recoveryFlowId.value) {
      recoveryFlowId.value = saveRecoveryAppContext({
        context: context.value,
        oauthQuery,
      });
    }
    busy.value = false;
  }
}

async function decide(accept: boolean) {
  if (busy.value || !context.value || !visitor.value) return;
  if (!consent.value && accept) {
    clearRecoveryAppContext();
    navigateToTarget(context.value.authorizePath);
    return;
  }
  busy.value = true;
  error.value = false;
  try {
    if (context.value.expiresAt <= Date.now()) throw new Error('Expired');
    const result: unknown = await fetchBoundedJson('/api/auth/oauth2/consent', 'Unconfirmed', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ accept, oauth_query: oauthQuery }),
    });
    if (!isSafeObjectRecord(result)) throw new Error('Invalid response');
    clearRecoveryAppContext();
    navigateAppAuthorization(appAuthorizationCallback(Reflect.get(result, 'url'), context.value));
  } catch {
    error.value = true;
    unconfirmed.value = true;
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <main class="domon-auth-shell">
    <section class="domon-auth-card" aria-labelledby="app-auth-title">
      <div class="domon-auth-brand-row">
        <span class="domon-auth-brand-mark" aria-hidden="true">{{ brandInitial }}</span>
        <div class="domon-auth-brand-text">
          <h1 id="app-auth-title">{{ brand.name }}</h1>
          <span class="domon-auth-subtitle">{{ localizeAuthBrandSubtitle(brand.subtitle, authLocale) }}</span>
        </div>
      </div>

      <p v-if="loading" role="status">{{ t('appAuth.loading') }}</p>
      <template v-else>
        <p v-if="error" class="domon-auth-error" role="alert">
          {{ unconfirmed ? t('appAuth.unableConfirm') : t('appAuth.invalidRequest') }}
        </p>
        <template v-if="context">
          <span class="domon-auth-app-pill" data-testid="app-domain">
            {{ t('appAuth.continueToApp', { app: appHostLabel }) }}
          </span>

          <template v-if="visitor && !unconfirmed">
            <div class="domon-auth-account-card">
              <span class="domon-auth-avatar" aria-hidden="true">{{ accountInitial }}</span>
              <div class="domon-auth-account-info">
                <span v-if="displayName" class="domon-auth-account-name">{{ displayName }}</span>
                <span class="domon-auth-account-email">{{ account }}</span>
              </div>
            </div>
            <p class="domon-auth-subtitle">{{ t('appAuth.scopeNotice') }}</p>
            <div class="domon-auth-actions">
              <button
                type="button"
                class="domon-auth-submit"
                :disabled="busy"
                data-testid="approve"
                @click="decide(true)"
              >
                {{ t('appAuth.continueAs', { account: account || displayName }) }}
              </button>
              <button
                type="button"
                class="domon-auth-secondary-btn"
                :disabled="busy"
                data-testid="switch-account"
                @click="switchAccount"
              >
                {{ t('appAuth.useAnotherAccount') }}
              </button>
              <button
                v-if="consent"
                type="button"
                class="domon-auth-secondary-btn"
                :disabled="busy"
                data-testid="deny"
                @click="decide(false)"
              >
                {{ t('appAuth.deny') }}
              </button>
            </div>
          </template>

          <template v-else-if="!visitor">
            <p class="domon-auth-subtitle">
              {{
                authTab === 'register'
                  ? t('appAuth.registerSubtitle', { brand: brand.name, app: appHostLabel })
                  : t('appAuth.signInSubtitle', { brand: brand.name, app: appHostLabel })
              }}
            </p>
            <EmailPasswordAuthForm
              ref="authFormRef"
              v-model:mode="authTab"
              :brand="brand"
              :disabled="busy"
              submit-test-id="app-sign-in"
              :recovery-to="recoveryTarget"
              @authenticated="handleInlineAuthenticated"
            />
          </template>
        </template>
      </template>

      <a :href="localizedBrandLegalUrl('/auth/apps', authLocale)">{{ t('appAuth.manageConnected') }}</a>
      <nav class="domon-auth-legal" :aria-label="t('auth.legalNavLabel')">
        <a :href="localizedBrandLegalUrl(brand.termsUrl ?? '/terms', authLocale)">{{ t('auth.termsLink') }}</a>
        <a :href="localizedBrandLegalUrl(brand.privacyUrl ?? '/privacy', authLocale)">{{ t('auth.privacyLink') }}</a>
      </nav>
    </section>
  </main>
</template>
