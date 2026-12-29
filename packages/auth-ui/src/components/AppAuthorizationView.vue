<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import { getSession, signIn, signOut, signUp } from '../lib/auth-client';
import { fetchAuthBrand, localizeAuthBrandSubtitle, localizedBrandLegalUrl, readInitialAuthBrand, type AuthBrandConfig } from '../lib/brand';
import { fetchBoundedJson } from '../lib/bounded-json';
import { isSafeObjectRecord } from '../lib/boundary-safety';
import { createFormErrorState, validateAuthForm, type AuthFormField } from '../lib/form-validation';
import { authLocale, t } from '../lib/i18n';
import {
  appAuthorizationCallback,
  navigateAppAuthorization,
  parseAppLoginContext,
  type AppLoginContext,
} from '../lib/app-authorization';
import { navigateToTarget } from '../lib/redirect';

const route = useRoute();
const consent = computed(() => route.path === '/app-consent');
const brand = ref<AuthBrandConfig>(readInitialAuthBrand());
const context = ref<AppLoginContext | null>(null);
const loading = ref(true);
const busy = ref(false);
const error = ref(false);
const unconfirmed = ref(false);
const visitor = ref<string | null>(null);
const account = ref('');
const displayName = ref('');
const authTab = ref<'login' | 'register'>('login');
const email = ref('');
const password = ref('');
const name = ref('');
const emailInput = ref<HTMLInputElement | null>(null);
const passwordInput = ref<HTMLInputElement | null>(null);
const authError = createFormErrorState<AuthFormField>();
const displayedError = authError.displayedError;
const oauthQuery = window.location.search.slice(1);
const selectAccountPrompt = new URLSearchParams(oauthQuery).get('prompt') === 'select_account';

function switchAuthTab(next: 'login' | 'register'): void {
  authTab.value = next;
  authError.clearError();
}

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
      navigateToTarget(loaded.authorizePath);
      return;
    }
  } catch {
    error.value = true;
  } finally {
    loading.value = false;
  }
});

async function submitInlineAuth() {
  if (busy.value || !context.value) return;
  const validation = validateAuthForm({
    email: email.value,
    password: password.value,
    mode: authTab.value,
    requireTerms: false,
    emailInput: emailInput.value,
  });
  if (validation !== null) {
    authError.setValidationError(validation.errorKey, validation.field);
    if (validation.field === 'email') {
      emailInput.value?.focus();
    } else {
      passwordInput.value?.focus();
    }
    return;
  }
  busy.value = true;
  authError.clearError();
  try {
    if (authTab.value === 'register') {
      const res = await signUp.email({
        email: email.value.trim(),
        password: password.value,
        name: name.value.trim() || email.value.trim().split('@')[0] || 'User',
      });
      if (res.error) {
        authError.setServerError(res.error, 'auth.registerFailed');
        return;
      }
    } else {
      const res = await signIn.email({
        email: email.value.trim(),
        password: password.value,
      });
      if (res.error) {
        authError.setServerError(res.error, 'auth.signInFailed');
        return;
      }
    }
    navigateToTarget(context.value.authorizePath);
  } catch {
    authError.setValidationError('auth.requestFailed');
  } finally {
    busy.value = false;
  }
}

async function switchAccount() {
  if (busy.value) return;
  busy.value = true;
  authError.clearError();
  try {
    await signOut();
  } catch {
  } finally {
    visitor.value = null;
    account.value = '';
    displayName.value = '';
    busy.value = false;
  }
}

async function decide(accept: boolean) {
  if (busy.value || !context.value || !visitor.value) return;
  if (!consent.value && accept) {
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
              {{ t('appAuth.signInSubtitle', { brand: brand.name, app: appHostLabel }) }}
            </p>
            <div class="domon-auth-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                :aria-selected="authTab === 'login'"
                @click="switchAuthTab('login')"
              >
                {{ t('auth.signInTab') }}
              </button>
              <button
                type="button"
                role="tab"
                :aria-selected="authTab === 'register'"
                @click="switchAuthTab('register')"
              >
                {{ t('auth.registerTab') }}
              </button>
            </div>
            <form class="domon-auth-form" novalidate @submit.prevent="submitInlineAuth">
              <p v-if="displayedError" class="domon-auth-error" role="alert">{{ displayedError }}</p>
              <label v-if="authTab === 'register'" class="domon-auth-field">
                <span>{{ t('auth.displayName') }}</span>
                <input v-model="name" type="text" autocomplete="name" maxlength="80" />
              </label>
              <label class="domon-auth-field">
                <span>{{ t('auth.email') }}</span>
                <input
                  ref="emailInput"
                  v-model="email"
                  type="email"
                  required
                  autocomplete="email"
                  :aria-invalid="authError.isFieldInvalid('email')"
                  @input="authError.clearErrorForField('email')"
                />
              </label>
              <label class="domon-auth-field">
                <span>{{ t('auth.password') }}</span>
                <input
                  ref="passwordInput"
                  v-model="password"
                  type="password"
                  required
                  :autocomplete="authTab === 'register' ? 'new-password' : 'current-password'"
                  minlength="8"
                  :aria-invalid="authError.isFieldInvalid('password')"
                  @input="authError.clearErrorForField('password')"
                />
              </label>
              <button
                type="submit"
                class="domon-auth-submit"
                :disabled="busy"
                :aria-busy="busy"
                data-testid="app-sign-in"
              >
                {{ authTab === 'register' ? t('auth.createAccount') : t('auth.signInButton') }}
              </button>
              <div v-if="authTab === 'login'" class="domon-auth-actions">
                <router-link :to="localizedBrandLegalUrl('/recovery', authLocale)">{{ t('auth.forgotPassword') }}</router-link>
              </div>
            </form>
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
