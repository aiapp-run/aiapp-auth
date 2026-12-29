<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { getSession, signIn, signUp } from '../lib/auth-client';
import { fetchAuthBrand, localizeAuthBrandSubtitle, localizedBrandLegalUrl, readInitialAuthBrand, type AuthBrandConfig } from '../lib/brand';
import { sanitizeUiErrorMessage } from '../lib/bounded-json';
import { authLocale, t } from '../lib/i18n';
import { entryRedirectTarget, navigateToTarget, redirectFromLocation } from '../lib/redirect';

const route = useRoute();
const router = useRouter();
const tab = ref<'login' | 'register'>('login');
const checkingSession = ref(true);
const busy = ref(false);
const errorMessage = ref('');
const brand = ref<AuthBrandConfig>(readInitialAuthBrand());

const email = ref('');
const password = ref('');
const name = ref('');
const acceptedTerms = ref(false);
const emailInput = ref<HTMLInputElement | null>(null);
const passwordInput = ref<HTMLInputElement | null>(null);
const termsInput = ref<HTMLInputElement | null>(null);

function completeAuthenticatedNavigation(target: string): void {
  if (target === '/') {
    const panel = typeof route.query.panel === 'string' && route.query.panel.length > 0 ? route.query.panel : undefined;
    void router.replace(panel ? { path: '/apps', query: { panel } } : { path: '/apps' });
    checkingSession.value = false;
    return;
  }
  navigateToTarget(target);
}

watch(
  () => route.query.tab,
  (value) => {
    tab.value = value === 'register' ? 'register' : 'login';
  },
  { immediate: true },
);

watch(
  [brand, authLocale],
  ([loaded]) => {
    document.title = `${loaded.name} · ${t('app.titleAccountSuffix')}`;
  },
  { immediate: true },
);

let sessionCheckCancelled = false;
onUnmounted(() => {
  sessionCheckCancelled = true;
});

onMounted(async () => {
  void fetchAuthBrand().then((loaded) => {
    if (sessionCheckCancelled) return;
    brand.value = loaded;
    document.documentElement.style.setProperty('--color-primary', loaded.accentColor);
  });
  const target = entryRedirectTarget(redirectFromLocation());
  try {
    const { data } = await getSession();
    if (sessionCheckCancelled) return;
    if (data && !('isAnonymous' in data.user && data.user.isAnonymous === true)) {
      completeAuthenticatedNavigation(target);
      return;
    }
  } catch {
  }
  if (sessionCheckCancelled) return;
  checkingSession.value = false;
});

async function submit() {
  if (busy.value) return;
  const trimmedEmail = email.value.trim();
  if (trimmedEmail.length === 0 || trimmedEmail.length > 320 || !trimmedEmail.includes('@')) {
    errorMessage.value = t('auth.invalidEmail');
    emailInput.value?.focus();
    return;
  }
  if (password.value.length === 0) {
    errorMessage.value = t('auth.passwordRequired');
    passwordInput.value?.focus();
    return;
  }
  if (tab.value === 'register' && password.value.length < 8) {
    errorMessage.value = t('auth.passwordTooShort');
    passwordInput.value?.focus();
    return;
  }
  if (tab.value === 'register' && !acceptedTerms.value) {
    errorMessage.value = t('auth.acceptTerms');
    termsInput.value?.focus();
    return;
  }
  busy.value = true;
  errorMessage.value = '';
  const target = entryRedirectTarget(route.query.redirect);
  try {
    if (tab.value === 'register') {
      const res = await signUp.email({
        email: email.value.trim(),
        password: password.value,
        name: name.value.trim() || email.value.trim().split('@')[0] || 'User',
      });
      if (res.error) {
        errorMessage.value = sanitizeUiErrorMessage(res.error, t('auth.registerFailed'));
        return;
      }
    } else {
      const res = await signIn.email({
        email: email.value.trim(),
        password: password.value,
      });
      if (res.error) {
        errorMessage.value = sanitizeUiErrorMessage(res.error, t('auth.signInFailed'));
        return;
      }
    }
    completeAuthenticatedNavigation(target);
  } catch {
    errorMessage.value = t('auth.requestFailed');
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <main class="domon-auth-shell">
    <section class="domon-auth-card" aria-labelledby="domon-auth-title">
      <div class="domon-auth-brand-row">
        <span class="domon-auth-brand-mark" aria-hidden="true">{{ brand.name.trim().slice(0, 1).toUpperCase() || 'A' }}</span>
        <div class="domon-auth-brand-text">
          <h1 id="domon-auth-title">{{ brand.name }}</h1>
          <span class="domon-auth-subtitle">{{ localizeAuthBrandSubtitle(brand.subtitle, authLocale) }}</span>
        </div>
      </div>
      <div class="domon-auth-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          :aria-selected="tab === 'login'"
          @click="tab = 'login'; errorMessage = ''"
        >
          {{ t('auth.signInTab') }}
        </button>
        <button
          type="button"
          role="tab"
          :aria-selected="tab === 'register'"
          @click="tab = 'register'; errorMessage = ''"
        >
          {{ t('auth.registerTab') }}
        </button>
      </div>

      <p v-if="checkingSession" role="status">{{ t('auth.checkingSession') }}</p>
      <form v-else class="domon-auth-form" novalidate @submit.prevent="submit">
        <p v-if="errorMessage" class="domon-auth-error" role="alert">{{ errorMessage }}</p>
        <label v-if="tab === 'register'" class="domon-auth-field">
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
            :aria-invalid="errorMessage !== '' ? true : undefined"
          />
        </label>
        <label class="domon-auth-field">
          <span>{{ t('auth.password') }}</span>
          <input
            ref="passwordInput"
            v-model="password"
            type="password"
            required
            :autocomplete="tab === 'register' ? 'new-password' : 'current-password'"
            minlength="8"
            :aria-invalid="errorMessage !== '' ? true : undefined"
          />
          <small v-if="tab === 'register'" class="domon-auth-hint">{{ t('auth.passwordHint') }}</small>
        </label>
        <label v-if="tab === 'register'" class="domon-auth-consent">
          <input ref="termsInput" v-model="acceptedTerms" type="checkbox" required />
          <span>
            {{ t('auth.acceptTermsPrefix') }}<a
              :href="localizedBrandLegalUrl(brand.termsUrl ?? '/terms', authLocale)"
              target="_blank"
              rel="noopener noreferrer"
              @click.stop
            >{{ t('auth.termsLink') }}</a>{{ t('auth.acceptTermsAnd') }}<a
              :href="localizedBrandLegalUrl(brand.privacyUrl ?? '/privacy', authLocale)"
              target="_blank"
              rel="noopener noreferrer"
              @click.stop
            >{{ t('auth.privacyPolicyLink') }}</a>{{ t('auth.acceptTermsSuffix') }}
          </span>
        </label>
        <button type="submit" class="domon-auth-submit" :disabled="busy" :aria-busy="busy">
          {{ tab === 'register' ? t('auth.createAccount') : t('auth.signInButton') }}
        </button>
        <div v-if="tab === 'login'" class="domon-auth-actions">
          <router-link :to="localizedBrandLegalUrl('/recovery', authLocale)">{{ t('auth.forgotPassword') }}</router-link>
        </div>
      </form>
      <nav class="domon-auth-legal" :aria-label="t('auth.legalNavLabel')">
        <a :href="localizedBrandLegalUrl(brand.termsUrl ?? '/terms', authLocale)">{{ t('auth.termsLink') }}</a>
        <a :href="localizedBrandLegalUrl(brand.privacyUrl ?? '/privacy', authLocale)">{{ t('auth.privacyLink') }}</a>
      </nav>
    </section>
  </main>
</template>
