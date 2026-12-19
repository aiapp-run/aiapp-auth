<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import { getSession } from '../lib/auth-client';
import { DEFAULT_AUTH_BRAND, fetchAuthBrand, localizedBrandLegalUrl, type AuthBrandConfig } from '../lib/brand';
import { fetchBoundedJson } from '../lib/bounded-json';
import { isSafeObjectRecord } from '../lib/boundary-safety';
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
const brand = ref<AuthBrandConfig>(DEFAULT_AUTH_BRAND);
const context = ref<AppLoginContext | null>(null);
const loading = ref(true);
const busy = ref(false);
const error = ref(false);
const unconfirmed = ref(false);
const visitor = ref<string | null>(null);
const account = ref('');
const oauthQuery = window.location.search.slice(1);
const loginPath = computed(() =>
  context.value ? `/auth/?redirect=${encodeURIComponent(context.value.authorizePath)}` : '/auth/',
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
    if (!consent.value && visitor.value) {
      navigateToTarget(loaded.authorizePath);
      return;
    }
  } catch {
    error.value = true;
  } finally {
    loading.value = false;
  }
});

async function decide(accept: boolean) {
  if (busy.value || !context.value || !visitor.value) return;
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
      <h1 id="app-auth-title">{{ t('appAuth.title') }}</h1>
      <p v-if="loading" role="status">{{ t('appAuth.loading') }}</p>
      <template v-else>
        <p v-if="error" class="domon-auth-error" role="alert">
          {{ unconfirmed ? t('appAuth.unableConfirm') : t('appAuth.invalidRequest') }}
        </p>
        <template v-if="context">
          <p data-testid="app-domain">{{ context.appOrigin }}</p>
          <p v-if="account">{{ t('appAuth.signedInAs', { account }) }}</p>
          <p>{{ t('appAuth.scopeNotice') }}</p>
          <div v-if="consent && visitor && !unconfirmed" class="domon-auth-actions">
            <button type="button" :disabled="busy" data-testid="deny" @click="decide(false)">{{ t('appAuth.deny') }}</button>
            <button type="button" :disabled="busy" data-testid="approve" @click="decide(true)">{{ t('appAuth.allow') }}</button>
          </div>
          <a v-else-if="!visitor" :href="loginPath" data-testid="app-sign-in">{{ t('appAuth.signInContinue') }}</a>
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
