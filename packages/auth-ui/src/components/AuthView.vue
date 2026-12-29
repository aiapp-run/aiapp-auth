<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { getSession } from '../lib/auth-client';
import { fetchAuthBrand, localizeAuthBrandSubtitle, localizedBrandLegalUrl, readInitialAuthBrand, type AuthBrandConfig } from '../lib/brand';
import { authLocale, t } from '../lib/i18n';
import { entryRedirectTarget, navigateToTarget, redirectFromLocation } from '../lib/redirect';
import EmailPasswordAuthForm from './EmailPasswordAuthForm.vue';

const route = useRoute();
const router = useRouter();
const tab = ref<'login' | 'register'>('login');
const checkingSession = ref(true);
const brand = ref<AuthBrandConfig>(readInitialAuthBrand());

function completeAuthenticatedNavigation(target: string): void {
  if (target === '/') {
    const panel = typeof route.query.panel === 'string' && route.query.panel.length > 0 ? route.query.panel : undefined;
    void router.replace(panel ? { path: '/apps', query: { panel } } : { path: '/apps' });
    checkingSession.value = false;
    return;
  }
  navigateToTarget(target);
}

function handleAuthenticated(): void {
  completeAuthenticatedNavigation(entryRedirectTarget(route.query.redirect));
}

watch(
  () => route.query.tab,
  (value) => {
    const nextTab = value === 'register' ? 'register' : 'login';
    if (tab.value !== nextTab) {
      tab.value = nextTab;
    }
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

      <p v-if="checkingSession" role="status">{{ t('auth.checkingSession') }}</p>
      <EmailPasswordAuthForm
        v-else
        v-model:mode="tab"
        :brand="brand"
        :recovery-to="localizedBrandLegalUrl('/recovery', authLocale)"
        @authenticated="handleAuthenticated"
      />
      <nav class="domon-auth-legal" :aria-label="t('auth.legalNavLabel')">
        <a :href="localizedBrandLegalUrl(brand.termsUrl ?? '/terms', authLocale)">{{ t('auth.termsLink') }}</a>
        <a :href="localizedBrandLegalUrl(brand.privacyUrl ?? '/privacy', authLocale)">{{ t('auth.privacyLink') }}</a>
      </nav>
    </section>
  </main>
</template>
