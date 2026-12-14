<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { useRoute } from 'vue-router';
import { getSession } from '../lib/auth-client';
import { DEFAULT_AUTH_BRAND, fetchAuthBrand } from '../lib/brand';
import { fetchBoundedJson } from '../lib/bounded-json';
import { isSafeObjectRecord } from '../lib/boundary-safety';
import {
  appAuthorizationCallback,
  navigateAppAuthorization,
  parseAppLoginContext,
  type AppLoginContext,
} from '../lib/app-authorization';
import { navigateToTarget } from '../lib/redirect';

const route = useRoute();
const consent = computed(() => route.path === '/app-consent');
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

let cancelled = false;
onUnmounted(() => {
  cancelled = true;
});

onMounted(async () => {
  document.title = `Authorize App · ${DEFAULT_AUTH_BRAND.name}`;
  void fetchAuthBrand().then((loaded) => {
    if (cancelled) return;
    document.title = `Authorize App · ${loaded.name}`;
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
      <h1 id="app-auth-title">Authorize Application</h1>
      <p v-if="loading" role="status">Loading authorization request…</p>
      <template v-else>
        <p v-if="error" class="domon-auth-error" role="alert">
          {{ unconfirmed ? 'Unable to confirm authorization.' : 'Invalid or expired authorization request.' }}
        </p>
        <template v-if="context">
          <p data-testid="app-domain">{{ context.appOrigin }}</p>
          <p v-if="account">Signed in as {{ account }}</p>
          <p>This application requests identity verification only (scope: app:identity).</p>
          <div v-if="consent && visitor && !unconfirmed" class="domon-auth-actions">
            <button type="button" :disabled="busy" data-testid="deny" @click="decide(false)">Deny</button>
            <button type="button" :disabled="busy" data-testid="approve" @click="decide(true)">Allow</button>
          </div>
          <a v-else-if="!visitor" :href="loginPath" data-testid="app-sign-in">Sign in to continue</a>
        </template>
      </template>
      <a href="/auth/apps">Manage connected apps</a>
    </section>
  </main>
</template>
