<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import { getSession, signIn, signUp } from '../lib/auth-client';
import { DEFAULT_AUTH_BRAND, fetchAuthBrand, type AuthBrandConfig } from '../lib/brand';
import { sanitizeUiErrorMessage } from '../lib/bounded-json';
import { entryRedirectTarget, navigateToTarget, redirectFromLocation } from '../lib/redirect';

const route = useRoute();
const tab = ref<'login' | 'register'>('login');
const checkingSession = ref(true);
const busy = ref(false);
const errorMessage = ref('');
const brand = ref<AuthBrandConfig>(DEFAULT_AUTH_BRAND);

const email = ref('');
const password = ref('');
const name = ref('');

watch(
  () => route.query.tab,
  (value) => {
    tab.value = value === 'register' ? 'register' : 'login';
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
    document.title = `${loaded.name} · Account`;
    document.documentElement.style.setProperty('--color-primary', loaded.accentColor);
  });
  const target = entryRedirectTarget(redirectFromLocation());
  try {
    const { data } = await getSession();
    if (sessionCheckCancelled) return;
    if (data && !('isAnonymous' in data.user && data.user.isAnonymous === true)) {
      navigateToTarget(target);
      return;
    }
  } catch {
  }
  if (sessionCheckCancelled) return;
  checkingSession.value = false;
});

async function submit() {
  if (busy.value) return;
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
        errorMessage.value = sanitizeUiErrorMessage(res.error, 'Registration failed');
        return;
      }
    } else {
      const res = await signIn.email({
        email: email.value.trim(),
        password: password.value,
      });
      if (res.error) {
        errorMessage.value = sanitizeUiErrorMessage(res.error, 'Sign in failed');
        return;
      }
    }
    navigateToTarget(target);
  } catch {
    errorMessage.value = 'Authentication request failed';
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <main class="domon-auth-shell">
    <section class="domon-auth-card" aria-labelledby="domon-auth-title">
      <header class="domon-auth-header">
        <h1 id="domon-auth-title">{{ brand.name }}</h1>
        <div class="domon-auth-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            :aria-selected="tab === 'login'"
            @click="tab = 'login'"
          >
            Sign in
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="tab === 'register'"
            @click="tab = 'register'"
          >
            Register
          </button>
        </div>
      </header>

      <p v-if="checkingSession" role="status">Checking session…</p>
      <form v-else class="domon-auth-form" @submit.prevent="submit">
        <p v-if="errorMessage" class="domon-auth-error" role="alert">{{ errorMessage }}</p>
        <label v-if="tab === 'register'" class="domon-auth-field">
          <span>Display name</span>
          <input v-model="name" type="text" autocomplete="name" maxlength="80" />
        </label>
        <label class="domon-auth-field">
          <span>Email</span>
          <input
            v-model="email"
            type="email"
            required
            autocomplete="email"
            :aria-invalid="errorMessage !== '' ? true : undefined"
          />
        </label>
        <label class="domon-auth-field">
          <span>Password</span>
          <input
            v-model="password"
            type="password"
            required
            autocomplete="current-password"
            minlength="8"
            :aria-invalid="errorMessage !== '' ? true : undefined"
          />
        </label>
        <button type="submit" class="domon-auth-submit" :disabled="busy" :aria-busy="busy">
          {{ tab === 'register' ? 'Create account' : 'Sign in' }}
        </button>
        <div v-if="tab === 'login'" class="domon-auth-actions">
          <router-link to="/recovery">Forgot password?</router-link>
        </div>
      </form>
    </section>
  </main>
</template>
