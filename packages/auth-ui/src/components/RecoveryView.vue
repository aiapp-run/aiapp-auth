<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue';
import { DEFAULT_AUTH_BRAND, fetchAuthBrand, type AuthBrandConfig } from '../lib/brand';
import {
  parseRecoveryArrival,
  requestPasswordReset,
  submitPasswordReset,
  type RecoveryMode,
} from '../lib/recovery';

const brand = ref<AuthBrandConfig>(DEFAULT_AUTH_BRAND);
const mode = ref<RecoveryMode>('recover');
const resetToken = ref<string | null>(null);
const invalidToken = ref(false);
const invalidVerification = ref(false);

const email = ref('');
const newPassword = ref('');
const confirmPassword = ref('');
const busy = ref(false);
const errorMessage = ref('');
const requestSent = ref(false);
const resetDone = ref(false);

let unmounted = false;
onUnmounted(() => {
  unmounted = true;
});

onMounted(() => {
  void fetchAuthBrand().then((loaded) => {
    if (unmounted) return;
    brand.value = loaded;
    document.title = `${loaded.name} · Account Recovery`;
    document.documentElement.style.setProperty('--color-primary', loaded.accentColor);
  });

  const arrival = parseRecoveryArrival(window.location.search);
  mode.value = arrival.mode;
  resetToken.value = arrival.resetToken;
  invalidToken.value = arrival.invalidToken;
  invalidVerification.value = arrival.invalidVerification;

  if (window.location.search.includes('token=')) {
    const cleaned = new URL(window.location.href);
    cleaned.searchParams.delete('token');
    cleaned.searchParams.delete('error');
    const nextSearch = cleaned.searchParams.toString();
    const nextUrl = `${cleaned.pathname}${nextSearch ? `?${nextSearch}` : ''}`;
    window.history.replaceState(null, '', nextUrl);
  }
});

async function handleRequestReset() {
  if (busy.value) return;
  busy.value = true;
  errorMessage.value = '';
  try {
    const redirectTo = `${window.location.origin}/auth/recovery?mode=reset`;
    const result = await requestPasswordReset(email.value, redirectTo);
    if (!result.ok) {
      errorMessage.value = result.message;
      return;
    }
    requestSent.value = true;
  } finally {
    busy.value = false;
  }
}

async function handleSubmitReset() {
  if (busy.value) return;
  errorMessage.value = '';
  if (newPassword.value.length < 8) {
    errorMessage.value = 'Password must be at least 8 characters.';
    return;
  }
  if (newPassword.value !== confirmPassword.value) {
    errorMessage.value = 'Passwords do not match.';
    return;
  }
  const token = resetToken.value;
  if (!token) {
    invalidToken.value = true;
    return;
  }
  busy.value = true;
  try {
    const result = await submitPasswordReset(token, newPassword.value);
    if (!result.ok) {
      errorMessage.value = result.message;
      return;
    }
    resetToken.value = null;
    newPassword.value = '';
    confirmPassword.value = '';
    resetDone.value = true;
  } finally {
    busy.value = false;
  }
}

function switchToRequestMode() {
  mode.value = 'recover';
  invalidToken.value = false;
  invalidVerification.value = false;
  errorMessage.value = '';
  requestSent.value = false;
}
</script>

<template>
  <main class="domon-auth-shell">
    <section class="domon-auth-card" aria-labelledby="domon-recovery-title">
      <header class="domon-auth-header">
        <h1 id="domon-recovery-title">
          {{
            mode === 'reset'
              ? 'Reset password'
              : mode === 'verified'
                ? 'Email verification'
                : 'Account recovery'
          }}
        </h1>
        <span style="font-size: 0.85rem; color: var(--color-muted)">{{ brand.name }}</span>
      </header>

      <template v-if="mode === 'verified'">
        <p v-if="invalidVerification" class="domon-auth-error" role="alert">
          This verification link is invalid or has expired.
        </p>
        <p v-else role="status">Your email address has been verified.</p>
        <div class="domon-auth-actions">
          <router-link to="/login">Continue to sign in</router-link>
        </div>
      </template>

      <template v-else-if="mode === 'reset'">
        <template v-if="resetDone">
          <p role="status">Your password has been updated. Please sign in with your new password.</p>
          <div class="domon-auth-actions">
            <router-link to="/login">Sign in</router-link>
          </div>
        </template>
        <template v-else-if="invalidToken || !resetToken">
          <p class="domon-auth-error" role="alert">
            This password reset link is invalid or has expired.
          </p>
          <div class="domon-auth-actions">
            <button type="button" @click="switchToRequestMode">Request a new link</button>
            <router-link to="/login">Back to sign in</router-link>
          </div>
        </template>
        <form v-else class="domon-auth-form" @submit.prevent="handleSubmitReset">
          <p v-if="errorMessage" class="domon-auth-error" role="alert">{{ errorMessage }}</p>
          <label class="domon-auth-field">
            <span>New password</span>
            <input
              v-model="newPassword"
              type="password"
              required
              minlength="8"
              autocomplete="new-password"
            />
          </label>
          <label class="domon-auth-field">
            <span>Confirm password</span>
            <input
              v-model="confirmPassword"
              type="password"
              required
              minlength="8"
              autocomplete="new-password"
            />
          </label>
          <button type="submit" class="domon-auth-submit" :disabled="busy" :aria-busy="busy">
            {{ busy ? 'Updating…' : 'Update password' }}
          </button>
        </form>
      </template>

      <template v-else>
        <template v-if="requestSent">
          <p role="status">
            If an eligible account exists for this email, a password reset link has been sent.
          </p>
          <div class="domon-auth-actions">
            <router-link to="/login">Back to sign in</router-link>
          </div>
        </template>
        <form v-else class="domon-auth-form" @submit.prevent="handleRequestReset">
          <p v-if="errorMessage" class="domon-auth-error" role="alert">{{ errorMessage }}</p>
          <label class="domon-auth-field">
            <span>Account email</span>
            <input
              v-model="email"
              type="email"
              required
              autocomplete="email"
            />
          </label>
          <button type="submit" class="domon-auth-submit" :disabled="busy" :aria-busy="busy">
            {{ busy ? 'Sending…' : 'Send reset link' }}
          </button>
          <div class="domon-auth-actions">
            <router-link to="/login">Back to sign in</router-link>
          </div>
        </form>
      </template>
    </section>
  </main>
</template>
