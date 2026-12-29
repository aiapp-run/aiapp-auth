<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue';
import { fetchAuthBrand, localizedBrandLegalUrl, readInitialAuthBrand, type AuthBrandConfig } from '../lib/brand';
import {
  createFormErrorState,
  MIN_PASSWORD_LENGTH,
  validateRecoveryEmailForm,
  validateRecoveryResetForm,
  type RecoveryFormField,
  type RecoveryResetField,
} from '../lib/form-validation';
import { authLocale, t } from '../lib/i18n';
import {
  parseRecoveryArrival,
  requestPasswordReset,
  submitPasswordReset,
  type RecoveryMode,
} from '../lib/recovery';
import {
  buildRecoveryResetRedirectUrl,
  resolveRecoveryAppContext,
  type ResolvedRecoveryAppContext,
} from '../lib/recovery-context';

const brand = ref<AuthBrandConfig>(readInitialAuthBrand());
const mode = ref<RecoveryMode>('recover');
const resetToken = ref<string | null>(null);
const invalidToken = ref(false);
const invalidVerification = ref(false);
const appContext = ref<ResolvedRecoveryAppContext>({ status: 'none' });

const email = ref('');
const newPassword = ref('');
const confirmPassword = ref('');
const emailInput = ref<HTMLInputElement | null>(null);
const newPasswordInput = ref<HTMLInputElement | null>(null);
const confirmPasswordInput = ref<HTMLInputElement | null>(null);
const busy = ref(false);
const formError = createFormErrorState<RecoveryFormField>();
const displayedError = formError.displayedError;
const requestSent = ref(false);
const resetDone = ref(false);

let expiryTimer: ReturnType<typeof setTimeout> | null = null;

function clearExpiryTimer(): void {
  if (expiryTimer !== null) {
    clearTimeout(expiryTimer);
    expiryTimer = null;
  }
}

function refreshAppContext(): ResolvedRecoveryAppContext {
  clearExpiryTimer();
  const resolved = resolveRecoveryAppContext({
    search: window.location.search,
    now: Date.now(),
  });
  appContext.value = resolved;
  if (resolved.status === 'active') {
    const remainingMs = Math.max(0, resolved.expiresAt - Date.now());
    expiryTimer = setTimeout(() => {
      expiryTimer = null;
      refreshAppContext();
    }, remainingMs + 50);
  }
  return resolved;
}

function handleAppReturnClick(event: MouseEvent): void {
  const latest = refreshAppContext();
  if (latest.status !== 'active') {
    event.preventDefault();
  }
}

function handleResetFieldInput(field: RecoveryResetField): void {
  if (formError.errorKey.value === 'recovery.passwordMismatch') {
    formError.clearError();
    return;
  }
  formError.clearErrorForField(field);
}

watch(
  [brand, authLocale],
  ([loaded]) => {
    document.title = `${loaded.name} · ${t('app.titleRecoverySuffix')}`;
  },
  { immediate: true },
);

let unmounted = false;
onUnmounted(() => {
  unmounted = true;
  clearExpiryTimer();
});

onMounted(() => {
  void fetchAuthBrand().then((loaded) => {
    if (unmounted) return;
    brand.value = loaded;
    document.documentElement.style.setProperty('--color-primary', loaded.accentColor);
  });

  const arrival = parseRecoveryArrival(window.location.search);
  mode.value = arrival.mode;
  resetToken.value = arrival.resetToken;
  invalidToken.value = arrival.invalidToken;
  invalidVerification.value = arrival.invalidVerification;
  refreshAppContext();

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
  const validation = validateRecoveryEmailForm({
    email: email.value,
    emailInput: emailInput.value,
  });
  if (validation !== null) {
    formError.setValidationError(validation.errorKey, validation.field);
    emailInput.value?.focus();
    return;
  }
  const trimmedEmail = email.value.trim();
  const latestContext = refreshAppContext();
  busy.value = true;
  formError.clearError();
  try {
    const redirectTo = buildRecoveryResetRedirectUrl(
      window.location.origin,
      latestContext.status === 'active' ? latestContext.id : null,
    );
    const result = await requestPasswordReset(trimmedEmail, redirectTo);
    if (!result.ok) {
      if (result.errorKey) {
        formError.setValidationError(result.errorKey, 'email');
      } else {
        formError.setServerError(result.message, 'recovery.sendResetFailed', 'email');
      }
      emailInput.value?.focus();
      return;
    }
    requestSent.value = true;
  } finally {
    busy.value = false;
  }
}

async function handleSubmitReset() {
  if (busy.value) return;
  formError.clearError();
  const validation = validateRecoveryResetForm({
    newPassword: newPassword.value,
    confirmPassword: confirmPassword.value,
  });
  if (validation !== null) {
    formError.setValidationError(validation.errorKey, validation.field);
    if (validation.field === 'newPassword') {
      newPasswordInput.value?.focus();
    } else {
      confirmPasswordInput.value?.focus();
    }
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
      if (result.errorKey) {
        formError.setValidationError(result.errorKey);
      } else {
        formError.setServerError(result.message, 'recovery.resetFailed');
      }
      return;
    }
    resetToken.value = null;
    newPassword.value = '';
    confirmPassword.value = '';
    resetDone.value = true;
    refreshAppContext();
  } finally {
    busy.value = false;
  }
}

function switchToRequestMode() {
  mode.value = 'recover';
  invalidToken.value = false;
  invalidVerification.value = false;
  formError.clearError();
  requestSent.value = false;
  refreshAppContext();
}
</script>

<template>
  <main class="domon-auth-shell">
    <section class="domon-auth-card" aria-labelledby="domon-recovery-title">
      <header class="domon-auth-header">
        <h1 id="domon-recovery-title">
          {{
            mode === 'reset'
              ? t('recovery.titleReset')
              : mode === 'verified'
                ? t('recovery.titleVerified')
                : t('recovery.titleRecover')
          }}
        </h1>
        <span style="font-size: 0.85rem; color: var(--color-muted)">{{ brand.name }}</span>
      </header>

      <span
        v-if="appContext.status === 'active'"
        class="domon-auth-app-pill"
        data-testid="recovery-app-context"
      >
        {{ t('appAuth.continueToApp', { app: appContext.appHost }) }}
      </span>
      <p
        v-else-if="appContext.status === 'expired'"
        class="domon-auth-notice"
        role="status"
        data-testid="recovery-app-expired"
      >
        {{
          appContext.appHost
            ? t('recovery.appContextExpired', { app: appContext.appHost })
            : t('recovery.appContextExpiredGeneric')
        }}
      </p>
      <p
        v-else-if="appContext.status === 'invalid'"
        class="domon-auth-notice"
        role="status"
        data-testid="recovery-app-invalid"
      >
        {{ t('recovery.appContextInvalid') }}
      </p>

      <template v-if="mode === 'verified'">
        <p v-if="invalidVerification" class="domon-auth-error" role="alert">
          {{ t('recovery.invalidVerification') }}
        </p>
        <p v-else role="status">{{ t('recovery.emailVerified') }}</p>
        <div class="domon-auth-actions">
          <router-link
            v-if="appContext.status === 'active'"
            :to="appContext.routerPath"
            data-testid="recovery-return-app-login"
            @click="handleAppReturnClick"
          >
            {{ t('recovery.continueToAppSignIn', { app: appContext.appHost }) }}
          </router-link>
          <template v-else>
            <a
              v-if="appContext.status === 'expired' && appContext.appOrigin && appContext.appHost"
              :href="appContext.appOrigin"
              rel="noopener noreferrer"
              data-testid="recovery-return-app-origin"
            >
              {{ t('recovery.returnToApp', { app: appContext.appHost }) }}
            </a>
            <router-link :to="localizedBrandLegalUrl('/login', authLocale)">{{ t('recovery.continueSignIn') }}</router-link>
          </template>
        </div>
      </template>

      <template v-else-if="mode === 'reset'">
        <template v-if="resetDone">
          <p role="status">{{ t('recovery.passwordUpdated') }}</p>
          <div class="domon-auth-actions">
            <router-link
              v-if="appContext.status === 'active'"
              :to="appContext.routerPath"
              data-testid="recovery-return-app-login"
              @click="handleAppReturnClick"
            >
              {{ t('recovery.continueToAppSignIn', { app: appContext.appHost }) }}
            </router-link>
            <template v-else>
              <a
                v-if="appContext.status === 'expired' && appContext.appOrigin && appContext.appHost"
                :href="appContext.appOrigin"
                rel="noopener noreferrer"
                data-testid="recovery-return-app-origin"
              >
                {{ t('recovery.returnToApp', { app: appContext.appHost }) }}
              </a>
              <router-link :to="localizedBrandLegalUrl('/login', authLocale)">{{ t('recovery.signIn') }}</router-link>
            </template>
          </div>
        </template>
        <template v-else-if="invalidToken || !resetToken">
          <p class="domon-auth-error" role="alert">
            {{ t('recovery.invalidResetLink') }}
          </p>
          <div class="domon-auth-actions">
            <button type="button" @click="switchToRequestMode">{{ t('recovery.requestNewLink') }}</button>
            <router-link
              v-if="appContext.status === 'active'"
              :to="appContext.routerPath"
              data-testid="recovery-return-app-login"
              @click="handleAppReturnClick"
            >
              {{ t('recovery.backToAppSignIn', { app: appContext.appHost }) }}
            </router-link>
            <template v-else>
              <a
                v-if="appContext.status === 'expired' && appContext.appOrigin && appContext.appHost"
                :href="appContext.appOrigin"
                rel="noopener noreferrer"
                data-testid="recovery-return-app-origin"
              >
                {{ t('recovery.returnToApp', { app: appContext.appHost }) }}
              </a>
              <router-link :to="localizedBrandLegalUrl('/login', authLocale)">{{ t('recovery.backToSignIn') }}</router-link>
            </template>
          </div>
        </template>
        <form v-else class="domon-auth-form" novalidate @submit.prevent="handleSubmitReset">
          <p v-if="displayedError" class="domon-auth-error" role="alert">{{ displayedError }}</p>
          <label class="domon-auth-field">
            <span>{{ t('recovery.newPassword') }}</span>
            <input
              ref="newPasswordInput"
              v-model="newPassword"
              type="password"
              required
              :minlength="MIN_PASSWORD_LENGTH"
              autocomplete="new-password"
              :aria-invalid="formError.isFieldInvalid('newPassword')"
              @input="handleResetFieldInput('newPassword')"
            />
            <small class="domon-auth-hint">{{ t('auth.passwordHint') }}</small>
          </label>
          <label class="domon-auth-field">
            <span>{{ t('recovery.confirmPassword') }}</span>
            <input
              ref="confirmPasswordInput"
              v-model="confirmPassword"
              type="password"
              required
              :minlength="MIN_PASSWORD_LENGTH"
              autocomplete="new-password"
              :aria-invalid="formError.isFieldInvalid('confirmPassword')"
              @input="handleResetFieldInput('confirmPassword')"
            />
          </label>
          <button type="submit" class="domon-auth-submit" :disabled="busy" :aria-busy="busy">
            {{ busy ? t('recovery.updating') : t('recovery.updatePassword') }}
          </button>
          <div class="domon-auth-actions">
            <router-link
              v-if="appContext.status === 'active'"
              :to="appContext.routerPath"
              data-testid="recovery-return-app-login"
              @click="handleAppReturnClick"
            >
              {{ t('recovery.backToAppSignIn', { app: appContext.appHost }) }}
            </router-link>
            <template v-else>
              <a
                v-if="appContext.status === 'expired' && appContext.appOrigin && appContext.appHost"
                :href="appContext.appOrigin"
                rel="noopener noreferrer"
                data-testid="recovery-return-app-origin"
              >
                {{ t('recovery.returnToApp', { app: appContext.appHost }) }}
              </a>
              <router-link :to="localizedBrandLegalUrl('/login', authLocale)">{{ t('recovery.backToSignIn') }}</router-link>
            </template>
          </div>
        </form>
      </template>

      <template v-else>
        <template v-if="requestSent">
          <p role="status">
            {{ t('recovery.resetSent') }}
          </p>
          <div class="domon-auth-actions">
            <router-link
              v-if="appContext.status === 'active'"
              :to="appContext.routerPath"
              data-testid="recovery-return-app-login"
              @click="handleAppReturnClick"
            >
              {{ t('recovery.backToAppSignIn', { app: appContext.appHost }) }}
            </router-link>
            <template v-else>
              <a
                v-if="appContext.status === 'expired' && appContext.appOrigin && appContext.appHost"
                :href="appContext.appOrigin"
                rel="noopener noreferrer"
                data-testid="recovery-return-app-origin"
              >
                {{ t('recovery.returnToApp', { app: appContext.appHost }) }}
              </a>
              <router-link :to="localizedBrandLegalUrl('/login', authLocale)">{{ t('recovery.backToSignIn') }}</router-link>
            </template>
          </div>
        </template>
        <form v-else class="domon-auth-form" novalidate @submit.prevent="handleRequestReset">
          <p v-if="displayedError" class="domon-auth-error" role="alert">{{ displayedError }}</p>
          <label class="domon-auth-field">
            <span>{{ t('recovery.accountEmail') }}</span>
            <input
              ref="emailInput"
              v-model="email"
              type="email"
              required
              autocomplete="email"
              :aria-invalid="formError.isFieldInvalid('email')"
              @input="formError.clearErrorForField('email')"
            />
          </label>
          <button type="submit" class="domon-auth-submit" :disabled="busy" :aria-busy="busy">
            {{ busy ? t('recovery.sending') : t('recovery.sendResetLink') }}
          </button>
          <div class="domon-auth-actions">
            <router-link
              v-if="appContext.status === 'active'"
              :to="appContext.routerPath"
              data-testid="recovery-return-app-login"
              @click="handleAppReturnClick"
            >
              {{ t('recovery.backToAppSignIn', { app: appContext.appHost }) }}
            </router-link>
            <template v-else>
              <a
                v-if="appContext.status === 'expired' && appContext.appOrigin && appContext.appHost"
                :href="appContext.appOrigin"
                rel="noopener noreferrer"
                data-testid="recovery-return-app-origin"
              >
                {{ t('recovery.returnToApp', { app: appContext.appHost }) }}
              </a>
              <router-link :to="localizedBrandLegalUrl('/login', authLocale)">{{ t('recovery.backToSignIn') }}</router-link>
            </template>
          </div>
        </form>
      </template>
      <nav class="domon-auth-legal" :aria-label="t('auth.legalNavLabel')">
        <a :href="localizedBrandLegalUrl(brand.termsUrl ?? '/terms', authLocale)">{{ t('auth.termsLink') }}</a>
        <a :href="localizedBrandLegalUrl(brand.privacyUrl ?? '/privacy', authLocale)">{{ t('auth.privacyLink') }}</a>
      </nav>
    </section>
  </main>
</template>
