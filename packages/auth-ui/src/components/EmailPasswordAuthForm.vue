<script setup lang="ts">
import { ref, watch } from 'vue';
import { signIn, signUp } from '../lib/auth-client';
import { nextAuthModeFromTabKey } from '../lib/auth-mode-tabs';
import { localizedBrandLegalUrl, type AuthBrandConfig } from '../lib/brand';
import {
  createFormErrorState,
  MIN_PASSWORD_LENGTH,
  validateAuthForm,
  type AuthFormField,
} from '../lib/form-validation';
import { authLocale, t } from '../lib/i18n';

const props = withDefaults(
  defineProps<{
    brand: AuthBrandConfig;
    mode: 'login' | 'register';
    recoveryTo: string;
    submitTestId?: string;
    disabled?: boolean;
  }>(),
  {
    disabled: false,
  },
);

const emit = defineEmits<{
  (e: 'update:mode', next: 'login' | 'register'): void;
  (e: 'authenticated', mode: 'login' | 'register'): void;
  (e: 'navigate-recovery'): void;
}>();

const busy = ref(false);
const email = ref('');
const password = ref('');
const name = ref('');
const acceptedTerms = ref(false);
const emailInput = ref<HTMLInputElement | null>(null);
const passwordInput = ref<HTMLInputElement | null>(null);
const termsInput = ref<HTMLInputElement | null>(null);
const loginTab = ref<HTMLButtonElement | null>(null);
const registerTab = ref<HTMLButtonElement | null>(null);
const formError = createFormErrorState<AuthFormField>();
const displayedError = formError.displayedError;

function switchMode(next: 'login' | 'register'): void {
  if (props.mode !== next) {
    emit('update:mode', next);
  }
  formError.clearError();
}

function handleTabKeydown(current: 'login' | 'register', event: KeyboardEvent): void {
  const next = nextAuthModeFromTabKey(event.key, current);
  if (next === null) return;
  event.preventDefault();
  switchMode(next);
  (next === 'login' ? loginTab : registerTab).value?.focus();
}

watch(
  () => props.mode,
  () => {
    formError.clearError();
  },
);

function focusField(field: AuthFormField): void {
  if (field === 'email') {
    emailInput.value?.focus();
    return;
  }
  if (field === 'password') {
    passwordInput.value?.focus();
    return;
  }
  termsInput.value?.focus();
}

async function submit(): Promise<void> {
  if (busy.value || props.disabled) return;
  const validation = validateAuthForm({
    email: email.value,
    password: password.value,
    mode: props.mode,
    acceptedTerms: acceptedTerms.value,
    emailInput: emailInput.value,
  });
  if (validation !== null) {
    formError.setValidationError(validation.errorKey, validation.field);
    focusField(validation.field);
    return;
  }
  busy.value = true;
  formError.clearError();
  try {
    if (props.mode === 'register') {
      const res = await signUp.email({
        email: email.value.trim(),
        password: password.value,
        name: name.value.trim() || email.value.trim().split('@')[0] || 'User',
      });
      if (res.error) {
        formError.setServerError(res.error, 'auth.registerFailed');
        return;
      }
    } else {
      const res = await signIn.email({
        email: email.value.trim(),
        password: password.value,
      });
      if (res.error) {
        formError.setServerError(res.error, 'auth.signInFailed');
        return;
      }
    }
    emit('authenticated', props.mode);
  } catch {
    formError.setValidationError('auth.requestFailed');
  } finally {
    busy.value = false;
  }
}

defineExpose({
  clearError: () => formError.clearError(),
});
</script>

<template>
  <div class="domon-auth-tabs" role="tablist">
    <button
      ref="loginTab"
      type="button"
      role="tab"
      :aria-selected="mode === 'login'"
      :tabindex="mode === 'login' ? 0 : -1"
      @click="switchMode('login')"
      @keydown="handleTabKeydown('login', $event)"
    >
      {{ t('auth.signInTab') }}
    </button>
    <button
      ref="registerTab"
      type="button"
      role="tab"
      :aria-selected="mode === 'register'"
      :tabindex="mode === 'register' ? 0 : -1"
      @click="switchMode('register')"
      @keydown="handleTabKeydown('register', $event)"
    >
      {{ t('auth.registerTab') }}
    </button>
  </div>

  <form class="domon-auth-form" novalidate @submit.prevent="submit">
    <p v-if="displayedError" class="domon-auth-error" role="alert">{{ displayedError }}</p>
    <label v-if="mode === 'register'" class="domon-auth-field">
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
        :aria-invalid="formError.isFieldInvalid('email')"
        @input="formError.clearErrorForField('email')"
      />
    </label>
    <label class="domon-auth-field">
      <span>{{ t('auth.password') }}</span>
      <input
        ref="passwordInput"
        v-model="password"
        type="password"
        required
        :autocomplete="mode === 'register' ? 'new-password' : 'current-password'"
        :minlength="MIN_PASSWORD_LENGTH"
        :aria-invalid="formError.isFieldInvalid('password')"
        @input="formError.clearErrorForField('password')"
      />
      <small v-if="mode === 'register'" class="domon-auth-hint">{{ t('auth.passwordHint') }}</small>
    </label>
    <label v-if="mode === 'register'" class="domon-auth-consent">
      <input
        ref="termsInput"
        v-model="acceptedTerms"
        type="checkbox"
        required
        :aria-invalid="formError.isFieldInvalid('terms')"
        @change="formError.clearErrorForField('terms')"
      />
      <span class="domon-auth-consent-text">
        {{ t('auth.acceptTermsPrefix') }}<a
          class="domon-auth-consent-link"
          :href="localizedBrandLegalUrl(brand.termsUrl ?? '/terms', authLocale)"
          target="_blank"
          rel="noopener noreferrer"
          @click.stop
        >{{ t('auth.termsLink') }}</a>{{ t('auth.acceptTermsAnd') }}<a
          class="domon-auth-consent-link"
          :href="localizedBrandLegalUrl(brand.privacyUrl ?? '/privacy', authLocale)"
          target="_blank"
          rel="noopener noreferrer"
          @click.stop
        >{{ t('auth.privacyPolicyLink') }}</a>{{ t('auth.acceptTermsSuffix') }}
      </span>
    </label>
    <button
      type="submit"
      class="domon-auth-submit"
      :disabled="busy || disabled"
      :aria-busy="busy"
      :data-testid="submitTestId"
    >
      {{ mode === 'register' ? t('auth.createAccount') : t('auth.signInButton') }}
    </button>
    <div v-if="mode === 'login'" class="domon-auth-actions">
      <router-link :to="recoveryTo" @click="emit('navigate-recovery')">{{ t('auth.forgotPassword') }}</router-link>
    </div>
  </form>
</template>
