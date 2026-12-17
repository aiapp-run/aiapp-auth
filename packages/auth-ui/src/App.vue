<script setup lang="ts">
import { authLocale, t, toggleAuthLocale } from './lib/i18n';
</script>

<template>
  <button
    type="button"
    class="domon-auth-lang-toggle"
    data-testid="auth-lang-toggle"
    :aria-label="t('lang.switchAria')"
    @click="toggleAuthLocale"
  >
    {{ authLocale === 'zh-CN' ? t('lang.switchToEn') : t('lang.switchToZh') }}
  </button>
  <router-view />
</template>
