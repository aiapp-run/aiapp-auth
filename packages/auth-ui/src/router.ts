import { createRouter, createWebHistory } from 'vue-router';
import AuthView from './components/AuthView.vue';
import AppAuthorizationView from './components/AppAuthorizationView.vue';
import AppConnectionsView from './components/AppConnectionsView.vue';

export const router = createRouter({
  history: createWebHistory('/auth/'),
  routes: [
    { path: '/', alias: '/login', component: AuthView },
    { path: '/app-login', component: AppAuthorizationView },
    { path: '/app-consent', component: AppAuthorizationView },
    { path: '/apps', component: AppConnectionsView },
  ],
});
