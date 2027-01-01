export type AuthModeTab = 'login' | 'register';

export function nextAuthModeFromTabKey(key: string, current: AuthModeTab): AuthModeTab | null {
  switch (key) {
    case 'ArrowRight':
    case 'ArrowLeft':
      return current === 'login' ? 'register' : 'login';
    case 'Home':
      return 'login';
    case 'End':
      return 'register';
    default:
      return null;
  }
}
