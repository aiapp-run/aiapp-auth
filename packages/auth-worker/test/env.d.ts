import type { D1Migration } from '@cloudflare/vitest-pool-workers';
import type { DomonAuthBindings } from '../src/env';

declare global {
  namespace Cloudflare {
    interface Env extends DomonAuthBindings {
      TEST_MIGRATIONS?: D1Migration[];
    }
  }
}

declare module 'cloudflare:test' {
  interface ProvidedEnv extends DomonAuthBindings {
    TEST_MIGRATIONS?: D1Migration[];
  }
}
