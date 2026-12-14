import { drizzle, type DrizzleD1Database } from 'drizzle-orm/d1';
import type { DomonAuthBindings } from '../env';
import * as schema from './schema';

export type DomonDb = DrizzleD1Database<typeof schema>;

export function getDb(env: Pick<DomonAuthBindings, 'DATABASE'>): DomonDb {
  return drizzle(env.DATABASE, { schema, logger: false });
}
