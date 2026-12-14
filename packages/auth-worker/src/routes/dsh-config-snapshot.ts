import { Hono, type Handler } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { and, eq, inArray, sql } from 'drizzle-orm';
import { HTTPException } from 'hono/http-exception';
import { getDb } from '../db/client';
import { dshConfigSnapshotEntries } from '../db/schema';
import {
  isForbiddenProtoKey,
  isJsonContentType,
  isRecord,
  jsonNoStoreResponse,
  matchesIfNoneMatch,
  methodNotAllowedResponse,
  parseBoundedJson,
  parseEntityTagList,
  sha256Hex,
} from '../lib/request-guards';
import type { AuthRouteEnv } from '../lib/web-session';
import { rateLimitedWrite, requireUser, resolveUser } from '../middleware/auth-guard';

export const CONFIG_SNAPSHOT_VERSION = 'dsh-config-snapshot/v1';
const CONFIG_SNAPSHOT_MAX_ENTRIES = 128;
const CONFIG_SNAPSHOT_MAX_TOTAL_BYTES = 256 * 1024;
const CONFIG_SNAPSHOT_MAX_BATCH = 64;
const CONFIG_SNAPSHOT_MAX_ENTRY_BYTES = 64 * 1024;
const CONFIG_SNAPSHOT_BODY_LIMIT = 96 * 1024;
const CONFIG_SNAPSHOT_MAX_CLOCK_SKEW_MS = 2 * 60_000;
const CONFIG_SNAPSHOT_KEY_LIMIT = 128;

const CONFIG_SNAPSHOT_RESERVED_PREFIXES = [
  'credential-ref:',
  'credential-record:',
  'attachment-pending:',
] as const;

const CONFIG_SNAPSHOT_RESERVED_KEYS = [
  'dsh-settings-overrides',
  'dsh-plugin-installed',
  'dsh-plugin-disabled',
  'dsh-plugin-install-registry',
  'dsh-optional-bundle-enabled',
] as const;

const badRequest = (message: string) =>
  new HTTPException(400, {
    res: jsonNoStoreResponse({ code: 'BAD_REQUEST', message }, 400, {
      'Cache-Control': 'private, no-store',
    }),
  });

const keyIsPrintableAscii = (key: string): boolean => {
  if (key.length < 1 || key.length > CONFIG_SNAPSHOT_KEY_LIMIT) return false;
  for (let i = 0; i < key.length; i += 1) {
    const code = key.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) return false;
  }
  return true;
};

const keyIsReserved = (key: string): boolean =>
  CONFIG_SNAPSHOT_RESERVED_PREFIXES.some((prefix) => key.startsWith(prefix)) ||
  CONFIG_SNAPSHOT_RESERVED_KEYS.some((reserved) => reserved === key);

interface SnapshotEntryInput {
  readonly value: unknown;
  readonly updatedAt: number;
}

const CONFIG_SNAPSHOT_STREAM_LIMIT_BYTES = 96 * 1024;
const snapshotEncoder = new TextEncoder();
const snapshotDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

const readBoundedJson = async (request: Request): Promise<unknown> => {
  const rawLength = request.headers.get('content-length');
  if (rawLength !== null) {
    const trimmedLength = rawLength.trim();
    if (!/^\d+$/.test(trimmedLength)) {
      await request.body?.cancel().catch(() => {});
      throw badRequest('config-snapshot Content-Length must be a non-negative integer');
    }
    const declaredLength = Number(trimmedLength);
    if (!Number.isSafeInteger(declaredLength) || declaredLength > CONFIG_SNAPSHOT_STREAM_LIMIT_BYTES) {
      await request.body?.cancel().catch(() => {});
      throw new HTTPException(413, {
        res: jsonNoStoreResponse(
          {
            code: 'PAYLOAD_TOO_LARGE',
            message: `config-snapshot body exceeds ${String(CONFIG_SNAPSHOT_STREAM_LIMIT_BYTES)} bytes`,
          },
          413,
        ),
      });
    }
  }
  if (request.body === null) return {};
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value === undefined) continue;
      total += value.byteLength;
      if (total > CONFIG_SNAPSHOT_STREAM_LIMIT_BYTES) {
        await reader.cancel().catch(() => {});
        throw new HTTPException(413, {
          res: jsonNoStoreResponse(
            {
              code: 'PAYLOAD_TOO_LARGE',
              message: `config-snapshot body exceeds ${String(CONFIG_SNAPSHOT_STREAM_LIMIT_BYTES)} bytes`,
            },
            413,
          ),
        });
      }
      chunks.push(value);
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  let decoded: string;
  try {
    decoded = snapshotDecoder.decode(merged);
  } catch {
    throw badRequest('config-snapshot body must be valid UTF-8 JSON');
  }
  const parsed = parseBoundedJson(decoded, CONFIG_SNAPSHOT_STREAM_LIMIT_BYTES * 2);
  if (!parsed.ok) {
    throw badRequest('config-snapshot body must be valid safe JSON');
  }
  return parsed.value;
};

const parseBatch = async (
  c: Parameters<Handler<AuthRouteEnv>>[0],
): Promise<Record<string, SnapshotEntryInput>> => {
  const body: unknown = await readBoundedJson(c.req.raw);
  if (!isRecord(body)) {
    throw badRequest('config-snapshot body must be an object');
  }
  const rawVersion: unknown = Reflect.get(body, 'version');
  if (
    rawVersion !== undefined &&
    (typeof rawVersion !== 'string' || rawVersion !== CONFIG_SNAPSHOT_VERSION)
  ) {
    throw badRequest(
      `config-snapshot body version must be ${CONFIG_SNAPSHOT_VERSION} when present`,
    );
  }
  const rawEntries: unknown = Reflect.get(body, 'entries');
  if (!isRecord(rawEntries)) {
    throw badRequest('config-snapshot entries must be an object');
  }
  const keys = Object.getOwnPropertyNames(rawEntries);
  if (keys.length < 1 || keys.length > CONFIG_SNAPSHOT_MAX_BATCH) {
    throw badRequest(`config-snapshot batch must carry 1..${CONFIG_SNAPSHOT_MAX_BATCH} entries`);
  }
  const now = Date.now();
  const parsed: Record<string, SnapshotEntryInput> = {};
  for (const key of keys) {
    if (!keyIsPrintableAscii(key) || keyIsReserved(key)) {
      throw badRequest(`config-snapshot entry key rejected: ${key.slice(0, 64)}`);
    }
    const entry: unknown = Reflect.get(rawEntries, key);
    if (!isRecord(entry)) {
      throw badRequest(`config-snapshot entry ${key.slice(0, 64)} must be { value, updated_at }`);
    }
    const value: unknown = Reflect.get(entry, 'value');
    const updatedAt: unknown = Reflect.get(entry, 'updated_at');
    if (
      typeof updatedAt !== 'number' ||
      !Number.isSafeInteger(updatedAt) ||
      updatedAt <= 0 ||
      updatedAt > now + CONFIG_SNAPSHOT_MAX_CLOCK_SKEW_MS
    ) {
      throw badRequest(
        `config-snapshot entry ${key.slice(0, 64)} updated_at must be a near-current millisecond stamp`,
      );
    }
    const serialized = JSON.stringify(value ?? null);
    if (
      serialized === undefined ||
      snapshotEncoder.encode(serialized).byteLength > CONFIG_SNAPSHOT_MAX_ENTRY_BYTES
    ) {
      throw badRequest(
        `config-snapshot entry ${key.slice(0, 64)} value exceeds ${CONFIG_SNAPSHOT_MAX_ENTRY_BYTES} bytes`,
      );
    }
    parsed[key] = { value, updatedAt };
  }
  return parsed;
};

const computeSnapshotEtag = async (payload: unknown): Promise<string> =>
  `"${await sha256Hex(JSON.stringify(payload))}"`;

const isWellFormedIfMatch = (header: string): boolean => parseEntityTagList(header) !== null;

const matchesIfMatch = (header: string, etag: string): boolean => {
  const tokens = parseEntityTagList(header);
  if (!tokens) return false;
  if (tokens.length === 1 && tokens[0] === '*') return true;
  return tokens.some((candidate) => candidate === etag);
};

type StoredSnapshotRow = typeof dshConfigSnapshotEntries.$inferSelect;

const buildSnapshotPayloadAndEtag = async (rows: readonly StoredSnapshotRow[]) => {
  const sorted = [...rows].sort((a, b) =>
    a.entryKey < b.entryKey ? -1 : a.entryKey > b.entryKey ? 1 : 0,
  );
  const entries: Record<string, { value: unknown; updated_at: number }> = {};
  let updated: number | null = null;
  for (const row of sorted) {
    const parsedRow = parseBoundedJson(row.valueJson, CONFIG_SNAPSHOT_STREAM_LIMIT_BYTES * 2);
    const parsed: unknown = parsedRow.ok ? parsedRow.value : row.valueJson;
    entries[row.entryKey] = { value: parsed, updated_at: row.updatedAt };
    if (updated === null || row.updatedAt > updated) updated = row.updatedAt;
  }
  const payload = { version: CONFIG_SNAPSHOT_VERSION, entries, updated_at: updated };
  const etag = await computeSnapshotEtag(payload);
  return { payload, etag };
};

export const dshConfigSnapshotRouter = new Hono<AuthRouteEnv>();

dshConfigSnapshotRouter.use('/api/dsh/config-snapshot', async (c, next) => {
  c.header('Cache-Control', 'private, no-store');
  await next();
});

dshConfigSnapshotRouter.use('/api/dsh/config-snapshot/*', async (c, next) => {
  c.header('Cache-Control', 'private, no-store');
  await next();
});

dshConfigSnapshotRouter.get('/api/dsh/config-snapshot', requireUser, async (c) => {
  const user = await resolveUser(c);
  if (!user) return c.json({ error: 'UNAUTHORIZED' }, 401);
  const rows = await getDb(c.env).query.dshConfigSnapshotEntries.findMany({
    where: eq(dshConfigSnapshotEntries.userId, user.id),
  });
  const { payload, etag } = await buildSnapshotPayloadAndEtag(rows);
  c.header('ETag', etag);
  if (matchesIfNoneMatch(c.req.header('if-none-match'), etag)) {
    return c.body(null, 304);
  }
  return c.json(payload);
});

dshConfigSnapshotRouter.put(
  '/api/dsh/config-snapshot',
  requireUser,
  rateLimitedWrite('dsh-config-snapshot'),
  async (c, next) => {
    if (!isJsonContentType(c.req.header('content-type'))) {
      return c.json(
        {
          code: 'UNSUPPORTED_MEDIA_TYPE',
          message: 'Content-Type must be application/json',
        },
        415,
        { 'Cache-Control': 'no-store' },
      );
    }
    await next();
  },
  bodyLimit({
    maxSize: CONFIG_SNAPSHOT_BODY_LIMIT,
    onError: (c) =>
      c.json(
        {
          code: 'PAYLOAD_TOO_LARGE',
          message: `config-snapshot body exceeds ${CONFIG_SNAPSHOT_BODY_LIMIT} bytes`,
        },
        413,
        { 'Cache-Control': 'no-store' },
      ),
  }),
  async (c) => {
    const user = await resolveUser(c);
    if (!user) return c.json({ error: 'UNAUTHORIZED' }, 401);
    const batch = await parseBatch(c);
    const db = getDb(c.env);
    const stored = await db.query.dshConfigSnapshotEntries.findMany({
      where: eq(dshConfigSnapshotEntries.userId, user.id),
    });
    if (c.req.raw.headers.has('if-match')) {
      const ifMatchHeader = c.req.raw.headers.get('if-match') ?? '';
      if (!isWellFormedIfMatch(ifMatchHeader)) {
        throw badRequest('config-snapshot If-Match header must be a well-formed ETag list');
      }
      const { etag: currentEtag } = await buildSnapshotPayloadAndEtag(stored);
      if (!matchesIfMatch(ifMatchHeader, currentEtag)) {
        c.header('ETag', currentEtag);
        return c.json(
          {
            code: 'CONFLICT',
            message: 'config-snapshot If-Match ETag mismatch; retry with the latest ETag',
            etag: currentEtag,
          },
          409,
        );
      }
    }
    const storedByKey = new Map(stored.map((row) => [row.entryKey, row]));
    let totalEntries = stored.length;
    let totalBytes = stored.reduce(
      (sum, row) => sum + snapshotEncoder.encode(row.valueJson).byteLength,
      0,
    );
    for (const [key, entry] of Object.entries(batch)) {
      const current = storedByKey.get(key);
      if (current !== undefined && entry.updatedAt <= current.updatedAt) continue;
      const serialized = JSON.stringify(entry.value ?? null);
      const bytes = snapshotEncoder.encode(serialized).byteLength;
      if (current === undefined) totalEntries += 1;
      else totalBytes -= snapshotEncoder.encode(current.valueJson).byteLength;
      totalBytes += bytes;
    }
    if (totalEntries > CONFIG_SNAPSHOT_MAX_ENTRIES || totalBytes > CONFIG_SNAPSHOT_MAX_TOTAL_BYTES) {
      throw badRequest(
        `config-snapshot exceeds the per-account caps (${CONFIG_SNAPSHOT_MAX_ENTRIES} entries / ${CONFIG_SNAPSHOT_MAX_TOTAL_BYTES} bytes)`,
      );
    }

    const writes = Object.entries(batch)
      .filter(([key, entry]) => {
        const current = storedByKey.get(key);
        return current === undefined || entry.updatedAt > current.updatedAt;
      })
      .map(([key, entry]) =>
        db
          .insert(dshConfigSnapshotEntries)
          .values({
            userId: user.id,
            entryKey: key,
            valueJson: JSON.stringify(entry.value ?? null),
            updatedAt: entry.updatedAt,
          })
          .onConflictDoUpdate({
            target: [dshConfigSnapshotEntries.userId, dshConfigSnapshotEntries.entryKey],
            set: {
              valueJson: sql`excluded.value_json`,
              updatedAt: sql`excluded.updated_at`,
            },
            setWhere: sql`excluded.updated_at > ${dshConfigSnapshotEntries.updatedAt}`,
          }),
      );
    const [firstWrite, ...restWrites] = writes;
    if (firstWrite !== undefined) {
      await db.batch([firstWrite, ...restWrites]);
    }

    const submittedKeys = Object.getOwnPropertyNames(batch);
    const winners = submittedKeys.length
      ? await db
          .select({
            entryKey: dshConfigSnapshotEntries.entryKey,
            updatedAt: dshConfigSnapshotEntries.updatedAt,
          })
          .from(dshConfigSnapshotEntries)
          .where(
            and(
              eq(dshConfigSnapshotEntries.userId, user.id),
              inArray(dshConfigSnapshotEntries.entryKey, submittedKeys),
            ),
          )
      : [];
    const acknowledged: Record<string, { updated_at: number }> = {};
    for (const row of winners) {
      acknowledged[row.entryKey] = { updated_at: row.updatedAt };
    }
    const afterRows =
      firstWrite !== undefined
        ? await db.query.dshConfigSnapshotEntries.findMany({
            where: eq(dshConfigSnapshotEntries.userId, user.id),
          })
        : stored;
    const { etag: nextEtag } = await buildSnapshotPayloadAndEtag(afterRows);
    c.header('ETag', nextEtag);
    return c.json({ version: CONFIG_SNAPSHOT_VERSION, entries: acknowledged });
  },
);

dshConfigSnapshotRouter.delete(
  '/api/dsh/config-snapshot/:key',
  requireUser,
  rateLimitedWrite('dsh-config-snapshot'),
  async (c) => {
    const user = await resolveUser(c);
    if (!user) return c.json({ error: 'UNAUTHORIZED' }, 401);
    const key = c.req.param('key');
    if (isForbiddenProtoKey(key) || !keyIsPrintableAscii(key) || keyIsReserved(key)) {
      throw badRequest(`config-snapshot entry key rejected: ${key.slice(0, 64)}`);
    }
    const deletedRows = await getDb(c.env)
      .delete(dshConfigSnapshotEntries)
      .where(
        and(
          eq(dshConfigSnapshotEntries.userId, user.id),
          eq(dshConfigSnapshotEntries.entryKey, key),
        ),
      )
      .returning({ entryKey: dshConfigSnapshotEntries.entryKey });
    return c.json({ ok: true, key, deleted: deletedRows.length > 0 });
  },
);

dshConfigSnapshotRouter.all('/api/dsh/config-snapshot', () =>
  methodNotAllowedResponse(['GET', 'HEAD', 'PUT']),
);
dshConfigSnapshotRouter.all('/api/dsh/config-snapshot/:key', () =>
  methodNotAllowedResponse(['DELETE']),
);
