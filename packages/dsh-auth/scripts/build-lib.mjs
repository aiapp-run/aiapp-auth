import { existsSync, mkdirSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const PKG_DIR = dirname(dirname(fileURLToPath(import.meta.url)));
const REPO_ROOT = dirname(dirname(PKG_DIR));

async function resolveEsbuild() {
  const candidates = [
    join(REPO_ROOT, 'packages', 'auth-worker', 'node_modules', 'wrangler', 'package.json'),
    join(REPO_ROOT, 'packages', 'auth-ui', 'node_modules', 'vite', 'package.json'),
  ];
  for (const anchor of candidates) {
    if (!existsSync(anchor)) continue;
    try {
      const req = createRequire(realpathSync(anchor));
      const esbuildPath = req.resolve('esbuild');
      return await import(pathToFileURL(esbuildPath).href);
    } catch {
      continue;
    }
  }
  throw new Error('Unable to resolve esbuild for @aiapp-run/dsh-auth build');
}

const esbuild = await resolveEsbuild();
const libDir = join(PKG_DIR, 'lib');
mkdirSync(libDir, { recursive: true });

for (const [entry, out] of [
  ['src/host.ts', 'lib/host.js'],
  ['src/client.ts', 'lib/client.js'],
]) {
  await esbuild.build({
    entryPoints: [join(PKG_DIR, entry)],
    outfile: join(PKG_DIR, out),
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    minify: false,
    sourcemap: false,
  });
}
console.log('@aiapp-run/dsh-auth built lib/host.js and lib/client.js');
