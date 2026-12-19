import { existsSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs';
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

await esbuild.build({
  entryPoints: [join(PKG_DIR, 'src/host.ts')],
  outfile: join(PKG_DIR, 'lib/host.js'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'es2022',
  packages: 'external',
  minify: false,
  sourcemap: false,
});

const clientResult = await esbuild.build({
  entryPoints: [join(PKG_DIR, 'src/client.ts')],
  bundle: true,
  format: 'cjs',
  platform: 'browser',
  target: 'es2022',
  packages: 'external',
  minify: false,
  sourcemap: false,
  write: false,
});
const cjsCode = clientResult.outputFiles?.[0]?.text ?? '';
const wrappedClient = `window.__ModuleLoader__.load({id:"@aiapp-run/dsh-auth",factory:require=>{var module={exports:{}};var exports=module.exports;\n${cjsCode}\nreturn module.exports}});\n`;
writeFileSync(join(PKG_DIR, 'lib/client.js'), wrappedClient, 'utf8');
console.log('@aiapp-run/dsh-auth built lib/host.js and lib/client.js');
