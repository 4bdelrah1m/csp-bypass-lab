// Build the Cloudflare Pages app project output into dist/app.
// Usage (Cloudflare Pages build command): node scripts/build-app.mjs
import { copyFileSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, 'dist', 'app');

rmSync(out, { recursive: true, force: true });
mkdirSync(path.join(out, 'static'), { recursive: true });
copyFileSync(path.join(root, 'cloudflare', 'app-worker.mjs'), path.join(out, '_worker.js'));
copyFileSync(path.join(root, 'static', 'lab.css'), path.join(out, 'static', 'lab.css'));
copyFileSync(path.join(root, 'static', 'lab.js'), path.join(out, 'static', 'lab.js'));

writeFileSync(path.join(out, '.assetsignore'), '_worker.js\n');
copyFileSync(path.join(root, 'wrangler.app.toml'), path.join(root, 'wrangler.toml'));

console.log('Built Cloudflare Pages app ->', path.relative(root, out));
