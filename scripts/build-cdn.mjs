// Build the Cloudflare Pages fake-CDN project output into dist/cdn.
// Usage (Cloudflare Pages build command): node scripts/build-cdn.mjs
import { copyFileSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, 'dist', 'cdn');

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
copyFileSync(path.join(root, 'cloudflare', 'cdn-worker.mjs'), path.join(out, '_worker.js'));
copyFileSync(path.join(root, 'angular.min.js'), path.join(out, 'angular.min.js'));

writeFileSync(path.join(out, '.assetsignore'), '_worker.js\n');
copyFileSync(path.join(root, 'wrangler.cdn.toml'), path.join(root, 'wrangler.toml'));

console.log('Built Cloudflare Pages CDN ->', path.relative(root, out));
