// Fails the build if the compiled UI would load anything from another origin.
// HTML and CSS must not reference absolute URLs at all; JS bundles may carry
// harmless URL strings (XML namespaces, error-decoder links), so they are
// checked against known CDN, font and analytics hosts.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join } from 'node:path';

const dist = new URL('../dist/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const deniedHosts = [
  'fonts.googleapis.com', 'fonts.gstatic.com', 'cdn.jsdelivr.net', 'unpkg.com', 'esm.sh',
  'cdnjs.cloudflare.com', 'googletagmanager.com', 'google-analytics.com', 'cdn.segment.com',
  'sentry.io', 'use.fontawesome.com', 'kit.fontawesome.com',
];
const htmlRef = /(?:src|href|action|poster)\s*=\s*["']?\s*(?:https?:)?\/\//i;
const cssRef = /(?:url\(\s*["']?\s*(?:https?:)?\/\/|@import\s+["']?(?:https?:)?\/\/)/i;

function walk(dir) {
  return readdirSync(dir).flatMap((name) => {
    const file = join(dir, name);
    return statSync(file).isDirectory() ? walk(file) : [file];
  });
}

const problems = [];
for (const file of walk(dist)) {
  const ext = extname(file);
  if (!['.html', '.css', '.js'].includes(ext)) continue;
  const text = readFileSync(file, 'utf8');
  if (ext === '.html' && htmlRef.test(text)) problems.push(`${file}: external src/href`);
  if (ext === '.css' && cssRef.test(text)) problems.push(`${file}: external url() or @import`);
  for (const host of deniedHosts) {
    if (text.includes(host)) problems.push(`${file}: references ${host}`);
  }
}

if (problems.length > 0) {
  console.error('External resources found in the build:\n' + problems.join('\n'));
  process.exit(1);
}
console.log('check-external: no external origins in dist/');
