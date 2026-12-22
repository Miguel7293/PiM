// Prints, as JSON, the files the production build of web/ reads. It runs the
// real Vite build in memory, so web/dist is not touched. Usage:
//   node bundle.mjs WEB_DIR
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const web = path.resolve(process.argv[2]);
process.env.NODE_ENV = 'production';
process.chdir(web);
const { build } = await import(pathToFileURL(path.join(web, 'node_modules/vite/dist/node/index.js')).href);

const files = new Set();
const virtual = new Set();
function add(id) {
  if (id.startsWith('\0')) {
    virtual.add(id.slice(1));
    return;
  }
  files.add(path.relative(web, path.resolve(web, id.split('?')[0])).replaceAll('\\', '/'));
}

await build({
  root: web,
  logLevel: 'error',
  build: { write: false },
  plugins: [{
    name: 'list-inputs',
    // Every module the bundler reads, even if tree shaking drops it later.
    load: { order: 'pre', handler(id) { add(id); } },
    // Assets, such as fonts, are only referenced from CSS.
    generateBundle(_, bundle) {
      for (const item of Object.values(bundle)) {
        if (item.type === 'asset') item.originalFileNames.forEach(add);
        else Object.keys(item.modules).forEach(add);
      }
    },
  }],
});
console.log(JSON.stringify({ files: [...files].sort(), virtual: [...virtual].sort() }));
