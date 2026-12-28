/**
 * Bundles Veil's modular ES source + CSS into a single self-contained offline HTML file.
 * Usage: node scripts/bundle.mjs [outputPath]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outArg = process.argv[2] || path.join(root, 'dist', 'veil.html');

const moduleOrder = [
  'js/engine/validators.js',
  'js/engine/detector.js',
  'js/engine/redactor.js',
  'js/engine/exif.js',
  'js/engine/samples.js',
  'js/engine/i18n.js',
  'js/engine/certificate.js',
  'js/ui/imageStudio.js',
  'js/ui/batchStudio.js',
  'js/ui/app.js',
];

function stripModuleSyntax(code) {
  // Remove import statements (single-line and multi-line)
  let out = code.replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];\s*$/gm, '');
  // Remove `export ` keywords while preserving declarations
  out = out.replace(/^\s*export\s+(?=(?:async\s+)?(?:function|const|let|var|class)\b)/gm, '');
  return out.trim();
}

const css = fs.readFileSync(path.join(root, 'css', 'styles.css'), 'utf8');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');

const bundledJs = [
  '(() => {',
  '"use strict";',
  ...moduleOrder.map((rel) => {
    const raw = fs.readFileSync(path.join(root, rel), 'utf8');
    return `\n/* ==== ${rel} ==== */\n${stripModuleSyntax(raw)}`;
  }),
  '})();',
].join('\n');

// Check there are no accidental symbol collisions in strict scope by writing and syntax-checking later
const safeJs = bundledJs.replace(/<\/script>/gi, '<\\/script>');
let bundledHtml = html
  .replace(
    /<meta http-equiv="Content-Security-Policy"[^>]*>/i,
    `<meta http-equiv="Content-Security-Policy" content="default-src 'self' 'unsafe-inline' blob: data:; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'none';" />`
  )
  .replace(
    '<link rel="stylesheet" href="css/styles.css" />',
    () => `<style>\n${css}\n</style>`
  )
  .replace(
    '<script type="module" src="js/ui/app.js"></script>',
    () => `<script>\n${safeJs}\n</script>`
  );

fs.mkdirSync(path.dirname(outArg), { recursive: true });
fs.writeFileSync(outArg, bundledHtml, 'utf8');
const bytes = Buffer.byteLength(bundledHtml, 'utf8');
console.log(`Bundled ${outArg} (${(bytes / 1024).toFixed(1)} KB)`);
