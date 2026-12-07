/**
 * Bundles @tapeindex/engine + its embedded MIT TapeDB core into a single zero-dependency
 * browser ES module (`demo/tapeindex.bundle.js`) compliant with TapeKit DeWEB containers.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const srcDir = resolve(root, 'packages/engine/src');
const demoDir = resolve(root, 'demo');
const outFile = resolve(demoDir, 'tapeindex.bundle.js');

mkdirSync(demoDir, { recursive: true });

const files = [
  'tapedb.js',
  'address.js',
  'tokenizer.js',
  'bm25.js',
  'trust.js',
  'seed.js',
  'registry.js',
];

function stripLocalImports(code) {
  return code.replace(/^import\s+[\s\S]*?from\s+['"]\..*?['"];\s*$/gm, '').trim();
}

const header = `/**
 * TapeIndex Browser Bundle (generated from packages/engine/src + MIT TapeDB core)
 * Zero external dependencies — ready for TapeKit DeWEB containers & browsers.
 */\n`;

const body = files
  .map((rel) => {
    const raw = readFileSync(resolve(srcDir, rel), 'utf8');
    return `\n// --- ${rel} ---\n${stripLocalImports(raw)}\n`;
  })
  .join('\n');

writeFileSync(outFile, header + body, 'utf8');
console.log(`Built ${outFile} (${(Buffer.byteLength(header + body) / 1024).toFixed(1)} KiB)`);
