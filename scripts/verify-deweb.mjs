/**
 * TapeKit DeWEB Compliance Verifier for TapeIndex
 *
 * Enforces:
 *  - Root index.html present
 *  - All filenames Unicode NFC normalized
 *  - Zero external http(s):// script, link, img, iframe, or CSS @import assets
 *  - Every file <= 8.4 MiB and total bundle <= 200 KiB V1 budget
 *  - Generates demo/manifest.sha256.json
 */

import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const demoDir = resolve(root, 'demo');

const MAX_FILE_BYTES = 8.4 * 1024 * 1024;
const MAX_TOTAL_BYTES = 200 * 1024;

function walk(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) results.push(...walk(full));
    else if (entry.isFile()) results.push(full);
  }
  return results;
}

const files = walk(demoDir).filter((f) => !f.endsWith('manifest.sha256.json'));
const errors = [];
const manifest = {};

if (!files.some((f) => relative(demoDir, f) === 'index.html')) {
  errors.push('Missing root index.html in demo/');
}

let totalBytes = 0;
const externalAssetPattern = /<(?:script|link|img|iframe)[^>]+(?:src|href)\s*=\s*["']https?:\/\//i;
const externalCssUrlPattern = /@import\s+url\(\s*["']?https?:\/\//i;

for (const file of files) {
  const rel = relative(demoDir, file).replace(/\\/g, '/');
  if (rel !== rel.normalize('NFC')) {
    errors.push(`Non-NFC Unicode path: ${rel}`);
  }
  const bytes = readFileSync(file);
  const size = statSync(file).size;
  totalBytes += size;
  if (size > MAX_FILE_BYTES) {
    errors.push(`File exceeds 8.4 MiB TapeKit limit: ${rel}`);
  }
  if (/\.(html|css)$/i.test(rel)) {
    const text = bytes.toString('utf8');
    if (externalAssetPattern.test(text) || externalCssUrlPattern.test(text)) {
      errors.push(`External HTTP(S) asset reference detected in ${rel}`);
    }
  }
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  manifest[rel] = { size, sha256 };
}

if (totalBytes > MAX_TOTAL_BYTES) {
  errors.push(`Total demo bundle (${(totalBytes / 1024).toFixed(1)} KiB) exceeds 200 KiB V1 budget`);
}

if (errors.length > 0) {
  console.error('DeWEB compliance check FAILED:');
  for (const e of errors) console.error('  -', e);
  process.exit(1);
}

writeFileSync(
  resolve(demoDir, 'manifest.sha256.json'),
  JSON.stringify(
    {
      spec: 'tapekit-deweb-manifest/v1',
      totalFiles: files.length,
      totalBytes,
      files: manifest,
    },
    null,
    2
  ) + '\n',
  'utf8'
);

console.log(`DeWEB compliance check PASSED: ${files.length} files, ${(totalBytes / 1024).toFixed(1)} KiB total (zero external assets).`);
