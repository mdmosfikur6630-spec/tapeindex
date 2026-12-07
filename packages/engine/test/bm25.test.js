import test from 'node:test';
import assert from 'node:assert/strict';
import { BM25Index } from '../src/bm25.js';
import { tokenize } from '../src/tokenizer.js';

test('tokenize handles English words, punctuation, circuit IDs, and Chinese CJK bigrams', () => {
  const en = tokenize('TapeDB: Local-First Database on 1.2.382!');
  assert.ok(en.includes('tapedb'));
  assert.ok(en.includes('local'));
  assert.ok(en.includes('database'));
  assert.ok(en.includes('1.2.382'));

  const zh = tokenize('海豚Radar 风险监控');
  assert.ok(zh.includes('海豚'));
  assert.ok(zh.includes('radar'));
  assert.ok(zh.includes('风险'));
  assert.ok(zh.includes('监控'));
});

test('BM25 ranks title matches above description matches and supports prefix search', () => {
  const idx = new BM25Index();
  idx.rebuild([
    {
      id: 'desc-only',
      title: 'Generic Hub',
      address: 'tape://9.2.1',
      tags: ['portal'],
      description: 'Links to various storage and relay tools.',
    },
    {
      id: 'title-match',
      title: 'TapeRelay Storage Network',
      address: 'tape://1.2.0',
      tags: ['storage', 'relay', 'encrypted'],
      description: 'Client-verified large file storage on X Layer.',
    },
    {
      id: 'tag-match',
      title: 'YouTape Video',
      address: 'tape://1.2.416',
      tags: ['video', 'taperelay'],
      description: 'Open-source film site powered by TapeRelay.',
    },
  ]);

  const res = idx.search('taperelay storage');
  assert.equal(res[0].id, 'title-match');
  assert.ok(res[0].score > res[1].score);

  // Prefix matching: "youta" finds "YouTape Video"
  const prefixRes = idx.search('youta');
  assert.equal(prefixRes.length, 1);
  assert.equal(prefixRes[0].id, 'tag-match');

  // Circuit address lookup
  const addrRes = idx.search('1.2.416');
  assert.equal(addrRes[0].id, 'tag-match');
});

test('BM25 search across 200 documents stays well under 10ms', () => {
  const idx = new BM25Index();
  const docs = Array.from({ length: 200 }, (_, i) => ({
    id: `site-${i}`,
    title: i === 137 ? 'Quantum Circuit Compiler' : `DeWEB App Number ${i}`,
    address: `tape://1.2.${i}`,
    tags: i % 2 === 0 ? ['xlayer', 'deweb'] : ['bnb', 'mining'],
    description: `Decentralized application ${i} running verifiable logic on TapeOut protocol.`,
  }));
  idx.rebuild(docs);

  const t0 = performance.now();
  const hits = idx.search('quantum circuit');
  const elapsed = performance.now() - t0;

  assert.equal(hits[0].id, 'site-137');
  assert.ok(elapsed < 10, `Expected < 10ms search latency, got ${elapsed.toFixed(2)}ms`);
});
