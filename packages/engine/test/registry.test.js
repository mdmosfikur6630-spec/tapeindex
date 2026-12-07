import test from 'node:test';
import assert from 'node:assert/strict';
import { createTapeIndex } from '../src/index.js';
import { MemoryAdapter } from '../src/tapedb.js';

test('TapeIndex seeds real ecosystem sites, supports full-text search, facets, and Merkle proofs', async () => {
  const idx = await createTapeIndex({ name: 'test-index', seed: true, localAdapter: new MemoryAdapter() });

  assert.ok(idx.stats().siteCount >= 18, 'should seed curated ecosystem sites');

  // Search for TapeDB itself (dogfooding!)
  const dbHits = idx.search('verifiable database merkle');
  assert.ok(dbHits.length >= 1);
  assert.equal(dbHits[0].site._id, 'tapedb');

  // Facet filter by chain & status
  const riskHits = idx.search('', { status: 'risk' });
  assert.ok(riskHits.some((h) => h.site._id === 'tapefoundry'));
  assert.ok(riskHits.some((h) => h.site._id === 'taperobot'));

  // Cryptographic Merkle proof for a search result
  const proof = idx.getSiteProof('tapedb');
  assert.ok(proof);
  assert.equal(await idx.verifyProof(proof), true);
  assert.equal((await idx.verifyIntegrity()).ok, true);
});

test('Submitting sites and signing attestations updates search & trust scores deterministically', async () => {
  const idx = await createTapeIndex({ name: 'submit-test', seed: false, localAdapter: new MemoryAdapter() });

  const { siteId } = await idx.submitSite({
    id: 'my-deweb-dex',
    title: 'TapeSwap DeWEB',
    address: 'tape://1.2.999',
    chain: 'X Layer',
    category: 'Trading & Finance',
    tags: ['dex', 'swap', 'xlayer'],
    description: 'Zero-server swap interface hosted permanently in an X Layer container.',
  });

  assert.equal(siteId, 'my-deweb-dex');
  const hits = idx.search('tapeswap 1.2.999');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].site.canonicalAddress, 'tape://1.2.999');
  assert.equal(hits[0].site.gatewayUrl, 'https://1-2-999.tapekit.org/');

  // Same author attests twice -> deduplicated to 1
  await idx.attest('my-deweb-dex', { verdict: 'verified', note: 'Checked SHA-256 manifest' });
  await idx.attest('my-deweb-dex', { verdict: 'verified', note: 'Re-checked after update' });

  const detail = idx.getSite('my-deweb-dex');
  assert.equal(detail.trust.counts.verified, 1);
  assert.equal(detail.trust.tier, 'verified');
});

test('Offline dual-curator CRDT merge converges to identical Merkle root and rejects tampered snapshots', async () => {
  const curatorA = await createTapeIndex({ name: 'shared-index', seed: false, localAdapter: new MemoryAdapter() });
  const curatorB = await createTapeIndex({ name: 'shared-index', seed: false, localAdapter: new MemoryAdapter() });

  await curatorA.submitSite({
    id: 'site-alpha',
    title: 'Alpha Circuit Lab',
    address: 'tape://1.2.501',
    chain: 'X Layer',
    category: 'Development & DeWEB',
    tags: ['circuits'],
    description: 'Alpha circuit workbench.',
  });
  await curatorA.attest('site-alpha', { verdict: 'verified', note: 'Clean build' });

  await curatorB.submitSite({
    id: 'site-beta',
    title: 'Beta Relay Explorer',
    address: 'tape://1.2.502',
    chain: 'X Layer',
    category: 'Data & Discovery',
    tags: ['relay'],
    description: 'Beta explorer.',
  });
  await curatorB.attest('site-alpha', { verdict: 'verified', note: 'Confirmed by Curator B' });

  // Merge op-logs across both curators
  const snapA = await curatorA.exportSnapshot();
  const snapB = await curatorB.exportSnapshot();
  await curatorA.importSnapshot(snapB);
  await curatorB.importSnapshot(snapA);

  assert.equal(curatorA.merkleRoot, curatorB.merkleRoot);
  assert.equal(curatorA.getSite('site-alpha').trust.counts.verified, 2);
  assert.equal(curatorB.getSite('site-alpha').trust.counts.verified, 2);

  // Tamper 1 byte in snapshot -> MUST reject
  const tampered = structuredClone(snapA);
  tampered.ops[0].data.title = 'Fake Phishing Site';
  delete tampered.snapshotHash;
  const victim = await createTapeIndex({ name: 'shared-index', seed: false, localAdapter: new MemoryAdapter() });
  await assert.rejects(() => victim.importSnapshot(tampered), /tampered/i);
});
