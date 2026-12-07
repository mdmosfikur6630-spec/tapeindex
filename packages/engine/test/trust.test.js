import test from 'node:test';
import assert from 'node:assert/strict';
import { computeTrustSummary } from '../src/trust.js';

test('computeTrustSummary deduplicates per authorId (newest HLC wins) and computes tier', () => {
  const attestations = [
    // Same author spams 3 verified attestations -> must count ONLY ONCE!
    { siteId: 's1', authorId: 'tdb:alice', verdict: 'verified', updatedAt: '0001:000001:a' },
    { siteId: 's1', authorId: 'tdb:alice', verdict: 'verified', updatedAt: '0002:000001:a' },
    { siteId: 's1', authorId: 'tdb:alice', verdict: 'verified', updatedAt: '0003:000001:a' },
    // Second independent author verifies too
    { siteId: 's1', authorId: 'tdb:bob', verdict: 'verified', updatedAt: '0004:000001:b' },
  ];

  const summary = computeTrustSummary(attestations);
  assert.equal(summary.counts.verified, 2);
  assert.equal(summary.counts.warning, 0);
  assert.equal(summary.counts.risk, 0);
  assert.equal(summary.uniqueCurators, 2);
  assert.equal(summary.tier, 'verified');
  assert.ok(summary.score > 0);
});

test('computeTrustSummary updates verdict when an author changes their mind and flags high-risk', () => {
  const attestations = [
    { siteId: 'rug1', authorId: 'tdb:alice', verdict: 'verified', updatedAt: '0001:000001:a' },
    // Alice later discovers a rug and updates her verdict to risk
    { siteId: 'rug1', authorId: 'tdb:alice', verdict: 'risk', updatedAt: '0005:000001:a' },
    { siteId: 'rug1', authorId: 'tdb:bob', verdict: 'risk', updatedAt: '0006:000001:b' },
  ];

  const summary = computeTrustSummary(attestations);
  assert.equal(summary.counts.verified, 0);
  assert.equal(summary.counts.risk, 2);
  assert.equal(summary.tier, 'high-risk');
  assert.ok(summary.score < 0);
});

test('trustedCurators allowlist filters out untrusted attestations', () => {
  const attestations = [
    { siteId: 's2', authorId: 'tdb:curator1', verdict: 'verified', updatedAt: '0001:000001:c' },
    { siteId: 's2', authorId: 'tdb:sybil99', verdict: 'risk', updatedAt: '0002:000001:s' },
    { siteId: 's2', authorId: 'tdb:sybil98', verdict: 'risk', updatedAt: '0003:000001:s' },
  ];

  const unfiltered = computeTrustSummary(attestations);
  assert.equal(unfiltered.tier, 'high-risk');

  const filtered = computeTrustSummary(attestations, { trustedCurators: ['tdb:curator1'] });
  assert.equal(filtered.uniqueCurators, 1);
  assert.equal(filtered.counts.verified, 1);
  assert.equal(filtered.counts.risk, 0);
  assert.equal(filtered.tier, 'verified');
});
