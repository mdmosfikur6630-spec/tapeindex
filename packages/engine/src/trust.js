/**
 * Verifiable Trust & Risk Scoring for TapeIndex
 *
 * Aggregates cryptographically signed TapeDB attestations deterministically:
 *  - Deduplicates per authorId (latest HLC wins) so one keypair cannot spam-boost a score
 *  - Supports optional `trustedCurators` allowlist filtering
 *  - Computes transparent score + human-readable trust tier
 */

export const VALID_VERDICTS = ['verified', 'warning', 'risk'];

const VERDICT_WEIGHTS = {
  verified: 2,
  warning: -1,
  risk: -4,
};

/**
 * Compute deterministic trust summary for one site's attestations.
 *
 * @param {Array<{ authorId?: string, _updatedBy?: string, verdict: string, updatedAt?: string, _updatedAt?: string }>} attestations
 * @param {{ trustedCurators?: string[] | Set<string> | null }} [options]
 */
export function computeTrustSummary(attestations = [], options = {}) {
  const allowSet =
    options.trustedCurators && options.trustedCurators.length !== 0
      ? new Set(options.trustedCurators)
      : null;

  // Keep only the latest attestation per authorId (Sybil/spam deduplication)
  const latestByAuthor = new Map();

  for (const att of attestations) {
    const authorId = att.authorId ?? att._updatedBy;
    const verdict = att.verdict;
    const ts = String(att.updatedAt ?? att._updatedAt ?? '');
    if (!authorId || !VALID_VERDICTS.includes(verdict)) continue;
    if (allowSet && !allowSet.has(authorId)) continue;

    const prev = latestByAuthor.get(authorId);
    if (!prev || prev.ts <= ts) {
      latestByAuthor.set(authorId, { ...att, authorId, verdict, ts });
    }
  }

  const counts = { verified: 0, warning: 0, risk: 0 };
  let score = 0;

  for (const entry of latestByAuthor.values()) {
    counts[entry.verdict] += 1;
    score += VERDICT_WEIGHTS[entry.verdict];
  }

  const uniqueCurators = latestByAuthor.size;
  let tier = 'unrated';
  if (counts.risk >= 1 && score < 0) {
    tier = 'high-risk';
  } else if (counts.warning >= 1 && score <= 0) {
    tier = 'caution';
  } else if (counts.verified >= 1 && score > 0) {
    tier = 'verified';
  } else if (uniqueCurators > 0) {
    tier = 'community';
  }

  return {
    score,
    tier,
    uniqueCurators,
    counts,
    latestAttestations: [...latestByAuthor.values()].sort((a, b) => (a.ts < b.ts ? 1 : -1)),
  };
}
