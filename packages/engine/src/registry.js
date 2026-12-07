/**
 * TapeIndex — Decentralized Full-Text Search Engine & Verifiable Trust Registry
 *
 * Built natively on TapeDB (@tapedb/client):
 *  - `sites` collection: ECDSA-signed DeWEB site listings
 *  - `attestations` collection: ECDSA-signed trust/risk verdicts (keyed by `${siteId}__${authorId}`)
 *  - In-memory BM25 inverted index kept automatically in sync with TapeDB mutations & CRDT merges
 */

import { parseDeWebAddress } from './address.js';
import { BM25Index } from './bm25.js';
import { SEED_SITES } from './seed.js';
import { MemoryAdapter, createTapeDB } from './tapedb.js';
import { VALID_VERDICTS, computeTrustSummary } from './trust.js';

function slugifyId(input) {
  return String(input ?? '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

export class TapeIndex {
  constructor({ db, trustedCurators = [] }) {
    this.db = db;
    this.sitesCol = db.collection('sites');
    this.attestationsCol = db.collection('attestations');
    this.bm25 = new BM25Index();
    this.trustedCurators = new Set(trustedCurators);
    this._unsub = db.subscribe(() => this.reindex());
    this.reindex();
  }

  get authorId() {
    return this.db.authorId;
  }

  get merkleRoot() {
    return this.db.merkleRoot;
  }

  get opCount() {
    return this.db.opCount;
  }

  reindex() {
    const sites = this.sitesCol.find();
    this.bm25.rebuild(sites);
  }

  addTrustedCurator(authorId) {
    if (authorId) this.trustedCurators.add(String(authorId));
  }

  removeTrustedCurator(authorId) {
    this.trustedCurators.delete(String(authorId));
  }

  listTrustedCurators() {
    return [...this.trustedCurators];
  }

  /**
   * Submit or update a DeWEB site record in TapeDB (cryptographically signed).
   */
  async submitSite(input) {
    if (!input || typeof input !== 'object') throw new Error('Site payload must be an object');
    const title = String(input.title ?? '').trim();
    if (!title) throw new Error('Site title is required');

    const parsedAddr = parseDeWebAddress(String(input.address ?? ''));
    if (!parsedAddr.ok) {
      throw new Error(`Invalid site address: ${parsedAddr.reason}`);
    }

    const siteId = slugifyId(input.id || title);
    if (!siteId) throw new Error('Could not derive a valid siteId from title/id');

    const tags = Array.isArray(input.tags)
      ? input.tags.map((t) => String(t).trim().toLowerCase()).filter(Boolean)
      : String(input.tags ?? '')
          .split(',')
          .map((t) => t.trim().toLowerCase())
          .filter(Boolean);

    const record = {
      title,
      address: String(input.address).trim(),
      canonicalAddress: parsedAddr.canonical,
      gatewayUrl: parsedAddr.gatewayUrl,
      addressKind: parsedAddr.kind,
      chain: String(input.chain || parsedAddr.chain || 'X Layer').trim(),
      category: String(input.category || 'Development & DeWEB').trim(),
      status: ['active', 'warning', 'risk', 'offline'].includes(input.status) ? input.status : 'active',
      tags: [...new Set(tags)],
      description: String(input.description ?? '').trim().slice(0, 600),
    };

    const res = await this.sitesCol.put(siteId, record);
    return {
      siteId,
      op: res.op,
      merkleRoot: this.merkleRoot,
      site: this.getSite(siteId),
    };
  }

  /**
   * Publish a cryptographically signed trust or risk attestation for a site.
   * Keyed by `${siteId}__${authorId}` so each author gets exactly one active verdict per site.
   */
  async attest(siteId, { verdict, note = '', evidenceUrl = '' } = {}) {
    const normalizedId = slugifyId(siteId);
    if (!normalizedId) {
      throw new Error('siteId must be a non-empty identifier');
    }
    if (!VALID_VERDICTS.includes(verdict)) {
      throw new Error(`Invalid verdict "${verdict}". Expected one of: ${VALID_VERDICTS.join(', ')}`);
    }

    let safeEvidence = '';
    if (evidenceUrl && String(evidenceUrl).trim()) {
      const check = parseDeWebAddress(String(evidenceUrl).trim());
      if (!check.ok) throw new Error(`Invalid evidenceUrl: ${check.reason}`);
      safeEvidence = check.canonical;
    }

    const attId = `${normalizedId}__${this.authorId}`;
    const res = await this.attestationsCol.put(attId, {
      siteId: normalizedId,
      authorId: this.authorId,
      verdict,
      note: String(note ?? '').trim().slice(0, 400),
      evidenceUrl: safeEvidence,
    });

    return {
      attestationId: attId,
      op: res.op,
      merkleRoot: this.merkleRoot,
      trust: this.getTrust(normalizedId),
    };
  }

  getTrust(siteId, { trustedOnly = false } = {}) {
    const all = this.attestationsCol.find({ where: { siteId } });
    return computeTrustSummary(all, {
      trustedCurators: trustedOnly ? [...this.trustedCurators] : null,
    });
  }

  getSite(siteId, { trustedOnly = false } = {}) {
    const site = this.sitesCol.get(siteId);
    if (!site) return null;
    return {
      ...site,
      trust: this.getTrust(siteId, { trustedOnly }),
    };
  }

  /**
   * Full-text BM25 search with multi-facet filtering and trust-weighted tie-breaking.
   */
  search(query = '', options = {}) {
    const {
      chain = 'all',
      category = 'all',
      status = 'all',
      tier = 'all',
      trustedOnly = false,
      minTrust = null,
      limit = 50,
    } = options;

    const trimmed = String(query ?? '').trim();
    const candidates = [];

    if (trimmed) {
      // Check direct DeWEB address resolution boost
      const parsedQuery = parseDeWebAddress(trimmed);
      const bm25Hits = this.bm25.search(trimmed, { limit: 250 });
      const seen = new Set();

      for (const hit of bm25Hits) {
        const site = this.sitesCol.get(hit.id);
        if (!site) continue;
        seen.add(hit.id);
        let boost = 0;
        if (parsedQuery.ok && site.canonicalAddress === parsedQuery.canonical) boost = 50;
        candidates.push({ site, relevance: Number((hit.score + boost).toFixed(4)), matchedTerms: hit.matchedTerms });
      }

      // Include direct canonical address matches even if tokenizer missed shorthand
      if (parsedQuery.ok) {
        for (const site of this.sitesCol.find()) {
          if (!seen.has(site._id) && site.canonicalAddress === parsedQuery.canonical) {
            candidates.push({ site, relevance: 50, matchedTerms: [parsedQuery.canonical] });
          }
        }
      }
    } else {
      for (const site of this.sitesCol.find()) {
        candidates.push({ site, relevance: 0, matchedTerms: [] });
      }
    }

    const enriched = [];
    for (const item of candidates) {
      const { site } = item;
      if (chain !== 'all' && site.chain !== chain) continue;
      if (category !== 'all' && site.category !== category) continue;
      if (status !== 'all' && site.status !== status) continue;

      const trust = this.getTrust(site._id, { trustedOnly });
      if (tier !== 'all' && trust.tier !== tier) continue;
      if (typeof minTrust === 'number' && trust.score < minTrust) continue;

      enriched.push({
        site,
        trust,
        relevance: item.relevance,
        matchedTerms: item.matchedTerms,
      });
    }

    enriched.sort((a, b) => {
      if (b.relevance !== a.relevance) return b.relevance - a.relevance;
      if (b.trust.score !== a.trust.score) return b.trust.score - a.trust.score;
      return a.site.title.localeCompare(b.site.title);
    });

    return enriched.slice(0, limit);
  }

  getSiteProof(siteId) {
    return this.sitesCol.getProof(siteId);
  }

  getAttestationProof(attestationId) {
    return this.attestationsCol.getProof(attestationId);
  }

  verifyProof(proof, expectedRoot = this.merkleRoot) {
    return this.db.verifyProof(proof, expectedRoot);
  }

  verifyIntegrity() {
    return this.db.verifyIntegrity();
  }

  exportSnapshot() {
    return this.db.exportSnapshot();
  }

  async importSnapshot(snapshot, opts) {
    const res = await this.db.importSnapshot(snapshot, opts);
    this.reindex();
    return res;
  }

  async mergeOps(ops) {
    const res = await this.db.mergeOps(ops);
    this.reindex();
    return res;
  }

  stats() {
    const sites = this.sitesCol.find();
    const categories = new Set();
    const chains = new Set();
    let riskCount = 0;
    for (const s of sites) {
      categories.add(s.category);
      chains.add(s.chain);
      if (s.status === 'risk') riskCount += 1;
    }
    return {
      siteCount: sites.length,
      attestationCount: this.attestationsCol.count(),
      riskCount,
      categories: [...categories].sort(),
      chains: [...chains].sort(),
      merkleRoot: this.merkleRoot,
      opCount: this.opCount,
    };
  }

  async seedEcosystem() {
    for (const entry of SEED_SITES) {
      if (!this.sitesCol.get(entry.id)) {
        await this.submitSite(entry);
      }
      if (entry.initialVerdict) {
        const attId = `${entry.id}__${this.authorId}`;
        if (!this.attestationsCol.get(attId)) {
          await this.attest(entry.id, {
            verdict: entry.initialVerdict,
            note: entry.initialNote ?? '',
            evidenceUrl: entry.address,
          });
        }
      }
    }
    this.addTrustedCurator(this.authorId);
    this.reindex();
  }

  destroy() {
    this._unsub?.();
  }
}

export async function createTapeIndex(options = {}) {
  const {
    name = 'tapeindex-v1',
    db: existingDb = null,
    identity,
    localAdapter = new MemoryAdapter(),
    remoteAdapter = null,
    trustedCurators = [],
    seed = true,
  } = options;

  const db =
    existingDb ??
    (await createTapeDB({
      name,
      identity,
      localAdapter,
      remoteAdapter,
    }));

  const index = new TapeIndex({ db, trustedCurators });
  if (seed && index.stats().siteCount === 0) {
    await index.seedEcosystem();
  }
  return index;
}
