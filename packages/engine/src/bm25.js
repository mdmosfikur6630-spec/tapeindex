/**
 * Zero-Dependency BM25 Full-Text Inverted Index for TapeIndex
 *
 * Field boost weights:
 *   title (4.0) > address (3.5) > tags (2.5) > category (1.5) > description (1.0)
 * Supports exact term matching + prefix fallback for instant search-as-you-type UX.
 */

import { tokenize } from './tokenizer.js';

const FIELD_WEIGHTS = {
  title: 4.0,
  address: 3.5,
  tags: 2.5,
  category: 1.5,
  description: 1.0,
};

export class BM25Index {
  constructor({ k1 = 1.5, b = 0.75 } = {}) {
    this.k1 = k1;
    this.b = b;
    this.docs = new Map();       // id -> { length, terms: Map<term, weightedTf> }
    this.postings = new Map();   // term -> Set<docId>
    this.avgDocLength = 1;
  }

  get size() {
    return this.docs.size;
  }

  rebuild(records) {
    this.docs.clear();
    this.postings.clear();

    let totalLen = 0;
    for (const rec of records) {
      const id = rec.id ?? rec._id;
      if (!id) continue;

      const terms = new Map();
      let docLen = 0;

      const addField = (value, weight) => {
        const text = Array.isArray(value) ? value.join(' ') : String(value ?? '');
        const toks = tokenize(text);
        docLen += toks.length;
        for (const t of toks) {
          terms.set(t, (terms.get(t) ?? 0) + weight);
        }
      };

      addField(rec.title, FIELD_WEIGHTS.title);
      addField(
        [rec.address, rec.canonicalAddress, rec.gatewayUrl].filter(Boolean).join(' '),
        FIELD_WEIGHTS.address
      );
      addField(rec.tags, FIELD_WEIGHTS.tags);
      addField(rec.category, FIELD_WEIGHTS.category);
      addField(rec.description, FIELD_WEIGHTS.description);

      this.docs.set(id, { length: Math.max(1, docLen), terms });
      totalLen += Math.max(1, docLen);

      for (const term of terms.keys()) {
        if (!this.postings.has(term)) this.postings.set(term, new Set());
        this.postings.get(term).add(id);
      }
    }

    this.avgDocLength = this.docs.size > 0 ? totalLen / this.docs.size : 1;
  }

  _idf(df) {
    const N = this.docs.size;
    return Math.log(1 + (N - df + 0.5) / (df + 0.5));
  }

  search(query, { limit = 50 } = {}) {
    const qTokens = [...new Set(tokenize(query))];
    if (qTokens.length === 0) return [];

    const scores = new Map();
    const matchedTermsByDoc = new Map();
    const allIndexTerms = [...this.postings.keys()];

    for (const qTerm of qTokens) {
      // Exact posting matches
      const exactDocs = this.postings.get(qTerm);
      if (exactDocs && exactDocs.size > 0) {
        const idf = this._idf(exactDocs.size);
        for (const docId of exactDocs) {
          const doc = this.docs.get(docId);
          const tf = doc.terms.get(qTerm) ?? 0;
          const norm = 1 - this.b + this.b * (doc.length / this.avgDocLength);
          const score = idf * ((tf * (this.k1 + 1)) / (tf + this.k1 * norm));
          scores.set(docId, (scores.get(docId) ?? 0) + score);
          if (!matchedTermsByDoc.has(docId)) matchedTermsByDoc.set(docId, new Set());
          matchedTermsByDoc.get(docId).add(qTerm);
        }
      }

      // Prefix fallback for search-as-you-type (terms >= 2 chars)
      if (qTerm.length >= 2) {
        for (const candidate of allIndexTerms) {
          if (candidate === qTerm || !candidate.startsWith(qTerm)) continue;
          const prefixDocs = this.postings.get(candidate);
          if (!prefixDocs) continue;
          const idf = this._idf(prefixDocs.size) * 0.65; // slight discount vs exact match
          for (const docId of prefixDocs) {
            const doc = this.docs.get(docId);
            const tf = doc.terms.get(candidate) ?? 0;
            const norm = 1 - this.b + this.b * (doc.length / this.avgDocLength);
            const score = idf * ((tf * (this.k1 + 1)) / (tf + this.k1 * norm));
            scores.set(docId, (scores.get(docId) ?? 0) + score);
            if (!matchedTermsByDoc.has(docId)) matchedTermsByDoc.set(docId, new Set());
            matchedTermsByDoc.get(docId).add(candidate);
          }
        }
      }
    }

    return [...scores.entries()]
      .map(([id, score]) => ({
        id,
        score: Number(score.toFixed(4)),
        matchedTerms: [...(matchedTermsByDoc.get(id) ?? [])],
      }))
      .sort((a, b) => (b.score !== a.score ? b.score - a.score : a.id < b.id ? -1 : 1))
      .slice(0, limit);
  }
}
