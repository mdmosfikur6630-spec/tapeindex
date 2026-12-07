# Spec: TapeIndex — V1

## Objective
Build **TapeIndex**, a decentralized full-text search engine and verifiable trust registry for the TapeOut DeWEB (`tape://` and `*.tapekit.org`) ecosystem—powered natively by **TapeDB** (`@tapedb/client`).

### Problem It Solves
1. **No full-text search for DeWEB:** Live TapeOut DeWEB sites sit behind numeric addresses (`1-2-382.tapekit.org`, `11-2-4.tapekit.org`, `tape://4246.0`), forcing users to browse static hand-curated lists manually.
2. **Unverified trust & impersonation risk:** Ecosystem projects can go offline or rug (`TapeFoundry`, `TapeRobot`), and same-name tokens impersonate legitimate apps (`TapePlay`). There is no cryptographically signed, client-verifiable trust & risk attestation registry.
3. **Dogfooding TapeDB in production:** TapeIndex runs entirely on `@tapedb/client`, proving TapeDB works as a real zero-server application backend for DeWEB.

### Target Users
* **DeWEB end users** searching for verified apps, tools, games, and `tape://` addresses without trusting a centralized server.
* **Ecosystem curators & security reviewers** publishing signed trust/risk attestations with evidence links.
* **DeWEB builders** submitting their container URLs and verifying how their apps appear in decentralized search.

---

## Tech Stack
* **Runtime:** Node.js `>= 22.12.0` (native ESM, native `node:test`), modern browsers, and TapeKit DeWEB sandbox.
* **Core Persistence & Verifiability:** `@tapedb/client` (reusing our MIT-licensed TapeDB core: ECDSA P-256 signed op-logs, SHA-256 Merkle proofs, CRDT merge, IndexedDB + TapeRelay adapters).
* **Search Engine:** Pure zero-dependency TypeScript/ESM BM25 full-text inverted index with tokenization, field boosting (`title` > `address` > `tags` > `description`), prefix matching, and multi-facet filtering.
* **Demo UI:** Zero-external-asset HTML/CSS/ESM (`demo/`) compliant with TapeKit DeWEB rules (zero `https://` CDNs, Unicode NFC paths, `manifest.sha256.json`).

---

## Commands
```bash
# Install dependencies
npm install

# Run full unit & integration test suite (TDD red-green-refactor)
npm test

# Build self-contained zero-external-asset DeWEB bundle
npm run build:demo

# Verify TapeKit DeWEB compliance & generate demo/manifest.sha256.json
npm run verify:deweb
```

---

## Project Structure
```text
tapeindex/
├── SPEC.md                          # This specification (source of truth)
├── README.md                        # Ecosystem documentation & quickstart
├── LICENSE                          # MIT License
├── package.json                     # Monorepo root scripts
├── .github/workflows/
│   ├── ci.yml                       # Automated tests + DeWEB compliance gate
│   └── pages.yml                    # Auto-deploy live DeWEB demo to GitHub Pages
├── packages/
│   └── engine/                      # @tapeindex/engine — Search, Trust & TapeDB Registry SDK
│       ├── package.json
│       ├── src/
│       │   ├── index.js             # Public barrel exports
│       │   ├── tokenizer.js         # Normalization, Unicode/CJK-friendly tokenization, prefix n-grams
│       │   ├── bm25.js              # Deterministic BM25 scoring & inverted index
│       │   ├── address.js           # tape://, #id@proc, and *.tapekit.org address parser/normalizer
│       │   ├── trust.js             # Deterministic trust score aggregation from signed attestations
│       │   ├── registry.js          # TapeIndex class backed by TapeDB (sites + attestations collections)
│       │   ├── seed.js              # Curated seed dataset of real public TapeOut / DeWEB sites
│       │   └── types.d.ts           # TypeScript definitions
│       └── test/
│           ├── bm25.test.js         # Tokenization, BM25 ranking, prefix matching, facets
│           ├── address.test.js      # tape:// / tapekit.org / circuit ID resolution tests
│           ├── trust.test.js        # Signed attestation scoring, tamper rejection, conflict handling
│           └── registry.test.js     # End-to-end TapeIndex + TapeDB Merkle proof & snapshot sync tests
├── demo/                            # Live TapeKit-compliant DeWEB Search Engine UI
│   ├── index.html                   # Search-first UI, filters, Submit Site, Sign Attestation, Proof Inspector
│   ├── styles.css                   # Self-contained dark silicon styling (0 external assets)
│   ├── app.js                       # Browser app wiring TapeIndex + TapeDB IndexedDB persistence
│   ├── tapeindex.bundle.js          # Generated self-contained browser bundle (TapeDB + TapeIndex)
│   └── manifest.sha256.json         # Generated SHA-256 DeWEB fingerprint manifest
└── scripts/
    ├── build-demo.mjs               # Bundles TapeDB + TapeIndex engine into demo/tapeindex.bundle.js
    └── verify-deweb.mjs             # TapeKit DeWEB compliance verifier
```

---

## Code Style
* Pure ESM (`"type": "module"`), zero runtime bloat, WebCrypto-only cryptography.
* Explicit validation at all boundaries (user search input, address strings, imported snapshots, attestation payloads).
* Pure functions for search scoring, address parsing, and trust calculation so every core rule is unit-tested in isolation.

Example public SDK usage:
```js
import { createTapeIndex } from '@tapeindex/engine';

const index = await createTapeIndex({ name: 'tapeout-mainnet-index', seed: true });

// Full-text BM25 search with facet filters (< 10ms client-side)
const hits = index.search('encrypted storage xlayer', {
  chain: 'X Layer',
  minTrust: 0,
  limit: 10,
});

// Publish a cryptographically signed trust or risk attestation
await index.attest('taperelay', {
  verdict: 'verified',
  note: 'Verified official X Layer contracts and client-side SHA-256 checks.',
  evidenceUrl: 'https://www.taperelay.com/',
});

// Verify Merkle inclusion proof for any search result
const proof = index.getSiteProof('taperelay');
const valid = await index.verifyProof(proof);
```

---

## Testing Strategy
* **Framework:** Native Node.js `node:test` + `node:assert/strict` (zero test runner dependencies).
* **Approach:** Test-Driven Development (failing test first for every module: `address`, `bm25`, `trust`, `registry`).
* **Coverage Targets:**
  * Unit tests for `tokenizer`, `bm25` ranking accuracy & field boost ordering, `address` parser edge cases, and `trust` score math (including duplicate-author deduplication so one author cannot spam-boost a site).
  * Integration tests for `TapeIndex` backed by `TapeDB`: submitting sites, signing attestations, Merkle proof verification, snapshot tamper rejection, and offline dual-curator CRDT merge convergence.
  * Build verification: `npm run build:demo && npm run verify:deweb` + Node smoke test on generated `demo/tapeindex.bundle.js`.

---

## Boundaries
* **Always do:**
  * Run `npm test`, `npm run build:demo`, and `npm run verify:deweb` before reporting completion.
  * Deduplicate attestations per `(siteId, authorId)` using LWW so a single keypair cannot inflate a trust score by spamming attestations.
  * Keep `demo/` 100% self-contained with zero external `https://` assets.
* **Ask first:**
  * Publishing to GitHub / deploying to GitHub Pages (requires explicit user confirmation + fresh token if needed).
  * Adding external third-party npm packages beyond `@tapedb/client` / `@taperelay/client`.
* **Never do:**
  * Commit secrets, `.env` files, or GitHub tokens.
  * Invent unverified TapeOut contract addresses or fabricate live on-chain crawl claims.

---

## Success Criteria
1. **Search latency:** Full-text BM25 queries across the seeded ecosystem index complete in `< 10ms` client-side.
2. **Sybil-resistant per-author scoring:** Repeated attestations from the same `authorId` update (replace) their prior verdict for a site rather than double-counting.
3. **Cryptographic integrity:** Every indexed site and attestation carries a verifiable TapeDB SHA-256 Merkle inclusion proof; 1-byte tampered snapshots are rejected.
4. **Offline curator convergence:** Two independent curators submitting different sites and attestations offline converge to the exact same Merkle root and search rankings upon merging op-logs.
5. **DeWEB readiness:** `npm run verify:deweb` passes with zero external `https://` asset references and total bundle size `< 200 KiB`.
6. **All tests pass:** `npm test` exits with code `0` and zero skipped/failing tests.

---

## Out of Scope (Deferred to V2)
* **Automated on-chain RPC crawler daemon** — V1 uses a curated real ecosystem seed + browser/CLI submission + TapeRelay snapshot sync; an automated X Layer / BNB Chain `DomainBinding` & `SiteRegistry` crawler is deferred to V2.
* **Weighted Stake-Based Reputation (`` `$BEM` `` / NFT-weighted curator voting)** — V1 uses equal-weight per-keypair signed attestations with optional trusted-curator allowlists; on-chain token-weighted curator staking is deferred to V2.
* **Multi-language stemming (full Chinese jieba dictionary)** — V1 supports clean Unicode word + CJK bigram tokenization so both English and Chinese DeWEB titles/descriptions match accurately without multi-megabyte dictionaries.

---

## Open Questions
1. **Curator trust model in V1:** Should V1 show *all* signed attestations by default with a toggle to filter by "Trusted Curators Only", or only count trusted curators? *(Default assumption: show all signed attestations transparently + provide a "Trusted Curators Filter" toggle.)*
2. **GitHub publication:** Once built and verified locally, do you want to keep it local first to review, or publish it to a new GitHub repo (`tapeindex`) with GitHub Pages live demo as well?
