# TapeIndex

**Decentralized full-text search engine and verifiable trust registry for [TapeOut](https://tapeout.link/) DeWEB (`tape://`), powered natively by [TapeDB](https://github.com/mdmosfikur6630-spec/tapedb).**

> **Live Interactive DeWEB Search Engine:** https://mdmosfikur6630-spec.github.io/tapeindex/  
> *(100% static · 99.1 KiB total · zero external `https://` assets · TapeKit DeWEB compliant)*

---

## Why TapeIndex Exists

1. **No Full-Text Search for DeWEB:** Live TapeOut DeWEB apps sit behind numeric container addresses (`1-2-382.tapekit.org`, `11-2-4.tapekit.org`, `tape://4246.0`), forcing users to manually browse static links.
2. **No Verifiable Trust & Anti-Rug Layer:** Ecosystem projects can vanish or rug (`TapeFoundry`, `TapeRobot`), and impersonators spin up same-name tokens. Users need cryptographically signed, tamper-proof trust and risk attestations—not an opaque centralized directory.
3. **Production Dogfooding for TapeDB:** TapeIndex stores every site listing and curator attestation inside **TapeDB**, proving zero-server full-stack DeWEB apps work end to end.

---

## Key Features

* **Instant Client-Side BM25 Full-Text Search (`< 10ms`):** Field-boosted inverted index (`title` > `address` > `tags` > `category` > `description`) with prefix matching and bilingual **English + Chinese (CJK bigram)** tokenization.
* **DeWEB Address Resolver:** Parses and normalizes `tape://1.2.382`, `tape://4246.0`, `#11648@0`, `*.tapekit.org`, raw ERC-6551 `0x...` containers, and `https://` portals while rejecting unsafe URI schemes.
* **Sybil-Resistant Verifiable Trust Registry:** ECDSA-signed `verified`, `warning`, and `risk` attestations deduplicated per `(siteId, authorId)` (latest HLC wins), with a **Trusted Curators Only** filter toggle.
* **SHA-256 Merkle Proofs & Tamper Defense:** Every search result carries a verifiable TapeDB Merkle inclusion proof; 1-byte forged/phishing snapshots are rejected before touching local state.
* **100% TapeKit DeWEB Compliant:** Zero external `https://` assets, relative paths only, automated `manifest.sha256.json` generation—ready to publish directly into a TapeOut container via **TapeDeck** or **HashPort**.

---

## Quick Start

### SDK Usage (`@tapeindex/engine`)

```js
import { createTapeIndex } from '@tapeindex/engine';

const index = await createTapeIndex({ name: 'tapeout-deweb-index', seed: true });

// Bilingual BM25 search + direct tape:// address lookup (< 10ms)
const hits = index.search('taperelay storage', { chain: 'X Layer' });
const byAddr = index.search('#11648@0');

// Submit a new DeWEB site (ECDSA-signed into TapeDB)
await index.submitSite({
  title: 'My DeWEB App',
  address: 'tape://1.2.500',
  chain: 'X Layer',
  category: 'Development & DeWEB',
  tags: ['deweb', 'xlayer'],
  description: 'Permanent zero-server app.',
});

// Publish a signed trust or risk attestation
await index.attest('my-deweb-app', {
  verdict: 'verified',
  note: 'Verified SHA-256 manifest and clean contract permissions.',
});

// Verify Merkle inclusion proof for any result
const proof = index.getSiteProof('my-deweb-app');
console.log('Verified:', await index.verifyProof(proof));
```

### Commands

```bash
# Run full unit & integration test suite (Node.js >= 22.12)
npm test

# Build zero-external-asset browser bundle into demo/
npm run build:demo

# Verify TapeKit DeWEB compliance & generate demo/manifest.sha256.json
npm run verify:deweb
```

---

## Deploying to a TapeOut DeWEB Container
1. Run `npm run build:demo && npm run verify:deweb`.
2. Open **[TapeDeck](https://gettapedeck.com/)** (or HashPort) and select the `demo/` folder.
3. Preview locally and publish to your X Layer or BNB Chain container in one click.

---

## License

MIT © 2026 TapeIndex Contributors (embeds MIT `@tapedb/client` core from [mdmosfikur6630-spec/tapedb](https://github.com/mdmosfikur6630-spec/tapedb)).
