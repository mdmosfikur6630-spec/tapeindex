/**
 * TapeIndex Browser Bundle (generated from packages/engine/src + MIT TapeDB core)
 * Zero external dependencies — ready for TapeKit DeWEB containers & browsers.
 */

// --- tapedb.js ---
/**
 * TapeDB Browser Bundle (generated from packages/client/src)
 * Zero external dependencies — ready for TapeKit DeWEB containers & browsers.
 */

// --- crypto.js ---
/**
 * TapeDB Cryptographic Primitives
 * Zero-dependency Web Crypto implementation (works in Node.js 22+, modern browsers, and TapeKit DeWEB).
 */

const textEncoder = new TextEncoder();

export function utf8(str) {
  return textEncoder.encode(str);
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/**
 * Deterministic canonical JSON serialization (RFC 8785-style sorted object keys).
 * Guarantees identical SHA-256 hashes across engines and peers.
 */
export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalStringify(item))).join(',') + ']';
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalStringify(value[k])).join(',') + '}';
}

export async function sha256Bytes(data) {
  const input = typeof data === 'string' ? utf8(data) : data;
  const digest = await globalThis.crypto.subtle.digest('SHA-256', input);
  return new Uint8Array(digest);
}

export async function sha256Hex(data) {
  return bytesToHex(await sha256Bytes(data));
}

export async function hashCanonical(obj) {
  return sha256Hex(canonicalStringify(obj));
}

/**
 * Generate a TapeDB author identity using Web Crypto ECDSA P-256 (universally supported
 * in Chrome, Safari, Firefox, TapeDeck/Electron, and Node.js 22+).
 */
export async function generateIdentity() {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const publicJwk = await globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const privateJwk = await globalThis.crypto.subtle.exportKey('jwk', keyPair.privateKey);
  const publicKey = canonicalStringify({ crv: publicJwk.crv, kty: publicJwk.kty, x: publicJwk.x, y: publicJwk.y });
  const authorId = 'tdb:' + (await sha256Hex(publicKey)).slice(0, 24);
  return {
    authorId,
    publicKey,
    publicJwk: { crv: publicJwk.crv, kty: publicJwk.kty, x: publicJwk.x, y: publicJwk.y },
    privateJwk,
    privateKey: keyPair.privateKey,
    publicCryptoKey: keyPair.publicKey,
  };
}

/**
 * Export an identity to a portable JSON-serializable object (keep privateJwk secret!).
 */
export function exportIdentity(identity) {
  return {
    authorId: identity.authorId,
    publicJwk: identity.publicJwk,
    privateJwk: identity.privateJwk,
  };
}

/**
 * Restore an identity from exported JWK JSON.
 */
export async function importIdentity(exported) {
  if (!exported?.publicJwk || !exported?.privateJwk) {
    throw new Error('Invalid exported identity: missing publicJwk or privateJwk');
  }
  const publicCryptoKey = await globalThis.crypto.subtle.importKey(
    'jwk',
    exported.publicJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
  const privateKey = await globalThis.crypto.subtle.importKey(
    'jwk',
    exported.privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign']
  );
  const publicKey = canonicalStringify({
    crv: exported.publicJwk.crv,
    kty: exported.publicJwk.kty,
    x: exported.publicJwk.x,
    y: exported.publicJwk.y,
  });
  const authorId = 'tdb:' + (await sha256Hex(publicKey)).slice(0, 24);
  return {
    authorId,
    publicKey,
    publicJwk: exported.publicJwk,
    privateJwk: exported.privateJwk,
    privateKey,
    publicCryptoKey,
  };
}

export async function signPayload(identity, payload) {
  const bytes = typeof payload === 'string' ? utf8(payload) : utf8(canonicalStringify(payload));
  const sig = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    identity.privateKey,
    bytes
  );
  return bytesToBase64Url(new Uint8Array(sig));
}

export async function verifyPayloadSignature(publicJwk, payload, signature) {
  try {
    const key = await globalThis.crypto.subtle.importKey(
      'jwk',
      publicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const bytes = typeof payload === 'string' ? utf8(payload) : utf8(canonicalStringify(payload));
    const sigBytes = base64UrlToBytes(signature);
    return await globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      sigBytes,
      bytes
    );
  } catch {
    return false;
  }
}

export async function deriveAuthorId(publicJwk) {
  const publicKey = canonicalStringify({
    crv: publicJwk.crv,
    kty: publicJwk.kty,
    x: publicJwk.x,
    y: publicJwk.y,
  });
  return 'tdb:' + (await sha256Hex(publicKey)).slice(0, 24);
}

/**
 * Deterministic Binary SHA-256 Merkle Tree over sorted state entries.
 * Leaf domain separation: "leaf:" + hash
 * Node domain separation: "node:" + left + ":" + right
 */
export const EMPTY_MERKLE_ROOT = '0'.repeat(64);

export async function computeLeafHash(key, record) {
  return sha256Hex('leaf:' + canonicalStringify({ key, record }));
}

export async function buildMerkleTree(entries) {
  if (!entries.length) {
    return { root: EMPTY_MERKLE_ROOT, leaves: [], layers: [] };
  }
  const sorted = [...entries].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  const leaves = await Promise.all(
    sorted.map(async (entry) => ({
      key: entry.key,
      hash: await computeLeafHash(entry.key, entry.record),
    }))
  );

  const layers = [leaves.map((l) => l.hash)];
  let current = layers[0];
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : left;
      next.push(await sha256Hex(`node:${left}:${right}`));
    }
    layers.push(next);
    current = next;
  }

  return {
    root: current[0],
    leaves,
    layers,
  };
}

export function getMerkleProof(tree, key) {
  const idx = tree.leaves.findIndex((l) => l.key === key);
  if (idx === -1) return null;

  const proof = [];
  let cursor = idx;
  for (let level = 0; level < tree.layers.length - 1; level++) {
    const layer = tree.layers[level];
    const isRight = cursor % 2 === 1;
    const siblingIdx = isRight ? cursor - 1 : cursor + 1 < layer.length ? cursor + 1 : cursor;
    proof.push({
      position: isRight ? 'left' : 'right',
      hash: layer[siblingIdx],
    });
    cursor = Math.floor(cursor / 2);
  }

  return {
    key,
    leafHash: tree.leaves[idx].hash,
    root: tree.root,
    proof,
  };
}

export async function verifyMerkleProof({ key, record, proof, root }) {
  if (!key || !Array.isArray(proof) || typeof root !== 'string') return false;
  let computed = await computeLeafHash(key, record);
  for (const step of proof) {
    if (step.position === 'left') {
      computed = await sha256Hex(`node:${step.hash}:${computed}`);
    } else if (step.position === 'right') {
      computed = await sha256Hex(`node:${computed}:${step.hash}`);
    } else {
      return false;
    }
  }
  return computed === root;
}


// --- crdt.js ---
/**
 * TapeDB Verifiable CRDT & Signed Hash-Chained Op-Log
 *
 * Each mutation produces a cryptographically signed operation chained to the author's
 * previous operation hash. Concurrent edits across offline peers merge deterministically
 * using Last-Write-Wins (LWW) ordered by (hlc, authorId, opHash).
 */


export const GENESIS_PREV_HASH = '0'.repeat(64);

/**
 * Hybrid Logical Clock (HLC) generator for monotonic, comparable timestamps across peers.
 */
export class HybridClock {
  constructor(nodeId) {
    this.nodeId = nodeId;
    this.lastPhysical = 0;
    this.counter = 0;
  }

  tick(nowMs = Date.now()) {
    if (nowMs > this.lastPhysical) {
      this.lastPhysical = nowMs;
      this.counter = 0;
    } else {
      this.counter += 1;
    }
    return this.format(this.lastPhysical, this.counter);
  }

  observe(remoteHlc, nowMs = Date.now()) {
    const parsed = HybridClock.parse(remoteHlc);
    if (!parsed) return this.tick(nowMs);
    const maxPhys = Math.max(nowMs, this.lastPhysical, parsed.physical);
    if (maxPhys === this.lastPhysical && maxPhys === parsed.physical) {
      this.counter = Math.max(this.counter, parsed.counter) + 1;
    } else if (maxPhys === this.lastPhysical) {
      this.counter += 1;
    } else if (maxPhys === parsed.physical) {
      this.counter = parsed.counter + 1;
    } else {
      this.counter = 0;
    }
    this.lastPhysical = maxPhys;
    return this.format(this.lastPhysical, this.counter);
  }

  format(physical, counter) {
    const p = String(physical).padStart(15, '0');
    const c = String(counter).padStart(6, '0');
    return `${p}:${c}:${this.nodeId}`;
  }

  static parse(hlc) {
    if (typeof hlc !== 'string') return null;
    const parts = hlc.split(':');
    if (parts.length < 3) return null;
    const physical = Number(parts[0]);
    const counter = Number(parts[1]);
    if (!Number.isFinite(physical) || !Number.isFinite(counter)) return null;
    return { physical, counter, nodeId: parts.slice(2).join(':') };
  }
}

export function compareOps(a, b) {
  if (a.hlc !== b.hlc) return a.hlc < b.hlc ? -1 : 1;
  if (a.authorId !== b.authorId) return a.authorId < b.authorId ? -1 : 1;
  if (a.opHash !== b.opHash) return a.opHash < b.opHash ? -1 : 1;
  return 0;
}

export function opSignableBody(op) {
  return {
    v: op.v ?? 1,
    db: op.db,
    type: op.type,
    collection: op.collection,
    id: op.id,
    data: op.data ?? null,
    hlc: op.hlc,
    prevHash: op.prevHash,
    authorId: op.authorId,
    publicJwk: op.publicJwk,
  };
}

/**
 * Create and sign a new TapeDB operation.
 */
export async function createSignedOp({
  db,
  type,
  collection,
  id,
  data = null,
  hlc,
  prevHash = GENESIS_PREV_HASH,
  identity,
}) {
  if (!['put', 'patch', 'delete'].includes(type)) {
    throw new Error(`Unsupported operation type: ${type}`);
  }
  const body = opSignableBody({
    v: 1,
    db,
    type,
    collection,
    id: String(id),
    data,
    hlc,
    prevHash,
    authorId: identity.authorId,
    publicJwk: identity.publicJwk,
  });
  const opHash = await hashCanonical(body);
  const signature = await signPayload(identity, opHash);
  return {
    ...body,
    opHash,
    signature,
  };
}

/**
 * Cryptographically verify a single TapeDB operation (authorId derivation, content hash, signature).
 */
export async function verifySignedOp(op) {
  if (!op || typeof op !== 'object') {
    return { ok: false, reason: 'Operation is not an object' };
  }
  if (!op.publicJwk || !op.authorId || !op.opHash || !op.signature) {
    return { ok: false, reason: 'Missing cryptographic fields on operation' };
  }
  const derivedAuthor = await deriveAuthorId(op.publicJwk);
  if (derivedAuthor !== op.authorId) {
    return { ok: false, reason: `authorId mismatch (expected ${derivedAuthor}, got ${op.authorId})` };
  }
  const expectedHash = await hashCanonical(opSignableBody(op));
  if (expectedHash !== op.opHash) {
    return { ok: false, reason: `opHash mismatch (expected ${expectedHash}, got ${op.opHash})` };
  }
  const sigValid = await verifyPayloadSignature(op.publicJwk, op.opHash, op.signature);
  if (!sigValid) {
    return { ok: false, reason: 'Invalid ECDSA signature' };
  }
  return { ok: true };
}

/**
 * Materialize current LWW-Element-Map state from an array of operations.
 * Deterministic regardless of arrival order.
 */
export function materializeState(ops) {
  const ordered = [...ops].sort(compareOps);
  const state = new Map(); // key = `${collection}/${id}` -> record wrapper

  for (const op of ordered) {
    const key = `${op.collection}/${op.id}`;
    const existing = state.get(key);

    if (op.type === 'put') {
      state.set(key, {
        key,
        collection: op.collection,
        id: op.id,
        data: structuredClone(op.data),
        deleted: false,
        updatedAt: op.hlc,
        updatedBy: op.authorId,
        lastOpHash: op.opHash,
      });
    } else if (op.type === 'patch') {
      const baseData = existing && !existing.deleted && existing.data && typeof existing.data === 'object'
        ? structuredClone(existing.data)
        : {};
      state.set(key, {
        key,
        collection: op.collection,
        id: op.id,
        data: { ...baseData, ...structuredClone(op.data ?? {}) },
        deleted: false,
        updatedAt: op.hlc,
        updatedBy: op.authorId,
        lastOpHash: op.opHash,
      });
    } else if (op.type === 'delete') {
      state.set(key, {
        key,
        collection: op.collection,
        id: op.id,
        data: null,
        deleted: true,
        updatedAt: op.hlc,
        updatedBy: op.authorId,
        lastOpHash: op.opHash,
      });
    }
  }

  return state;
}

/**
 * Verify per-author hash-chain continuity and signatures across an op-log.
 */
export async function verifyOpLog(ops) {
  const errors = [];
  const byAuthor = new Map();

  for (let i = 0; i < ops.length; i++) {
    const op = ops[i];
    const check = await verifySignedOp(op);
    if (!check.ok) {
      errors.push({ index: i, opHash: op?.opHash ?? null, reason: check.reason });
      continue;
    }
    if (!byAuthor.has(op.authorId)) byAuthor.set(op.authorId, []);
    byAuthor.get(op.authorId).push(op);
  }

  // Check hash-chain continuity per author (when full history from genesis is present)
  for (const [authorId, authorOps] of byAuthor.entries()) {
    const sorted = [...authorOps].sort(compareOps);
    const seenHashes = new Set([GENESIS_PREV_HASH]);
    for (const op of sorted) {
      if (!seenHashes.has(op.prevHash)) {
        errors.push({
          authorId,
          opHash: op.opHash,
          reason: `Broken prevHash chain: ${op.prevHash} not found in prior ops for ${authorId}`,
        });
      }
      seenHashes.add(op.opHash);
    }
  }

  return {
    ok: errors.length === 0,
    checkedCount: ops.length,
    errors,
  };
}


// --- query.js ---
/**
 * TapeDB Local-First Query Engine
 * Supports Mongo-style filter operators, nested dot-paths, multi-field sorting, and pagination.
 */

function getPath(obj, path) {
  if (!path.includes('.')) return obj?.[path];
  return path.split('.').reduce((acc, part) => (acc == null ? undefined : acc[part]), obj);
}

function matchCondition(actual, expected) {
  if (expected !== null && typeof expected === 'object' && !Array.isArray(expected)) {
    const ops = Object.keys(expected);
    const isOperatorObj = ops.length > 0 && ops.every((k) => k.startsWith('$'));
    if (isOperatorObj) {
      for (const op of ops) {
        const target = expected[op];
        switch (op) {
          case '$eq':
            if (actual !== target) return false;
            break;
          case '$ne':
            if (actual === target) return false;
            break;
          case '$gt':
            if (!(actual > target)) return false;
            break;
          case '$gte':
            if (!(actual >= target)) return false;
            break;
          case '$lt':
            if (!(actual < target)) return false;
            break;
          case '$lte':
            if (!(actual <= target)) return false;
            break;
          case '$in':
            if (!Array.isArray(target) || !target.includes(actual)) return false;
            break;
          case '$nin':
            if (Array.isArray(target) && target.includes(actual)) return false;
            break;
          case '$contains':
            if (typeof actual === 'string') {
              if (!actual.toLowerCase().includes(String(target).toLowerCase())) return false;
            } else if (Array.isArray(actual)) {
              if (!actual.includes(target)) return false;
            } else {
              return false;
            }
            break;
          case '$startsWith':
            if (typeof actual !== 'string' || !actual.startsWith(String(target))) return false;
            break;
          case '$exists':
            if (Boolean(actual !== undefined) !== Boolean(target)) return false;
            break;
          default:
            throw new Error(`Unknown query operator: ${op}`);
        }
      }
      return true;
    }
  }
  return actual === expected;
}

export function matchesWhere(doc, where) {
  if (!where || typeof where !== 'object') return true;
  for (const [field, condition] of Object.entries(where)) {
    const actual = getPath(doc, field);
    if (!matchCondition(actual, condition)) return false;
  }
  return true;
}

export function executeQuery(records, options = {}) {
  const { where, sort, limit, offset = 0 } = options;

  let results = records.filter((rec) => matchesWhere(rec, where));

  if (sort && typeof sort === 'object') {
    const sortEntries = Object.entries(sort);
    results = [...results].sort((a, b) => {
      for (const [field, dir] of sortEntries) {
        const av = getPath(a, field);
        const bv = getPath(b, field);
        if (av === bv) continue;
        if (av === undefined || av === null) return 1;
        if (bv === undefined || bv === null) return -1;
        const mult = dir === -1 || dir === 'desc' ? -1 : 1;
        return (av < bv ? -1 : 1) * mult;
      }
      return 0;
    });
  }

  const start = Math.max(0, Number(offset) || 0);
  if (typeof limit === 'number' && limit >= 0) {
    return results.slice(start, start + limit);
  }
  return start > 0 ? results.slice(start) : results;
}


// --- db.js ---
/**
 * TapeDB Core Database Class
 * Local-first verifiable document database with Merkle inclusion proofs,
 * signed hash-chained CRDT op-logs, reactive subscriptions, and pluggable storage/sync adapters.
 */




export class CollectionHandle {
  constructor(db, name) {
    this.db = db;
    this.name = name;
  }

  put(id, data) {
    return this.db.put(this.name, id, data);
  }

  patch(id, partial) {
    return this.db.patch(this.name, id, partial);
  }

  delete(id) {
    return this.db.delete(this.name, id);
  }

  get(id) {
    return this.db.get(this.name, id);
  }

  getMeta(id) {
    return this.db.getMeta(this.name, id);
  }

  find(options = {}) {
    return this.db.find(this.name, options);
  }

  count(where) {
    return this.db.find(this.name, { where }).length;
  }

  getProof(id) {
    return this.db.getProof(this.name, id);
  }

  subscribe(callback) {
    return this.db.subscribe((event) => {
      if (!event.collection || event.collection === this.name || event.type === 'sync' || event.type === 'import') {
        callback(this.find(), event);
      }
    });
  }
}

export class TapeDB {
  constructor({ name = 'default', identity, localAdapter = null, remoteAdapter = null, validators = {} }) {
    this.name = name;
    this.identity = identity;
    this.localAdapter = localAdapter;
    this.remoteAdapter = remoteAdapter;
    this.validators = validators; // optional per-collection write validator functions (e.g. TapeOut circuit rules)

    this.clock = new HybridClock(identity.authorId);
    this.opsByHash = new Map();
    this.state = new Map();
    this.tree = { root: EMPTY_MERKLE_ROOT, leaves: [], layers: [] };
    this.listeners = new Set();
    this.lastRemoteManifest = null;
    this.lastSyncedAt = null;
  }

  get authorId() {
    return this.identity.authorId;
  }

  get merkleRoot() {
    return this.tree.root;
  }

  get opCount() {
    return this.opsByHash.size;
  }

  collection(name) {
    return new CollectionHandle(this, name);
  }

  async init() {
    if (this.localAdapter) {
      const saved = await this.localAdapter.load(this.name);
      if (saved && Array.isArray(saved.ops) && saved.ops.length > 0) {
        await this.mergeOps(saved.ops, { persist: false, emit: false });
      }
    }
    return this;
  }

  _getAuthorPrevHash(authorId) {
    let latest = null;
    for (const op of this.opsByHash.values()) {
      if (op.authorId !== authorId) continue;
      if (!latest || compareOps(latest, op) < 0) latest = op;
    }
    return latest ? latest.opHash : GENESIS_PREV_HASH;
  }

  _formatDoc(entry) {
    if (!entry || entry.deleted) return null;
    return {
      _id: entry.id,
      _collection: entry.collection,
      _updatedAt: entry.updatedAt,
      _updatedBy: entry.updatedBy,
      _opHash: entry.lastOpHash,
      ...(entry.data && typeof entry.data === 'object' ? structuredClone(entry.data) : { value: entry.data }),
    };
  }

  async _rebuildIndex() {
    const ops = this.getOps();
    this.state = materializeState(ops);
    const activeEntries = [];
    for (const entry of this.state.values()) {
      if (!entry.deleted) {
        activeEntries.push({
          key: entry.key,
          record: {
            id: entry.id,
            collection: entry.collection,
            data: entry.data,
            updatedAt: entry.updatedAt,
            updatedBy: entry.updatedBy,
            lastOpHash: entry.lastOpHash,
          },
        });
      }
    }
    this.tree = await buildMerkleTree(activeEntries);
  }

  async _persistLocal() {
    if (!this.localAdapter) return;
    await this.localAdapter.save(this.name, {
      name: this.name,
      merkleRoot: this.merkleRoot,
      ops: this.getOps(),
      updatedAt: Date.now(),
    });
  }

  _emit(event) {
    for (const fn of this.listeners) {
      try {
        fn(event);
      } catch {
        // Never break DB mutation due to a listener error
      }
    }
  }

  subscribe(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  async _applyWrite(type, collection, id, data) {
    if (!collection || typeof collection !== 'string') throw new Error('Collection name must be a non-empty string');
    const docId = id ? String(id) : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

    if (typeof this.validators[collection] === 'function') {
      const valid = await this.validators[collection]({ type, collection, id: docId, data, authorId: this.authorId });
      if (valid === false) {
        throw new Error(`Write rejected by validator policy for collection "${collection}"`);
      }
    }

    const hlc = this.clock.tick();
    const prevHash = this._getAuthorPrevHash(this.authorId);
    const op = await createSignedOp({
      db: this.name,
      type,
      collection,
      id: docId,
      data,
      hlc,
      prevHash,
      identity: this.identity,
    });

    this.opsByHash.set(op.opHash, op);
    await this._rebuildIndex();
    await this._persistLocal();
    this._emit({ type, collection, id: docId, op, merkleRoot: this.merkleRoot });

    return {
      id: docId,
      op,
      record: this.get(collection, docId),
      merkleRoot: this.merkleRoot,
    };
  }

  put(collection, id, data) {
    return this._applyWrite('put', collection, id, data);
  }

  patch(collection, id, partial) {
    return this._applyWrite('patch', collection, id, partial);
  }

  delete(collection, id) {
    return this._applyWrite('delete', collection, id, null);
  }

  get(collection, id) {
    const entry = this.state.get(`${collection}/${id}`);
    return this._formatDoc(entry);
  }

  getMeta(collection, id) {
    const entry = this.state.get(`${collection}/${id}`);
    return entry ? structuredClone(entry) : null;
  }

  listCollections() {
    const set = new Set();
    for (const entry of this.state.values()) {
      if (!entry.deleted) set.add(entry.collection);
    }
    return [...set].sort();
  }

  find(collection, options = {}) {
    const records = [];
    for (const entry of this.state.values()) {
      if (entry.collection === collection && !entry.deleted) {
        records.push(this._formatDoc(entry));
      }
    }
    return executeQuery(records, options);
  }

  getOps() {
    return [...this.opsByHash.values()].sort(compareOps);
  }

  /**
   * Generate a Merkle inclusion proof for a live record.
   */
  getProof(collection, id) {
    const key = `${collection}/${id}`;
    const entry = this.state.get(key);
    if (!entry || entry.deleted) return null;
    const proofObj = getMerkleProof(this.tree, key);
    if (!proofObj) return null;
    return {
      ...proofObj,
      record: {
        id: entry.id,
        collection: entry.collection,
        data: structuredClone(entry.data),
        updatedAt: entry.updatedAt,
        updatedBy: entry.updatedBy,
        lastOpHash: entry.lastOpHash,
      },
    };
  }

  /**
   * Independently verify a Merkle inclusion proof against a trusted root.
   */
  verifyProof(proofBundle, expectedRoot = this.merkleRoot) {
    if (!proofBundle) return Promise.resolve(false);
    return verifyMerkleProof({
      key: proofBundle.key,
      record: proofBundle.record,
      proof: proofBundle.proof,
      root: expectedRoot,
    });
  }

  /**
   * Verify every operation's cryptographic signature, authorId binding, prevHash chain,
   * and recomputed Merkle root.
   */
  async verifyIntegrity() {
    const ops = this.getOps();
    const logCheck = await verifyOpLog(ops);
    const recomputedState = materializeState(ops);
    const entries = [];
    for (const entry of recomputedState.values()) {
      if (!entry.deleted) {
        entries.push({
          key: entry.key,
          record: {
            id: entry.id,
            collection: entry.collection,
            data: entry.data,
            updatedAt: entry.updatedAt,
            updatedBy: entry.updatedBy,
            lastOpHash: entry.lastOpHash,
          },
        });
      }
    }
    const recomputedTree = await buildMerkleTree(entries);
    const rootMatches = recomputedTree.root === this.merkleRoot;
    return {
      ok: logCheck.ok && rootMatches,
      checkedOps: logCheck.checkedCount,
      merkleRoot: recomputedTree.root,
      rootMatches,
      errors: rootMatches
        ? logCheck.errors
        : [...logCheck.errors, { reason: `Merkle root mismatch: expected ${this.merkleRoot}, computed ${recomputedTree.root}` }],
    };
  }

  /**
   * Merge signed operations received from another peer or snapshot.
   * Rejects any tampered or unsigned op before mutating local state.
   */
  async mergeOps(remoteOps, { persist = true, emit = true } = {}) {
    if (!Array.isArray(remoteOps)) throw new Error('remoteOps must be an array');
    const accepted = [];
    const rejected = [];

    for (const op of remoteOps) {
      if (this.opsByHash.has(op?.opHash)) continue;
      if (op?.db !== this.name) {
        rejected.push({ opHash: op?.opHash ?? null, reason: `DB namespace mismatch: ${op?.db} !== ${this.name}` });
        continue;
      }
      const check = await verifySignedOp(op);
      if (!check.ok) {
        rejected.push({ opHash: op?.opHash ?? null, reason: check.reason });
        continue;
      }
      this.clock.observe(op.hlc);
      this.opsByHash.set(op.opHash, structuredClone(op));
      accepted.push(op);
    }

    if (accepted.length > 0) {
      await this._rebuildIndex();
      if (persist) await this._persistLocal();
      if (emit) {
        this._emit({
          type: 'sync',
          acceptedCount: accepted.length,
          rejectedCount: rejected.length,
          merkleRoot: this.merkleRoot,
        });
      }
    }

    return {
      accepted: accepted.length,
      rejected,
      merkleRoot: this.merkleRoot,
    };
  }

  /**
   * Export a complete, self-verifying TapeDB snapshot (for TapeRelay upload or file download).
   */
  async exportSnapshot() {
    const ops = this.getOps();
    const payload = {
      format: 'tapedb-snapshot/v1',
      db: this.name,
      merkleRoot: this.merkleRoot,
      opCount: ops.length,
      exportedAt: Date.now(),
      exportedBy: this.authorId,
      ops,
    };
    const snapshotHash = await hashCanonical(payload);
    return { ...payload, snapshotHash };
  }

  /**
   * Verify and import a TapeDB snapshot. Throws or returns errors if tampered.
   */
  async importSnapshot(snapshot, { strict = true } = {}) {
    if (!snapshot || snapshot.format !== 'tapedb-snapshot/v1') {
      throw new Error('Invalid snapshot format');
    }
    const { snapshotHash, ...payload } = snapshot;
    const computedHash = await hashCanonical(payload);
    if (snapshotHash && computedHash !== snapshotHash) {
      throw new Error(`Snapshot tampered: expected hash ${snapshotHash}, got ${computedHash}`);
    }

    const logCheck = await verifyOpLog(snapshot.ops ?? []);
    if (!logCheck.ok && strict) {
      throw new Error(`Snapshot contains tampered operations: ${logCheck.errors[0]?.reason}`);
    }

    // Verify claimed Merkle root matches the snapshot's ops
    const snapState = materializeState(snapshot.ops ?? []);
    const entries = [];
    for (const entry of snapState.values()) {
      if (!entry.deleted) {
        entries.push({
          key: entry.key,
          record: {
            id: entry.id,
            collection: entry.collection,
            data: entry.data,
            updatedAt: entry.updatedAt,
            updatedBy: entry.updatedBy,
            lastOpHash: entry.lastOpHash,
          },
        });
      }
    }
    const snapTree = await buildMerkleTree(entries);
    if (snapshot.merkleRoot && snapTree.root !== snapshot.merkleRoot) {
      throw new Error(`Snapshot Merkle root tampered: claimed ${snapshot.merkleRoot}, computed ${snapTree.root}`);
    }

    const result = await this.mergeOps(snapshot.ops ?? [], { persist: true, emit: false });
    this._emit({ type: 'import', acceptedCount: result.accepted, merkleRoot: this.merkleRoot });
    return {
      ...result,
      verifiedSnapshotHash: computedHash,
    };
  }

  /**
   * Push the verified snapshot to the configured remote adapter (e.g., TapeRelay).
   */
  async push(options = {}) {
    if (!this.remoteAdapter) throw new Error('No remoteAdapter configured on TapeDB');
    const snapshot = await this.exportSnapshot();
    const res = await this.remoteAdapter.pushSnapshot(snapshot, options);
    this.lastRemoteManifest = res.manifest ?? res.envelope ?? this.lastRemoteManifest;
    this.lastSyncedAt = Date.now();
    return res;
  }

  /**
   * Pull and verify the latest snapshot from the remote adapter and merge into local state.
   */
  async pull(options = {}) {
    if (!this.remoteAdapter) throw new Error('No remoteAdapter configured on TapeDB');
    const remote = await this.remoteAdapter.pullSnapshot(options);
    if (!remote || !remote.snapshot) {
      return { pulled: false, accepted: 0, merkleRoot: this.merkleRoot };
    }
    const imported = await this.importSnapshot(remote.snapshot);
    this.lastRemoteManifest = remote.manifest ?? remote.envelope ?? this.lastRemoteManifest;
    this.lastSyncedAt = Date.now();
    return {
      pulled: true,
      ...imported,
      pointer: remote.pointer ?? null,
    };
  }

  /**
   * Bidirectional sync: pull remote state, merge deterministically, then push if local state changed or differs.
   */
  async sync(options = {}) {
    const pulled = await this.pull(options).catch((err) => {
      if (err?.code === 'not-found') return { pulled: false, accepted: 0, merkleRoot: this.merkleRoot };
      throw err;
    });
    const pushed = await this.push(options);
    return { pulled, pushed, merkleRoot: this.merkleRoot };
  }
}

export async function createTapeDB(options = {}) {
  const identity = options.identity ?? (await generateIdentity());
  const db = new TapeDB({ ...options, identity });
  await db.init();
  return db;
}


// --- adapters/memory.js ---
/**
 * In-memory local persistence adapter (useful for Node tests and ephemeral sandboxes).
 */
export class MemoryAdapter {
  constructor() {
    this.store = new Map();
  }

  async load(dbName) {
    const val = this.store.get(dbName);
    return val ? structuredClone(val) : null;
  }

  async save(dbName, data) {
    this.store.set(dbName, structuredClone(data));
  }

  async clear(dbName) {
    this.store.delete(dbName);
  }
}


// --- adapters/browser.js ---
/**
 * Offline-first Browser Persistence Adapter for DeWEB containers.
 * Uses IndexedDB when available and falls back to localStorage transparently.
 */

const IDB_NAME = 'tapedb_storage_v1';
const STORE_NAME = 'databases';

function openIDB() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export class BrowserStorageAdapter {
  constructor({ prefix = 'tapedb:' } = {}) {
    this.prefix = prefix;
  }

  async load(dbName) {
    try {
      const idb = await openIDB();
      return await new Promise((resolve, reject) => {
        const tx = idb.transaction(STORE_NAME, 'readonly');
        const req = tx.objectStore(STORE_NAME).get(this.prefix + dbName);
        req.onsuccess = () => resolve(req.result ?? null);
        req.onerror = () => reject(req.error);
      });
    } catch {
      if (typeof localStorage !== 'undefined') {
        const raw = localStorage.getItem(this.prefix + dbName);
        return raw ? JSON.parse(raw) : null;
      }
      return null;
    }
  }

  async save(dbName, data) {
    try {
      const idb = await openIDB();
      await new Promise((resolve, reject) => {
        const tx = idb.transaction(STORE_NAME, 'readwrite');
        tx.objectStore(STORE_NAME).put(data, this.prefix + dbName);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    } catch {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(this.prefix + dbName, JSON.stringify(data));
      }
    }
  }

  async clear(dbName) {
    try {
      const idb = await openIDB();
      await new Promise((resolve, reject) => {
        const tx = idb.transaction(STORE_NAME, 'readwrite');
        tx.objectStore(STORE_NAME).delete(this.prefix + dbName);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    } catch {
      if (typeof localStorage !== 'undefined') {
        localStorage.removeItem(this.prefix + dbName);
      }
    }
  }
}


// --- address.js ---
/**
 * TapeOut DeWEB Address Parser & Normalizer
 *
 * Supports:
 *  - tape://1.2.382   (X Layer circuit, area code 2)
 *  - tape://4246.0    (BNB Chain circuit, no area code)
 *  - #11648@0         (TapeKit shorthand)
 *  - 1.2.382 / 1.2.382.tape
 *  - https://1-2-382.tapekit.org/...
 *  - 0x...            (40-hex ERC-6551 container address)
 *  - https://...      (standard HTTPS site / companion portal)
 */

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const CIRCUIT_3_RE = /^(\d+)\.(\d+)\.(\d+)(?:\.tape)?$/i;
const CIRCUIT_2_RE = /^(\d+)\.(\d+)(?:\.tape)?$/i;
const HASH_SHORTHAND_RE = /^#(\d+)@(\d+)$/;
const TAPEKIT_HOST_RE = /^(\d+(?:-\d+){1,2})(?:-[a-z0-9-]+)?\.tapekit\.org$/i;

const AREA_TO_CHAIN = {
  2: 'X Layer',
  8453: 'Base',
};

function inferChainFromParts(parts) {
  if (parts.length === 3) {
    const area = Number(parts[1]);
    return AREA_TO_CHAIN[area] ?? `Area ${area}`;
  }
  return 'BNB Chain';
}

function buildCircuitResult(parts, path = '/') {
  const dotted = parts.join('.');
  const dashed = parts.join('-');
  const chain = inferChainFromParts(parts);
  const cleanPath = path.startsWith('/') ? path : `/${path}`;
  return {
    ok: true,
    kind: 'circuit',
    chain,
    circuit: `${dotted}.tape`,
    canonical: `tape://${dotted}`,
    gatewayUrl: `https://${dashed}.tapekit.org${cleanPath}`,
    path: cleanPath,
  };
}

export function formatGatewayUrl(circuitInput, path = '/') {
  const parsed = parseDeWebAddress(circuitInput);
  if (!parsed.ok) return null;
  if (parsed.kind === 'circuit') {
    const cleanPath = path.startsWith('/') ? path : `/${path}`;
    const dashed = parsed.canonical.replace(/^tape:\/\//, '').replace(/\./g, '-');
    return `https://${dashed}.tapekit.org${cleanPath}`;
  }
  return parsed.gatewayUrl ?? null;
}

export function parseDeWebAddress(raw) {
  if (typeof raw !== 'string') return { ok: false, reason: 'Address must be a string' };
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, reason: 'Address is empty' };

  // Block dangerous URI schemes explicitly
  if (/^(?:javascript|data|vbscript|file):/i.test(trimmed)) {
    return { ok: false, reason: 'Unsupported or unsafe URI scheme' };
  }

  // 1. Raw ERC-6551 container address
  if (EVM_ADDRESS_RE.test(trimmed)) {
    const lower = trimmed.toLowerCase();
    return {
      ok: true,
      kind: 'container',
      chain: 'Multi-chain',
      canonical: lower,
      gatewayUrl: null,
      path: '/',
    };
  }

  // 2. #id@processor shorthand (e.g. #11648@0)
  const hashMatch = trimmed.match(HASH_SHORTHAND_RE);
  if (hashMatch) {
    return buildCircuitResult([hashMatch[1], hashMatch[2]], '/');
  }

  // 3. tape:// scheme
  if (/^tape:\/\//i.test(trimmed)) {
    const rest = trimmed.replace(/^tape:\/\//i, '');
    const slashIdx = rest.indexOf('/');
    const host = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const path = slashIdx === -1 ? '/' : rest.slice(slashIdx);
    const m3 = host.match(CIRCUIT_3_RE);
    if (m3) return buildCircuitResult([m3[1], m3[2], m3[3]], path);
    const m2 = host.match(CIRCUIT_2_RE);
    if (m2) return buildCircuitResult([m2[1], m2[2]], path);
    return { ok: false, reason: `Invalid tape:// address: ${trimmed}` };
  }

  // 4. Bare circuit name (1.2.382 or 4246.0 or 1.2.0.tape)
  const bare3 = trimmed.match(CIRCUIT_3_RE);
  if (bare3) return buildCircuitResult([bare3[1], bare3[2], bare3[3]], '/');
  const bare2 = trimmed.match(CIRCUIT_2_RE);
  if (bare2) return buildCircuitResult([bare2[1], bare2[2]], '/');

  // 5. HTTPS URL (including *.tapekit.org gateway detection)
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const url = new URL(trimmed);
      if (url.protocol !== 'https:' && url.protocol !== 'http:') {
        return { ok: false, reason: 'Only https:// and tape:// addresses are supported' };
      }
      const tkMatch = url.hostname.match(TAPEKIT_HOST_RE);
      if (tkMatch) {
        const parts = tkMatch[1].split('-');
        return buildCircuitResult(parts, url.pathname + url.search + url.hash);
      }
      return {
        ok: true,
        kind: 'https',
        chain: 'Web',
        canonical: url.href,
        gatewayUrl: url.href,
        path: url.pathname || '/',
      };
    } catch {
      return { ok: false, reason: `Malformed URL: ${trimmed}` };
    }
  }

  return { ok: false, reason: `Unrecognized DeWEB address format: ${trimmed}` };
}


// --- tokenizer.js ---
/**
 * Bilingual (English + CJK) Tokenizer for TapeIndex
 *
 * Preserves TapeOut circuit IDs (e.g. "1.2.382", "4246.0"), splits ASCII words cleanly,
 * and emits CJK unigrams + bigrams so Chinese and English DeWEB queries both rank accurately.
 */

const CIRCUIT_TOKEN_RE = /\b\d+\.\d+(?:\.\d+)?(?:\.tape)?\b/gi;
const ASCII_WORD_RE = /[a-z0-9]+/gi;
const CJK_RUN_RE = /[\u4e00-\u9fff\u3400-\u4dbf]+/g;

export function tokenize(input) {
  if (typeof input !== 'string' || !input.trim()) return [];
  const text = input.normalize('NFKC').toLowerCase();
  const tokens = [];

  // 1. Preserve dotted circuit identifiers intact (e.g., 1.2.416)
  for (const m of text.matchAll(CIRCUIT_TOKEN_RE)) {
    const raw = m[0];
    tokens.push(raw);
    if (raw.endsWith('.tape')) {
      tokens.push(raw.slice(0, -5));
    }
  }

  // 2. Standard alphanumeric tokens
  for (const m of text.matchAll(ASCII_WORD_RE)) {
    const word = m[0];
    if (word.length >= 1) tokens.push(word);
  }

  // 3. CJK character runs -> bigrams (plus single chars when length === 1 or as fallback)
  for (const m of text.matchAll(CJK_RUN_RE)) {
    const run = m[0];
    if (run.length === 1) {
      tokens.push(run);
    } else {
      for (let i = 0; i < run.length - 1; i++) {
        tokens.push(run.slice(i, i + 2));
      }
      for (let i = 0; i < run.length; i++) {
        tokens.push(run[i]);
      }
    }
  }

  return tokens;
}

export function uniqueTokens(input) {
  return [...new Set(tokenize(input))];
}


// --- bm25.js ---
/**
 * Zero-Dependency BM25 Full-Text Inverted Index for TapeIndex
 *
 * Field boost weights:
 *   title (4.0) > address (3.5) > tags (2.5) > category (1.5) > description (1.0)
 * Supports exact term matching + prefix fallback for instant search-as-you-type UX.
 */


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


// --- trust.js ---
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


// --- seed.js ---
/**
 * Curated Public Seed Dataset for TapeIndex V1
 *
 * Compiled from verified public TapeOut ecosystem portals (tapeout.net, taperelay.com,
 * gettapedeck.com, tape4fun.com, forgeout.xyz, github.com/mdmosfikur6630-spec/tapedb).
 * Historical risk records are clearly labeled and come with signed seed attestations.
 */

export const SEED_SITES = [
  {
    id: 'tapeout',
    title: 'TapeOut Protocol',
    address: 'https://tapeout.net/',
    chain: 'Multi-chain',
    category: 'Official & Core',
    status: 'active',
    tags: ['protocol', 'circuits', 'nand', 'latch', 'pod', 'bem', 'silicon'],
    description: 'Core on-chain hardware manufacturing protocol connecting NAND/LATCH transistor tokens, circuit netlist NFTs, ERC-6551 containers, and Proof of Design ($BEM) mining.',
    initialVerdict: 'verified',
    initialNote: 'Official TapeOut protocol client and core contracts across BNB Chain & X Layer.',
  },
  {
    id: 'taperelay',
    title: 'TapeRelay',
    address: 'tape://1.2.0',
    chain: 'X Layer',
    category: 'Official & Core',
    status: 'active',
    tags: ['storage', 'messaging', 'e2ee', 'relay', 'xip', 'bem', 'xlayer'],
    description: 'Client-verified decentralized large-file storage and gasless end-to-end encrypted messaging network with 5 GiB free storage per node during Alpha.',
    initialVerdict: 'verified',
    initialNote: 'Official XIP decentralized file & messaging layer with client-side SHA-256 verification.',
  },
  {
    id: 'tapekit',
    title: 'TapeKit',
    address: 'https://github.com/TapeOutProtocol/TapeKit',
    chain: 'Multi-chain',
    category: 'Official & Core',
    status: 'active',
    tags: ['deweb', 'browser', 'kernel', 'open-source', 'sha256', 'tape'],
    description: 'Open-source MIT DeWEB browser kernel that reads static on-chain websites from multiple RPC nodes and verifies every byte against on-chain SHA-256 hashes.',
    initialVerdict: 'verified',
    initialNote: 'Official open-source DeWEB browser kernel under MIT license.',
  },
  {
    id: 'tapedeck',
    title: 'TapeDeck',
    address: 'https://gettapedeck.com/',
    chain: 'Multi-chain',
    category: 'Development & DeWEB',
    status: 'active',
    tags: ['browser', 'desktop', 'safety', 'publish', 'deweb', 'approvals', 'wallet'],
    description: 'Desktop DeWEB browser (macOS, Windows, Linux) with automatic site safety checks, transaction dry-run risk explanations, approval revoker, and 1-click container publishing.',
    initialVerdict: 'verified',
    initialNote: 'Active desktop DeWEB browser with client-side verification and pre-sign simulation.',
  },
  {
    id: 'tapedb',
    title: 'TapeDB',
    address: 'https://mdmosfikur6630-spec.github.io/tapedb/',
    chain: 'X Layer',
    category: 'Development & DeWEB',
    status: 'active',
    tags: ['database', 'sdk', 'merkle', 'crdt', 'local-first', 'taperelay', 'open-source'],
    description: 'Open-source verifiable local-first database SDK (@tapedb/client) and Write Gate for TapeOut DeWEB & TapeRelay. Features ECDSA-signed op-logs, SHA-256 Merkle proofs, and CRDT offline sync.',
    initialVerdict: 'verified',
    initialNote: 'MIT open-source database middleware powering TapeIndex with 13/13 passing CI tests.',
  },
  {
    id: 'tapeout-link',
    title: 'TapeOut.link',
    address: 'https://tapeout.link/',
    chain: 'Multi-chain',
    category: 'Data & Discovery',
    status: 'active',
    tags: ['directory', 'hub', 'deweb', 'portal', 'tapekit', 'discovery'],
    description: 'Community TapeOut ecosystem hub and DeWEB directory with an embedded TapeKit browser accepting tape:// addresses.',
    initialVerdict: 'verified',
    initialNote: 'Primary community ecosystem navigation hub and DeWEB directory.',
  },
  {
    id: 'tape4fun',
    title: 'Tape4Fun',
    address: 'https://tape4fun.com/',
    chain: 'Multi-chain',
    category: 'Data & Discovery',
    status: 'active',
    tags: ['guide', 'beginner', 'directory', 'docs', 'bilingual', 'reference'],
    description: 'Independent bilingual (English & Chinese) beginner guide, technical reference, and curated 70+ project directory for the TapeOut ecosystem.',
    initialVerdict: 'verified',
    initialNote: 'Transparent community reference with independent risk and availability tracking.',
  },
  {
    id: 'tapecode',
    title: 'TapeCode.ai',
    address: 'https://tapecode.ai/',
    chain: 'Multi-chain',
    category: 'AI & Agents',
    status: 'active',
    tags: ['ai', 'builder', 'deweb', 'audit', 'deploy', 'ito', 'no-code'],
    description: 'AI-powered DeWEB application builder that takes an idea through code generation, security checks, and permanent on-chain container deployment.',
    initialVerdict: 'verified',
    initialNote: 'Core ecosystem AI builder integrated inside TapeDeck.',
  },
  {
    id: 'tapehub',
    title: 'TapeHub',
    address: 'https://tapehub.ai/',
    chain: 'BNB Chain',
    category: 'Launchpads',
    status: 'active',
    tags: ['launchpad', 'mining', 'bem', 'pancakeswap', 'fair-launch'],
    description: 'Proof of Design launchpad where 95% of token supply is mined over a 9-stage halving schedule with zero team allocation and locked liquidity.',
    initialVerdict: 'verified',
    initialNote: 'Official Proof of Design fair-launch platform integrated with TapeFour.',
  },
  {
    id: 'forgeout',
    title: 'ForgeOut',
    address: 'https://6-2-272.tapekit.org/',
    chain: 'X Layer',
    category: 'Mining & Circuits',
    status: 'active',
    tags: ['compiler', 'optimizer', 'verilog', 'gds', 'silicon', 'fabx', 'circuits'],
    description: 'Circuit compiler and optimizer for TapeOut that shrinks NAND gate count and logic depth, mathematically verifies equivalence, and exports Tiny Tapeout Sky130 GDS layouts.',
    initialVerdict: 'verified',
    initialNote: 'Open-source circuit optimizer with verified FabX wins and transparent limits disclosure.',
  },
  {
    id: 'tapepool',
    title: 'TapePool',
    address: 'https://1-2-382.tapekit.org/',
    chain: 'X Layer',
    category: 'Trading & Finance',
    status: 'active',
    tags: ['lending', 'mining', 'bem', 'defi', 'rigs', 'tpbem', 'xlayer'],
    description: 'Non-custodial lending pool for X Layer TapeOut & FabX miners—borrow BEM against expected mining output with fixed 7/14-day terms and no price liquidations.',
    initialVerdict: 'verified',
    initialNote: 'Live on X Layer mainnet with an on-chain DeWEB mirror at 1-2-382.tapekit.org.',
  },
  {
    id: 'youtape',
    title: 'YouTape',
    address: 'https://1-2-416.tapekit.org/',
    chain: 'X Layer',
    category: 'Social & Content',
    status: 'active',
    tags: ['video', 'streaming', 'taperelay', 'deweb', 'open-source', 'media'],
    description: 'Open-source toolkit for publishing decentralized film & video sites on TapeOut DeWEB backed by TapeRelay chunked streaming and client-side verification.',
    initialVerdict: 'verified',
    initialNote: 'Open-source TapeRelay media showcase (github.com/xiaozhanyangx/OpenYouTape).',
  },
  {
    id: 'tapestry',
    title: 'TapeStry',
    address: 'https://11648-0.tapekit.org/',
    chain: 'BNB Chain',
    category: 'Social & Content',
    status: 'active',
    tags: ['social', 'timeline', 'posts', 'deweb', 'e2ee', 'messaging'],
    description: 'On-chain social network hosted in a TapeOut container with cross-chain timelines, hash-verified public posts, Loom mini-apps, and encrypted direct messages.',
    initialVerdict: 'verified',
    initialNote: 'Live on-chain DeWEB social frontend at #11648@0.',
  },
  {
    id: 'tapekey',
    title: 'TapeKey',
    address: 'https://tapekey.org/',
    chain: 'Multi-chain',
    category: 'Development & DeWEB',
    status: 'active',
    tags: ['permissions', 'delegation', 'ci', 'github-actions', 'containers', 'security'],
    description: 'Delegated publishing permissions for DeWEB circuit containers—grant temporary write access to CI pipelines, teammates, or AI agents without sharing wallet keys.',
    initialVerdict: 'verified',
    initialNote: 'Useful security primitive supporting BSC, X Layer, and Base container delegation.',
  },
  {
    id: 'tapeflow',
    title: 'TapeFlow',
    address: 'https://tapeflow.world/',
    chain: 'X Layer',
    category: 'Payments & Commerce',
    status: 'active',
    tags: ['payments', 'escrow', 'circuits', 'guards', 'okb', 'xlayer'],
    description: 'Native TapeOut payment suite on X Layer featuring QR payments, escrow, scheduled transfers, and deterministic NAND circuit guards (PaymentGuard, BudgetGuard).',
    initialVerdict: 'verified',
    initialNote: 'Live X Layer payment interface using on-chain circuit policy rules.',
  },
  {
    id: 'dolphin-radar',
    title: 'Dolphin Radar (海豚Radar)',
    address: 'https://11-2-4.tapekit.org/',
    chain: 'X Layer',
    category: 'Data & Discovery',
    status: 'active',
    tags: ['security', 'radar', 'risk', 'alerts', 'pod', 'monitoring', '海豚'],
    description: 'TapeOut risk monitoring and security rating dashboard covering X Layer and BNB Chain with PoD event impact graphs and alert webhooks.',
    initialVerdict: 'verified',
    initialNote: 'Live DeWEB security monitoring dashboard hosted at 11-2-4.tapekit.org.',
  },
  {
    id: 'chipet',
    title: 'Chipet (芯宠)',
    address: 'https://chipet.web3book.io/',
    chain: 'X Layer',
    category: 'Games & Entertainment',
    status: 'active',
    tags: ['game', 'pet', 'nand', 'circuits', 'arena', '芯宠'],
    description: 'Circuit-pet game where each chip kitty has a NAND-netlist heart determining appearance, puzzle outcomes, and battle moves.',
    initialVerdict: 'verified',
    initialNote: 'Active TapeOut Accelerate circuit game with free core gameplay and Circuit Studio.',
  },
  {
    id: 'snapvault',
    title: 'SnapVault',
    address: 'https://10-2-6.tapekit.org/',
    chain: 'X Layer',
    category: 'Social & Content',
    status: 'active',
    tags: ['creator', 'encrypted', 'tapesend', 'deweb', 'okb'],
    description: 'DeWEB creator content-sharing app on X Layer where fans unlock encrypted images with OKB and receive viewing links via TapeSend.',
    initialVerdict: 'verified',
    initialNote: 'Hosted in X Layer DeWEB container 10-2-6.tapekit.org.',
  },
  {
    id: 'tapeout-audit',
    title: 'TapeOut Audit',
    address: 'https://arindam5294.github.io/tapeout-audit/',
    chain: 'X Layer',
    category: 'Data & Discovery',
    status: 'active',
    tags: ['audit', 'rpc', 'integrity', 'hashes', 'containers', 'security'],
    description: 'Independent integrity monitor for TapeOut on X Layer comparing independent RPC reads at fixed blocks for processors, containers, and DeWEB file hashes.',
    initialVerdict: 'verified',
    initialNote: 'Independent multi-RPC verification tool with signed audit methodology.',
  },
  {
    id: 'tapefoundry',
    title: 'TapeFoundry',
    address: 'https://tapefoundry.xyz/',
    chain: 'BNB Chain',
    category: 'Mining & Circuits',
    status: 'risk',
    tags: ['circuits', 'arithmetic', 'offline', 'risk-record'],
    description: 'Historical arithmetic circuit design house. Website connection closed and X account disappeared in November 2026; retained for community safety transparency.',
    initialVerdict: 'risk',
    initialNote: 'Risk record (2026-11-06): official website unavailable (ERR_CONNECTION_CLOSED) and X account missing.',
  },
  {
    id: 'taperobot',
    title: 'TapeRobot',
    address: 'https://x.com/TapeRobot_bsc',
    chain: 'BNB Chain',
    category: 'Games & Entertainment',
    status: 'risk',
    tags: ['game', 'robots', 'abandoned', 'risk-record'],
    description: 'Historical BNB Chain circuit-robot game. Original domain parked (404) and X account removed in October 2026; retained for user protection.',
    initialVerdict: 'risk',
    initialNote: 'Risk record (2026-10-25): domain parked and original X account missing; suspected abandoned.',
  },
];


// --- registry.js ---
/**
 * TapeIndex — Decentralized Full-Text Search Engine & Verifiable Trust Registry
 *
 * Built natively on TapeDB (@tapedb/client):
 *  - `sites` collection: ECDSA-signed DeWEB site listings
 *  - `attestations` collection: ECDSA-signed trust/risk verdicts (keyed by `${siteId}__${authorId}`)
 *  - In-memory BM25 inverted index kept automatically in sync with TapeDB mutations & CRDT merges
 */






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
