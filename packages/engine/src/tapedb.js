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
