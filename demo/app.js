import {
  BrowserStorageAdapter,
  MemoryAdapter,
  createTapeIndex,
  exportIdentity,
  generateIdentity,
  importIdentity,
} from './tapeindex.bundle.js';

const IDENTITY_KEY = 'tapeindex_curator_identity_v1';
let idx;
let activeInspectSiteId = null;

const $ = (sel) => document.querySelector(sel);

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showAlert(html, kind = 'ok') {
  const el = $('#global-alert');
  el.className = `callout ${kind}`;
  el.innerHTML = html;
}

async function loadOrCreateIdentity() {
  try {
    const raw = localStorage.getItem(IDENTITY_KEY);
    if (raw) return await importIdentity(JSON.parse(raw));
  } catch {
    // generate fresh identity
  }
  const id = await generateIdentity();
  try {
    localStorage.setItem(IDENTITY_KEY, JSON.stringify(exportIdentity(id)));
  } catch {
    // ignore storage errors
  }
  return id;
}

function populateFilters() {
  const st = idx.stats();
  const catSel = $('#f-category');
  const prevCat = catSel.value;
  catSel.innerHTML =
    '<option value="all">All Categories</option>' +
    st.categories.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
  if (st.categories.includes(prevCat)) catSel.value = prevCat;

  const chainSel = $('#f-chain');
  const prevChain = chainSel.value;
  chainSel.innerHTML =
    '<option value="all">All Chains</option>' +
    st.chains.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
  if (st.chains.includes(prevChain)) chainSel.value = prevChain;
}

function updateHeader() {
  const st = idx.stats();
  $('#curator-id').textContent = idx.authorId;
  $('#merkle-short').textContent = `${st.merkleRoot.slice(0, 10)}…${st.merkleRoot.slice(-6)}`;
  $('#stat-sites').textContent = String(st.siteCount);
}

function trustBadgeHtml(trust) {
  const map = {
    verified: ['trust-verified', `✓ Verified (${trust.score >= 0 ? '+' : ''}${trust.score})`],
    caution: ['trust-caution', `⚠ Caution (${trust.score})`],
    'high-risk': ['trust-high-risk', `✕ High Risk (${trust.score})`],
    community: ['trust-community', `Community (${trust.score})`],
    unrated: ['trust-unrated', 'Unrated'],
  };
  const [cls, label] = map[trust.tier] ?? map.unrated;
  return `<span class="trust-badge ${cls}">${esc(label)}</span>`;
}

function renderResults() {
  const query = $('#search-input').value;
  const category = $('#f-category').value;
  const chain = $('#f-chain').value;
  const status = $('#f-status').value;
  const trustedOnly = $('#f-trusted').checked;

  const t0 = performance.now();
  const hits = idx.search(query, { category, chain, status, trustedOnly, limit: 60 });
  const ms = (performance.now() - t0).toFixed(2);
  $('#search-latency').textContent = `${ms} ms · ${hits.length} hit${hits.length === 1 ? '' : 's'}`;

  const grid = $('#results-grid');
  if (!hits.length) {
    grid.innerHTML = `<div class="callout muted" style="grid-column:1/-1">No DeWEB sites matched <code>${esc(query || 'these filters')}</code>. Try another query or click <strong>+ Submit Site</strong> to index one.</div>`;
    return;
  }

  grid.innerHTML = hits
    .map(({ site, trust }) => {
      const openUrl = site.gatewayUrl || (site.canonicalAddress?.startsWith('http') ? site.canonicalAddress : null);
      const isRisk = trust.tier === 'high-risk' || site.status === 'risk';
      return `
        <article class="site-card ${isRisk ? 'is-risk' : ''}">
          <div class="card-top">
            <div>
              <h2 class="site-title">${esc(site.title)}</h2>
              <div class="site-addr mono">${esc(site.canonicalAddress || site.address)}</div>
            </div>
            ${trustBadgeHtml(trust)}
          </div>
          <p class="site-desc">${esc(site.description)}</p>
          <div class="tag-row">
            <span class="tag chain">${esc(site.chain)}</span>
            <span class="tag chain">${esc(site.category)}</span>
            ${(site.tags ?? []).slice(0, 5).map((t) => `<span class="tag">#${esc(t)}</span>`).join('')}
          </div>
          <div class="card-foot">
            <div class="mono dim small">
              curators: ${trust.uniqueCurators} · op: ${esc(site._opHash.slice(0, 10))}…
            </div>
            <div class="actions">
              <button type="button" class="btn btn-small" data-inspect="${esc(site._id)}">Proof &amp; Attest</button>
              ${
                openUrl
                  ? `<a class="card-link" href="${esc(openUrl)}" target="_blank" rel="noopener noreferrer">Open ↗</a>`
                  : ''
              }
            </div>
          </div>
        </article>`;
    })
    .join('');

  grid.querySelectorAll('[data-inspect]').forEach((btn) => {
    btn.addEventListener('click', () => openInspectModal(btn.dataset.inspect));
  });
}

async function openInspectModal(siteId) {
  activeInspectSiteId = siteId;
  const trustedOnly = $('#f-trusted').checked;
  const detail = idx.getSite(siteId, { trustedOnly });
  if (!detail) return;

  $('#inspect-title').textContent = detail.title;
  $('#inspect-addr').textContent = `${detail.canonicalAddress || detail.address} · ${detail.chain} · ${detail.category}`;

  const proof = idx.getSiteProof(siteId);
  const verified = await idx.verifyProof(proof, idx.merkleRoot);
  const statusEl = $('#inspect-proof-status');
  statusEl.className = `callout ${verified ? 'ok' : 'err'}`;
  statusEl.innerHTML = verified
    ? `<strong>Merkle Inclusion Verified ✓</strong> Record leaf <code>${esc(proof.leafHash.slice(0, 18))}…</code> proves inclusion in TapeDB root <code>${esc(proof.root.slice(0, 18))}…</code> (${proof.proof.length} steps).`
    : '<strong>Merkle Proof Failed ✕</strong> Record does not match current TapeDB root.';

  $('#inspect-proof-json').textContent = JSON.stringify(proof, null, 2);

  const attBox = $('#inspect-attestations');
  const atts = detail.trust.latestAttestations;
  attBox.innerHTML = atts.length
    ? atts
        .map(
          (a) => `
          <div class="att-item">
            <div style="display:flex;justify-content:space-between;gap:8px;margin-bottom:4px">
              <strong class="mono">${esc(a.verdict.toUpperCase())}</strong>
              <span class="mono dim small">${esc(a.authorId)}</span>
            </div>
            <div class="muted">${esc(a.note || '(no note)')}</div>
          </div>`
        )
        .join('')
    : '<div class="muted small">No attestations matching current curator filter yet.</div>';

  $('#modal-inspect').classList.remove('hidden');
}

async function runPhishingTamperSim() {
  const snap = await idx.exportSnapshot();
  const forged = structuredClone(snap);
  const targetOp = forged.ops.find((o) => o.collection === 'sites');
  if (!targetOp) return;

  // Attacker silently hijacks a legitimate listing's address to a phishing URL
  targetOp.data.address = 'https://evil-phishing-drain.example/';
  targetOp.data.gatewayUrl = 'https://evil-phishing-drain.example/';
  delete forged.snapshotHash;

  const verifier = await createTapeIndex({ name: idx.db.name, seed: false, localAdapter: new MemoryAdapter() });
  try {
    await verifier.importSnapshot(forged);
    showAlert('Unexpected: forged listing was accepted!', 'err');
  } catch (err) {
    showAlert(
      `<strong>Phishing Tamper Attack Blocked ✓</strong> Malicious index node altered a site URL; TapeDB rejected the snapshot before indexing:<br><span class="mono">${esc(err.message)}</span>`,
      'ok'
    );
  }
}

async function boot() {
  const identity = await loadOrCreateIdentity();
  idx = await createTapeIndex({
    name: 'tapeindex-deweb-v1',
    identity,
    localAdapter: new BrowserStorageAdapter({ prefix: 'tapeindex:' }),
    seed: true,
  });
  idx.addTrustedCurator(idx.authorId);

  populateFilters();
  updateHeader();
  renderResults();

  // Search & filters
  $('#search-input').addEventListener('input', renderResults);
  $('#f-category').addEventListener('change', renderResults);
  $('#f-chain').addEventListener('change', renderResults);
  $('#f-status').addEventListener('change', renderResults);
  $('#f-trusted').addEventListener('change', renderResults);

  document.querySelectorAll('.qchip').forEach((btn) => {
    btn.addEventListener('click', () => {
      $('#search-input').value = btn.dataset.q;
      renderResults();
    });
  });

  // Press '/' to focus search
  window.addEventListener('keydown', (e) => {
    if (e.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') {
      e.preventDefault();
      $('#search-input').focus();
    } else if (e.key === 'Escape') {
      $('#modal-inspect').classList.add('hidden');
      $('#modal-submit').classList.add('hidden');
    }
  });

  // Modals
  $('#btn-close-inspect').addEventListener('click', () => $('#modal-inspect').classList.add('hidden'));
  $('#btn-open-submit').addEventListener('click', () => {
    $('#submit-err').classList.add('hidden');
    $('#modal-submit').classList.remove('hidden');
  });
  $('#btn-close-submit').addEventListener('click', () => $('#modal-submit').classList.add('hidden'));

  // Attest form
  $('#attest-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!activeInspectSiteId) return;
    try {
      await idx.attest(activeInspectSiteId, {
        verdict: $('#att-verdict').value,
        note: $('#att-note').value,
        evidenceUrl: $('#att-evidence').value,
      });
      $('#att-note').value = '';
      $('#att-evidence').value = '';
      updateHeader();
      renderResults();
      await openInspectModal(activeInspectSiteId);
    } catch (err) {
      showAlert(`<strong>Attestation failed:</strong> ${esc(err.message)}`, 'err');
    }
  });

  // Submit new DeWEB site
  $('#submit-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = $('#submit-err');
    errBox.classList.add('hidden');
    try {
      const res = await idx.submitSite({
        title: $('#sub-title').value,
        address: $('#sub-addr').value,
        chain: $('#sub-chain').value,
        category: $('#sub-cat').value,
        tags: $('#sub-tags').value,
        description: $('#sub-desc').value,
      });
      $('#submit-form').reset();
      $('#modal-submit').classList.add('hidden');
      populateFilters();
      updateHeader();
      $('#search-input').value = res.site.title;
      renderResults();
      showAlert(`<strong>Indexed &amp; Signed ✓</strong> Added <code>${esc(res.site.canonicalAddress)}</code> to your verifiable TapeIndex.`, 'ok');
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    }
  });

  // Full index integrity check
  $('#btn-verify-index').addEventListener('click', async () => {
    const rep = await idx.verifyIntegrity();
    $('#integrity-dot').className = `dot ${rep.ok ? 'ok' : 'err'}`;
    $('#integrity-text').textContent = rep.ok ? `Verified (${rep.checkedOps} ops)` : 'Integrity Failed';
    showAlert(
      rep.ok
        ? `<strong>Full Index Verified ✓</strong> Checked ${rep.checkedOps} ECDSA-signed TapeDB operations and SHA-256 Merkle root <code>${esc(rep.merkleRoot.slice(0, 22))}…</code>.`
        : `<strong>Integrity Failed ✕</strong> ${esc(rep.errors.map((e) => e.reason).join('; '))}`,
      rep.ok ? 'ok' : 'err'
    );
  });

  $('#btn-tamper-sim').addEventListener('click', runPhishingTamperSim);

  // Export & Import Snapshot
  $('#btn-export').addEventListener('click', async () => {
    const snap = await idx.exportSnapshot();
    const blob = new Blob([JSON.stringify(snap, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tapeindex-${idx.merkleRoot.slice(0, 10)}.tapeindex.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  $('#import-input').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const snap = JSON.parse(await file.text());
      const res = await idx.importSnapshot(snap);
      populateFilters();
      updateHeader();
      renderResults();
      showAlert(
        `<strong>Curator Snapshot Verified &amp; Merged ✓</strong> Accepted ${res.accepted} new signed op(s). SHA-256: <code>${esc(res.verifiedSnapshotHash.slice(0, 20))}…</code>`,
        'ok'
      );
    } catch (err) {
      showAlert(`<strong>Snapshot Rejected ✕</strong> ${esc(err.message)}`, 'err');
    }
    e.target.value = '';
  });
}

boot();
