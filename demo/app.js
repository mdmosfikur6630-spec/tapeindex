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
    // ignore storage quota errors
  }
  return id;
}

function populateFilters() {
  const st = idx.stats();
  const catSel = $('#f-category');
  const prevCat = catSel.value;
  catSel.innerHTML =
    '<option value="all">All categories</option>' +
    st.categories.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
  if (st.categories.includes(prevCat)) catSel.value = prevCat;

  const chainSel = $('#f-chain');
  const prevChain = chainSel.value;
  chainSel.innerHTML =
    '<option value="all">All chains</option>' +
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
  const signed = trust.score > 0 ? `+${trust.score}` : String(trust.score);
  const map = {
    verified: ['trust-verified', `Verified ${signed}`],
    caution: ['trust-caution', `Caution ${signed}`],
    'high-risk': ['trust-high-risk', `High risk ${signed}`],
    community: ['trust-community', `Community ${signed}`],
    unrated: ['trust-unrated', 'Unrated'],
  };
  const [cls, label] = map[trust.tier] ?? map.unrated;
  return `<span class="trust-label ${cls}">${esc(label)}</span>`;
}

function renderResults() {
  const query = $('#search-input').value;
  const category = $('#f-category').value;
  const chain = $('#f-chain').value;
  const status = $('#f-status').value;
  const trustedOnly = $('#f-trusted').checked;

  const t0 = performance.now();
  const hits = idx.search(query, { category, chain, status, trustedOnly, limit: 60 });
  const ms = (performance.now() - t0).toFixed(1);
  $('#search-latency').textContent = query.trim()
    ? `${hits.length} in ${ms} ms`
    : `${hits.length} sites`;

  const grid = $('#results-grid');
  if (!hits.length) {
    grid.innerHTML = `<div class="callout" style="grid-column:1/-1">No sites match <code>${esc(query || 'these filters')}</code>. Clear the filters or submit a new site.</div>`;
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
            <span class="tag meta">${esc(site.chain)}</span>
            <span class="tag meta">${esc(site.category)}</span>
            ${(site.tags ?? []).slice(0, 4).map((t) => `<span class="tag">${esc(t)}</span>`).join('')}
          </div>
          <div class="card-foot">
            <span class="card-meta mono">${trust.uniqueCurators} curator${trust.uniqueCurators === 1 ? '' : 's'}</span>
            <div class="actions">
              <button type="button" class="btn" data-inspect="${esc(site._id)}">Inspect</button>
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
  $('#inspect-addr').textContent = `${detail.canonicalAddress || detail.address} (${detail.chain})`;

  const proof = idx.getSiteProof(siteId);
  const verified = await idx.verifyProof(proof, idx.merkleRoot);
  const statusEl = $('#inspect-proof-status');
  statusEl.className = `callout ${verified ? 'ok' : 'err'}`;
  statusEl.innerHTML = verified
    ? `Merkle proof verified. Leaf <code>${esc(proof.leafHash.slice(0, 16))}…</code> matches root <code>${esc(proof.root.slice(0, 16))}…</code> in ${proof.proof.length} steps.`
    : 'Merkle proof failed. Record does not match the current TapeDB root.';

  $('#inspect-proof-json').textContent = JSON.stringify(proof, null, 2);

  const attBox = $('#inspect-attestations');
  const atts = detail.trust.latestAttestations;
  attBox.innerHTML = atts.length
    ? atts
        .map(
          (a) => `
          <div class="att-item">
            <div class="att-head mono">
              <span>${esc(a.verdict)}</span>
              <span class="muted">${esc(a.authorId)}</span>
            </div>
            <div class="muted">${esc(a.note || 'No note')}</div>
          </div>`
        )
        .join('')
    : '<div class="muted small">No attestations match the current curator filter.</div>';

  $('#modal-inspect').classList.remove('hidden');
}

async function runPhishingTamperSim() {
  const snap = await idx.exportSnapshot();
  const forged = structuredClone(snap);
  const targetOp = forged.ops.find((o) => o.collection === 'sites');
  if (!targetOp) return;

  targetOp.data.address = 'https://evil-phishing-drain.example/';
  targetOp.data.gatewayUrl = 'https://evil-phishing-drain.example/';
  delete forged.snapshotHash;

  const verifier = await createTapeIndex({ name: idx.db.name, seed: false, localAdapter: new MemoryAdapter() });
  try {
    await verifier.importSnapshot(forged);
    showAlert('Tampered snapshot was not rejected.', 'err');
  } catch (err) {
    showAlert(
      `Tampered snapshot rejected before indexing. <span class="mono">${esc(err.message)}</span>`,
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

  window.addEventListener('keydown', (e) => {
    if (e.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') {
      e.preventDefault();
      $('#search-input').focus();
    } else if (e.key === 'Escape') {
      $('#modal-inspect').classList.add('hidden');
      $('#modal-submit').classList.add('hidden');
    }
  });

  $('#btn-close-inspect').addEventListener('click', () => $('#modal-inspect').classList.add('hidden'));
  $('#btn-open-submit').addEventListener('click', () => {
    $('#submit-err').classList.add('hidden');
    $('#modal-submit').classList.remove('hidden');
  });
  $('#btn-close-submit').addEventListener('click', () => $('#modal-submit').classList.add('hidden'));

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
      showAlert(`Attestation failed: ${esc(err.message)}`, 'err');
    }
  });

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
      showAlert(`Indexed <code>${esc(res.site.canonicalAddress)}</code>.`, 'ok');
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    }
  });

  $('#btn-verify-index').addEventListener('click', async () => {
    const rep = await idx.verifyIntegrity();
    $('#integrity-text').textContent = rep.ok ? `Verified (${rep.checkedOps} ops)` : 'Integrity failed';
    showAlert(
      rep.ok
        ? `Verified ${rep.checkedOps} signed operations against root <code>${esc(rep.merkleRoot.slice(0, 18))}…</code>.`
        : `Integrity check failed: ${esc(rep.errors.map((e) => e.reason).join('; '))}`,
      rep.ok ? 'ok' : 'err'
    );
  });

  $('#btn-tamper-sim').addEventListener('click', runPhishingTamperSim);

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
        `Merged ${res.accepted} signed operation${res.accepted === 1 ? '' : 's'}. Snapshot SHA-256: <code>${esc(res.verifiedSnapshotHash.slice(0, 18))}…</code>`,
        'ok'
      );
    } catch (err) {
      showAlert(`Snapshot rejected: ${esc(err.message)}`, 'err');
    }
    e.target.value = '';
  });
}

boot();
