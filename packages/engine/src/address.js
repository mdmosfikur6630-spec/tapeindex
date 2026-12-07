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
