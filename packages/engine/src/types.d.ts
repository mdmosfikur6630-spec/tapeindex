export interface ParsedDeWebAddress {
  ok: boolean;
  reason?: string;
  kind?: 'circuit' | 'container' | 'https';
  chain?: string;
  circuit?: string;
  canonical?: string;
  gatewayUrl?: string | null;
  path?: string;
}

export type AttestationVerdict = 'verified' | 'warning' | 'risk';
export type TrustTier = 'verified' | 'community' | 'caution' | 'high-risk' | 'unrated';

export interface TrustSummary {
  score: number;
  tier: TrustTier;
  uniqueCurators: number;
  counts: { verified: number; warning: number; risk: number };
  latestAttestations: Array<{
    siteId: string;
    authorId: string;
    verdict: AttestationVerdict;
    note?: string;
    evidenceUrl?: string;
    ts: string;
  }>;
}

export interface SiteInput {
  id?: string;
  title: string;
  address: string;
  chain?: string;
  category?: string;
  status?: 'active' | 'warning' | 'risk' | 'offline';
  tags?: string[] | string;
  description?: string;
}

export interface SearchOptions {
  chain?: string;
  category?: string;
  status?: string;
  tier?: string;
  trustedOnly?: boolean;
  minTrust?: number | null;
  limit?: number;
}

export declare function parseDeWebAddress(raw: string): ParsedDeWebAddress;
export declare function formatGatewayUrl(circuitInput: string, path?: string): string | null;
export declare function tokenize(input: string): string[];
export declare function computeTrustSummary(
  attestations: Array<Record<string, unknown>>,
  options?: { trustedCurators?: string[] | null }
): TrustSummary;

export declare class BM25Index {
  readonly size: number;
  rebuild(records: Array<Record<string, unknown>>): void;
  search(query: string, options?: { limit?: number }): Array<{ id: string; score: number; matchedTerms: string[] }>;
}

export declare class TapeIndex {
  readonly authorId: string;
  readonly merkleRoot: string;
  readonly opCount: number;
  submitSite(input: SiteInput): Promise<{ siteId: string; op: unknown; merkleRoot: string; site: Record<string, unknown> }>;
  attest(siteId: string, input: { verdict: AttestationVerdict; note?: string; evidenceUrl?: string }): Promise<{ attestationId: string; op: unknown; merkleRoot: string; trust: TrustSummary }>;
  search(query?: string, options?: SearchOptions): Array<{ site: Record<string, unknown>; trust: TrustSummary; relevance: number; matchedTerms: string[] }>;
  getSite(siteId: string, options?: { trustedOnly?: boolean }): (Record<string, unknown> & { trust: TrustSummary }) | null;
  getTrust(siteId: string, options?: { trustedOnly?: boolean }): TrustSummary;
  getSiteProof(siteId: string): Record<string, unknown> | null;
  getAttestationProof(attestationId: string): Record<string, unknown> | null;
  verifyProof(proof: Record<string, unknown>, expectedRoot?: string): Promise<boolean>;
  verifyIntegrity(): Promise<{ ok: boolean; checkedOps: number; merkleRoot: string; errors: unknown[] }>;
  exportSnapshot(): Promise<Record<string, unknown>>;
  importSnapshot(snapshot: Record<string, unknown>, opts?: { strict?: boolean }): Promise<Record<string, unknown>>;
  mergeOps(ops: unknown[]): Promise<Record<string, unknown>>;
  addTrustedCurator(authorId: string): void;
  removeTrustedCurator(authorId: string): void;
  listTrustedCurators(): string[];
  stats(): { siteCount: number; attestationCount: number; riskCount: number; categories: string[]; chains: string[]; merkleRoot: string; opCount: number };
  seedEcosystem(): Promise<void>;
  destroy(): void;
}

export declare function createTapeIndex(options?: {
  name?: string;
  db?: unknown;
  identity?: unknown;
  localAdapter?: unknown;
  remoteAdapter?: unknown;
  trustedCurators?: string[];
  seed?: boolean;
}): Promise<TapeIndex>;
