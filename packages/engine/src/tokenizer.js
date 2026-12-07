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
