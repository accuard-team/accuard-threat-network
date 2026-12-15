import { english } from 'viem/accounts';

/*
 * Captured attack text can contain secrets: a leaked private key, an API key, a seed phrase
 * pasted as bait. Excerpts are redacted before they go into a shared record.
 */

const PATTERNS: [RegExp, string][] = [
  // 32-byte hex: private keys (and tx hashes; dropping those loses nothing important)
  [/\b(?:0x)?[0-9a-fA-F]{64}\b/g, '[redacted-hex32]'],
  // common API key shapes
  [/\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}\b/g, '[redacted-key]'],
  [/\b(?:ghp|gho|ghs|github_pat|xox[abpr])_[A-Za-z0-9_]{16,}\b/g, '[redacted-key]'],
  [/\bAKIA[0-9A-Z]{16}\b/g, '[redacted-key]'],
  // JWTs
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[redacted-jwt]'],
];

const BIP39 = new Set(english);

/** Replace every run of 12 or more BIP-39 English words in a row (a likely seed phrase). */
function redactSeedPhrases(text: string): string {
  const tokens = text.split(/(\s+)/); // keep separators at odd indexes
  const out: string[] = [];
  let run: string[] = [];
  const flush = () => {
    const words = run.filter((_, i) => i % 2 === 0).length;
    if (words >= 12) out.push('[redacted-phrase]');
    else out.push(...run);
    run = [];
  };
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    const isSpace = i % 2 === 1;
    if (isSpace) {
      if (run.length > 0) run.push(t);
      else out.push(t);
    } else if (BIP39.has(t.toLowerCase().replace(/[^a-z]/g, ''))) {
      run.push(t);
    } else {
      // trailing space captured in the run belongs outside it
      const trailing = run.length > 0 && run.length % 2 === 0 ? run.pop()! : '';
      flush();
      out.push(trailing, t);
    }
  }
  const trailing = run.length > 0 && run.length % 2 === 0 ? run.pop()! : '';
  flush();
  out.push(trailing);
  return out.join('');
}

/** Remove likely secrets and cut to `maxLength` characters (default 280). */
export function redactExcerpt(text: string, maxLength = 280): string {
  let out = text;
  for (const [re, replacement] of PATTERNS) out = out.replace(re, replacement);
  out = redactSeedPhrases(out);
  out = out.replace(/\s+/g, ' ').trim();
  return out.length > maxLength ? `${out.slice(0, maxLength - 1)}…` : out;
}
