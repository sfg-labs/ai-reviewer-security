/**
 * Pure-regex pattern matchers used by the in-process analyzer fallbacks.
 *
 * These deliberately mirror the high-confidence subset of upstream
 * semgrep / gitleaks rules so that we always emit *some* finding even when
 * the external CLI tool isn't on the runner — and so tests are deterministic.
 */

import { Severity } from '../types';

export interface PatternRule {
  rule_id: string;
  severity: Severity;
  confidence: number;
  pattern: RegExp;
  explanation: string;
  remediation: string;
  /**
   * Optional negative pattern — if the line matches it, the rule is skipped.
   * Use for obvious safelists (tests, fixtures, doc examples).
   */
  exclude?: RegExp;
  /** File-extension allow-list. If unset, the rule applies to all files. */
  fileExt?: string[];
}

export const SECRET_PATTERNS: PatternRule[] = [
  {
    rule_id: 'SEC.SECRET.001',
    severity: 'CRITICAL',
    confidence: 0.95,
    // AWS access key id
    pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
    explanation: 'AWS access key id detected in source.',
    remediation: 'Move the credential to a secret manager (GitHub Actions secret, Vault, AWS Secrets Manager) and rotate the leaked key immediately.',
  },
  {
    rule_id: 'SEC.SECRET.001',
    severity: 'CRITICAL',
    confidence: 0.92,
    pattern: /-----BEGIN ((RSA|EC|OPENSSH|DSA|PGP) )?PRIVATE KEY-----/,
    explanation: 'Private key material committed to the repository.',
    remediation: 'Remove the key, rotate it at the issuer, and store the replacement in a secret manager.',
  },
  {
    rule_id: 'SEC.SECRET.001',
    severity: 'HIGH',
    confidence: 0.88,
    // Generic provider tokens (Anthropic, OpenAI, GitHub, Slack)
    pattern: /\b(sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|ghp_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/,
    explanation: 'Provider API token (Anthropic / OpenAI / GitHub / Slack) detected in source.',
    remediation: 'Revoke the token at the provider, then load the replacement via process.env from a secret store.',
  },
];

export const SEMGREP_PATTERNS: PatternRule[] = [
  {
    rule_id: 'SEC.SQL.001',
    severity: 'HIGH',
    confidence: 0.9,
    // String-concatenated SQL: a query call whose argument contains a SQL
    // keyword AND a string-concat token (' + or " +)
    pattern: /(?:query|execute|raw)\s*\([^)]*(?:SELECT|INSERT|UPDATE|DELETE)[^)]*['"]\s*\+/i,
    explanation: 'SQL query built via string concatenation with untrusted input — classic injection vector.',
    remediation: 'Use parameterised queries (e.g. `$1`, `?`, or your ORM\'s prepared-statement helper). Never concatenate user input into SQL.',
    fileExt: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
  },
  {
    rule_id: 'SEC.SQL.001',
    severity: 'HIGH',
    confidence: 0.88,
    // Template literal SQL with interpolation
    pattern: /(?:query|execute|raw)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{[^}]+\}[^`]*`/i,
    explanation: 'SQL built via template-literal interpolation — user input flows directly into the query string.',
    remediation: 'Switch to parameterised queries. With Prisma use `prisma.$queryRaw\\`SELECT … WHERE id = ${Prisma.sql\\`${id}\\`}\\``, or pass a `{ where }` object.',
    fileExt: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
  },
  {
    rule_id: 'SEC.SQL.002',
    severity: 'HIGH',
    confidence: 0.9,
    // Prisma raw query with template literal interpolation
    pattern: /(?:prisma|db)\s*\.\s*\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/,
    explanation: 'Prisma `$queryRawUnsafe` / `$executeRawUnsafe` bypasses parameter binding.',
    remediation: 'Use the tagged-template `prisma.$queryRaw\\`…\\`` form so values are bound as parameters.',
    fileExt: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
  },
  {
    rule_id: 'SEC.PII.001',
    severity: 'HIGH',
    confidence: 0.9,
    // Aadhaar 12-digit, PAN AAAAA9999A, CIN format
    pattern: /\b(?:[2-9][0-9]{3}\s?[0-9]{4}\s?[0-9]{4}|[A-Z]{5}[0-9]{4}[A-Z]|[LUu][0-9]{5}[A-Z]{2}[0-9]{4}[A-Z]{3}[0-9]{6})\b/,
    explanation: 'Looks like a real Aadhaar / PAN / CIN value committed to the repo.',
    remediation: 'Replace with a synthetic value from `nma-india-shared/synthetic-pii`. Rotate / inform DPO if the value is real.',
    exclude: /XXXX|0{4}|synthetic|fixture|example|test/i,
  },
  {
    rule_id: 'SEC.PII.002',
    severity: 'MEDIUM',
    confidence: 0.75,
    // PII-named fields being logged
    pattern: /\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|warn|error|debug))\s*\([^)]*\b(?:aadhaar|pan|cin|otp|password|ssn|dob|email|phone)\b/i,
    explanation: 'PII / credential-style field being written to a log sink — DPDP & PCI both prohibit this.',
    remediation: 'Redact the field before logging (e.g. `mask(user.aadhaar)`), or drop it entirely. Add to your log-redaction allowlist.',
    fileExt: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
  },
  {
    rule_id: 'SEC.CRYPTO.001',
    severity: 'HIGH',
    confidence: 0.92,
    pattern: /\bcrypto\.createHash\s*\(\s*['"`](?:md5|sha1|des|rc4)['"`]\s*\)/i,
    explanation: 'Broken cryptographic hash (MD5 / SHA1) or cipher (DES / RC4) in use.',
    remediation: 'Use SHA-256 or stronger for hashing; AES-256-GCM (or libsodium) for encryption.',
    fileExt: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
  },
  {
    rule_id: 'SEC.CRYPTO.002',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /\bMath\.random\s*\(\s*\)/,
    explanation: 'Math.random is not cryptographically secure — unsafe for tokens, ids, OTPs.',
    remediation: 'Use `crypto.randomBytes(32).toString("hex")` or `crypto.randomUUID()` from the node:crypto module.',
    fileExt: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    exclude: /\/\/\s*not security|jitter|backoff/i,
  },
  {
    rule_id: 'SEC.HTTP.001',
    severity: 'HIGH',
    confidence: 0.95,
    pattern: /\b(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|insecure\s*:\s*true|verify\s*=\s*False)\b/,
    explanation: 'TLS certificate validation disabled — enables trivial man-in-the-middle.',
    remediation: 'Remove the flag. If you genuinely need to trust a self-signed cert, pin it via `ca: [fs.readFileSync(…)]`.',
  },
  {
    rule_id: 'SEC.GIT.001',
    severity: 'MEDIUM',
    confidence: 0.92,
    pattern: /--no-verify\b/,
    explanation: '`--no-verify` skips git hooks (lint / tests / commit signature) — bypasses CI gates.',
    remediation: 'Remove the flag and fix the underlying hook failure. If a hook is genuinely broken, repair the hook itself.',
  },
  {
    rule_id: 'SEC.AUTH.001',
    severity: 'CRITICAL',
    confidence: 0.85,
    // jwt.verify replaced with jwt.decode on a protected route
    pattern: /\bjwt\.decode\s*\(/,
    explanation: '`jwt.decode` does NOT verify the signature — any attacker can forge a token.',
    remediation: 'Use `jwt.verify(token, secret, { algorithms: ["HS256"] })` and reject on error.',
    fileExt: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
  },
];

/** Inline self-suppression marker per spec: `// ai-review-ignore: RULE_ID — reason` */
export const SUPPRESS_RE = /\/\/\s*ai-review-ignore:\s*([A-Z0-9.]+)/;

export function isSuppressed(line: string, ruleId: string): boolean {
  const m = SUPPRESS_RE.exec(line);
  if (!m) return false;
  return m[1] === ruleId;
}
