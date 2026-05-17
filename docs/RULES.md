# ai-reviewer-security — Rule catalog (v1)

Every finding emitted by this action cites one of these rule ids. The
authoritative source for each rule is its dedicated markdown file under
`src/rule-packs/`.

| Rule id | Default severity | Analyzer | Brief |
|---|---|---|---|
| [SEC.SECRET.001](../src/rule-packs/SEC.SECRET.001.md) | CRITICAL | gitleaks | API key / private key / provider token committed |
| [SEC.SQL.001](../src/rule-packs/SEC.SQL.001.md) | HIGH | semgrep + claude | String-concatenated / template-literal SQL with user input |
| [SEC.SQL.002](../src/rule-packs/SEC.SQL.002.md) | HIGH | semgrep | Prisma `$queryRawUnsafe` / `$executeRawUnsafe` |
| [SEC.PII.001](../src/rule-packs/SEC.PII.001.md) | HIGH | semgrep | Raw Aadhaar / PAN / CIN format in source |
| [SEC.PII.002](../src/rule-packs/SEC.PII.002.md) | MEDIUM | semgrep | PII / credential field passed to console.log / logger |
| [SEC.RBAC.001](../src/rule-packs/SEC.RBAC.001.md) | HIGH | semgrep + claude | DB query missing tenant / org scope |
| [SEC.RBAC.002](../src/rule-packs/SEC.RBAC.002.md) | HIGH | semgrep | Route handler bypasses tenancy / auth middleware |
| [SEC.AUTH.001](../src/rule-packs/SEC.AUTH.001.md) | CRITICAL | semgrep + claude | JWT signature not verified (`jwt.decode`) |
| [SEC.CRYPTO.001](../src/rule-packs/SEC.CRYPTO.001.md) | HIGH | semgrep | MD5 / SHA1 / DES / RC4 in use |
| [SEC.CRYPTO.002](../src/rule-packs/SEC.CRYPTO.002.md) | HIGH | semgrep | `Math.random` for a security-sensitive value |
| [SEC.HTTP.001](../src/rule-packs/SEC.HTTP.001.md) | HIGH | semgrep | TLS verification disabled |
| [SEC.DEP.001](../src/rule-packs/SEC.DEP.001.md) | inherits | npm audit | Dependency with known CVE |
| [SEC.GIT.001](../src/rule-packs/SEC.GIT.001.md) | MEDIUM | semgrep | `--no-verify` used to bypass commit hooks |

## Verdict policy

- **REQUEST_CHANGES** if any surviving finding has severity `CRITICAL` or `HIGH`
- **COMMENT** otherwise (including the all-clear case)
- **SKIPPED** with a polite explanation comment if the PR exceeds the token budget

This action never blocks merge by failing the job — it submits a GitHub
*review* (`REQUEST_CHANGES`), and branch protection enforces the block.

## Suppression

Add an inline comment on the flagged line:

```ts
const id = Math.random(); // ai-review-ignore: SEC.CRYPTO.002 — jitter only
```

The action records the suppression in the comment but does NOT post a finding.
Future versions will track suppression rate per rule for trending.

## Versioning

Every finding embeds the `rule_pack_version` (semver) and the analyzer
versions used. Re-running on the same commit with the same pack version
produces identical output (modulo Claude non-determinism, which is mitigated
by treating Claude as a *supplement* to static analyzers, not the primary
source).

Bump `RULE_PACK_VERSION` in `src/version.ts` whenever you change rule
semantics in a backwards-incompatible way.
