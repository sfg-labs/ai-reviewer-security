# ai-reviewer-security

AI PR reviewer for **security** concerns — OWASP, SAST, secrets, PII, DPDP
compliance, RBAC, dependency CVEs. Drop-in GitHub Action used by every repo
in the `sfg-labs` polyrepo.

## Status

**v1 — shipping.** 13 rules covering the highest-impact security categories.
Re-runnable, deterministic on the static-analyzer layer, supplemented by
Claude reasoning for nuanced patterns (IDOR / RBAC gaps / subtle auth flaws).

## Quick install

```yaml
# .github/workflows/ai-review.yml
- uses: sfg-labs/ai-reviewer-security@main
  with:
    anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
    github-token:      ${{ secrets.GITHUB_TOKEN }}
```

Full install guide: [`docs/INSTALL.md`](./docs/INSTALL.md).

## What it catches

| # | Rule | Severity |
|---|---|---|
| 1 | [SEC.SECRET.001](./src/rule-packs/SEC.SECRET.001.md) — API key / private key / provider token in source | CRITICAL |
| 2 | [SEC.SQL.001](./src/rule-packs/SEC.SQL.001.md) — string-concatenated / templated SQL with user input | HIGH |
| 3 | [SEC.SQL.002](./src/rule-packs/SEC.SQL.002.md) — Prisma `$queryRawUnsafe` | HIGH |
| 4 | [SEC.PII.001](./src/rule-packs/SEC.PII.001.md) — raw Aadhaar / PAN / CIN in source | HIGH |
| 5 | [SEC.PII.002](./src/rule-packs/SEC.PII.002.md) — PII written to console / logger | MEDIUM |
| 6 | [SEC.RBAC.001](./src/rule-packs/SEC.RBAC.001.md) — DB query missing tenant scope | HIGH |
| 7 | [SEC.RBAC.002](./src/rule-packs/SEC.RBAC.002.md) — route bypasses tenancy middleware | HIGH |
| 8 | [SEC.AUTH.001](./src/rule-packs/SEC.AUTH.001.md) — JWT signature not verified | CRITICAL |
| 9 | [SEC.CRYPTO.001](./src/rule-packs/SEC.CRYPTO.001.md) — MD5 / SHA1 / DES / RC4 in use | HIGH |
| 10 | [SEC.CRYPTO.002](./src/rule-packs/SEC.CRYPTO.002.md) — `Math.random` for a security-sensitive value | HIGH |
| 11 | [SEC.HTTP.001](./src/rule-packs/SEC.HTTP.001.md) — TLS verification disabled | HIGH |
| 12 | [SEC.DEP.001](./src/rule-packs/SEC.DEP.001.md) — dependency with known CVE (npm audit) | inherits |
| 13 | [SEC.GIT.001](./src/rule-packs/SEC.GIT.001.md) — `--no-verify` used to bypass commit hooks | MEDIUM |

Full catalog: [`docs/RULES.md`](./docs/RULES.md).

## Architecture

```
PR opened/updated
        │
        ▼
  fetch changed files  (octokit)
        │
        ▼
  filter scannable     (skip lockfiles, dist/, binaries)
        │
        ▼
  token-budget guard   (skip + polite comment if > 50k tokens)
        │
        ▼
 ┌──────┴──────┐ ┌─────────┐ ┌─────────┐ ┌──────────┐
 │  semgrep    │ │gitleaks │ │   rbac  │ │npm audit │
 │ (patterns)  │ │(secrets)│ │ (heur.) │ │  (CVEs)  │
 └──────┬──────┘ └────┬────┘ └────┬────┘ └────┬─────┘
        └────────┬────┴─────┬────┴────────────┘
                 ▼          ▼
            existing findings
                 │
                 ▼
        Claude reasoner (sonnet-4-6, escalates to opus-4-7 for ambiguous)
                 │
                 ▼
        aggregator: dedupe → applyConfig → sort → cap
                 │
                 ▼
        verdict policy (REQUEST_CHANGES on CRITICAL/HIGH; COMMENT otherwise)
                 │
                 ▼
        post inline comments + summary review
```

## Repo layout

```
action.yml                     ← GH Action manifest (Node20)
src/
  runner.ts                    ← entry — bundled to dist/index.js by ncc
  orchestrator.ts              ← top-level pipeline (test-target)
  config.ts                    ← parses .github/ai-review.yml
  diff.ts                      ← unified-diff parser + token estimator
  github/                      ← octokit wrappers (pr-diff, post-inline, post-summary)
  tools/                       ← static-analyzer wrappers (semgrep, gitleaks, npm-audit, rbac)
  claude/reasoner.ts           ← @anthropic-ai/sdk wrapper
  prompts/system.ts            ← Claude system prompt (rule catalog as context)
  rule-packs/SEC.*.md          ← one markdown per rule (canonical source)
  aggregator.ts                ← dedupe + verdict policy
  version.ts                   ← rule pack + analyzer version pins
tests/                         ← jest, ≥95% coverage, msw/nock-style mocks
dist/index.js                  ← bundled action (committed — that is how GH Actions work)
docs/RULES.md + docs/INSTALL.md
```

## Development

```bash
npm install
npm test                       # runs at ≥95% coverage
npm run build                  # ncc -> dist/index.js (commit the result)
```

After editing the rule catalog, bump `RULE_PACK_VERSION` in `src/version.ts`
and run `npm run build` so the action serves the new version.

## Hard rules

- **Cite every finding** — `rule_id` + `citation_url` to the rule's markdown
- **Reproducibility** — `rule_pack_version` + `analyzer_versions` in every comment
- **Self-suppression** — inline `// ai-review-ignore: <RULE_ID> — reason`
- **Token budget** — hard cap at 50k input tokens (polite skip)
- **No internet calls** other than GitHub API + Anthropic API
- **Verdict policy** — REQUEST_CHANGES on any CRITICAL/HIGH; COMMENT otherwise
- **Commit `dist/`** — GitHub Actions consume the bundled JS directly

## Polyrepo home

- Org: [`sfg-labs`](https://github.com/sfg-labs)
- Sibling reviewers: `sfg-labs/ai-reviewer-quality`, `sfg-labs/ai-reviewer-qa`
- Consumed by all 23 standardized service / web / infra repos

## Built by

[Faith & Gamble IT × Suwalka Motors JV](https://github.com/sfg-labs) — `sfg-labs`.
