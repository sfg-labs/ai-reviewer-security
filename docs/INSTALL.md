# Install — `ai-reviewer-security` in 3 steps

## 1. Add the Anthropic API key as a repo secret

In your target repo:

```
Settings → Secrets and variables → Actions → New repository secret
  Name:  ANTHROPIC_API_KEY
  Value: sk-ant-…
```

(`GITHUB_TOKEN` is auto-provisioned by GitHub Actions — you do not need to set it.)

## 2. Add the workflow

Create `.github/workflows/ai-review.yml` (or paste this block into your
existing workflow):

```yaml
name: ai-review
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
jobs:
  security:
    if: github.event.pull_request.draft == false
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: sfg-labs/ai-reviewer-security@main
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          github-token:      ${{ secrets.GITHUB_TOKEN }}
```

> Tip: pin to a tagged release (`@v1`) once you've validated it on a couple of PRs.

## 3. (Optional) Tune via `.github/ai-review.yml`

```yaml
# .github/ai-review.yml — applies to *all* three reviewers if they look here.
security:
  enabled_rules: all              # or a list of rule ids: ['SEC.SQL.001', 'SEC.PII.001']
  disabled_rules: []              # rules to skip even when enabled_rules == "all"
  severity_floor: LOW             # CRITICAL | HIGH | MEDIUM | LOW
  max_findings: 50                # cap inline comments per PR
```

Defaults: every rule enabled, no rules disabled, floor `LOW`, cap 50.

## What the reviewer does on each PR

1. Fetches the PR's changed files via the GitHub API.
2. Skips lockfiles, binaries, dist/ paths.
3. Runs the static analyzer wrappers (semgrep-equivalent patterns,
   gitleaks-equivalent secret patterns, npm-audit if package.json changed).
4. Sends the diff chunks to Claude (`claude-sonnet-4-6`) for nuanced review —
   IDOR / RBAC gaps, auth-bypass logic, PII leak chains — instructed to only
   emit findings against catalog rule ids.
5. Aggregates: dedupes, applies your config, sorts by severity, caps the count.
6. Posts inline comments per finding + a summary review.
   - Verdict `REQUEST_CHANGES` if any surviving finding is `CRITICAL`/`HIGH`.
   - Verdict `COMMENT` otherwise (always posts a summary, even if zero findings).
   - Verdict `SKIPPED` with a polite explanation if the diff exceeds 50k tokens.

## Suppressing a false positive

```ts
const id = Math.random(); // ai-review-ignore: SEC.CRYPTO.002 — jitter, not security
```

## Cost

Roughly **\$0.02 — \$0.10 per PR** depending on diff size (Claude Sonnet 4.6
priced at \$3 / 1M input tokens, \$15 / 1M output, capped to a 50k input
budget per PR).

## Troubleshooting

- **"No pull_request in context — skipping AI review"** → make sure your workflow
  runs on `pull_request`, not `push`.
- **No comments posted, no errors** → check that the `permissions:` block in
  the workflow grants `pull-requests: write` (the default token can only
  read PRs).
- **"PR is N tokens (limit 50000)"** → either split the PR or raise the cap
  via `with: { max-tokens: '100000' }` on the action step.
