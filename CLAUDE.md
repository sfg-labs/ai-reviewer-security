# ai-reviewer-security — CLAUDE.md

> Operating manual for any Claude Code session in this repo.

## Scope

`sfg-labs/ai-reviewer-security` is a **GitHub Action** that posts security
review comments on every PR in every repo across the `sfg-labs` polyrepo
(23 standardized repos consume this action via `uses: sfg-labs/ai-reviewer-security@main`).

It is a Node 20 action, bundled with `@vercel/ncc` to a single
`dist/index.js`. The bundled JS is committed (this is how GitHub Actions
consume Node actions — no `npm install` at runtime).

## Hard rules

1. **`dist/` is committed.** Don't add it to `.gitignore`. Re-run
   `npm run build` after every code change in `src/`.
2. **Coverage stays at ≥95%** on all four metrics (branches / functions /
   lines / statements). The threshold is enforced in `jest.config.js`.
3. **Every finding embeds `rule_pack_version` + `analyzer_versions`** so
   re-running on the same commit produces identical output.
4. **No new internet calls.** GitHub API + Anthropic API only. Static
   analyzers run on the runner from the diff content; the action does not
   shell out to `curl` or fetch from third-party services.
5. **Anthropic model defaults to `claude-sonnet-4-6`.** Escalation to
   `claude-opus-4-7` is reserved for ambiguous chunks (a static analyzer
   flagged the file but no rule id matched).
6. **Token budget hard-caps at 50k input.** Skip with a polite comment if
   exceeded — don't truncate diffs silently.
7. **Verdict policy for security:** `REQUEST_CHANGES` on any
   `CRITICAL`/`HIGH`, `COMMENT` otherwise. Never `APPROVE` automatically.
8. **One rule = one markdown.** `src/rule-packs/<RULE_ID>.md` is the
   canonical source for severity, examples, and citation. The action's
   citation URL points at the GitHub blob of that file on `main`.

## Adding a new rule

1. Create `src/rule-packs/SEC.<CATEGORY>.<NNN>.md` following the existing
   template (front-matter table + description + bad/good code + remediation
   + references).
2. Add the rule id to `VALID_RULE_IDS` in `src/claude/reasoner.ts`.
3. Add a pattern (if static-detectable) to `src/tools/patterns.ts` and the
   relevant analyzer wrapper.
4. Add a fixture in `tests/fixtures/diffs.ts` and a spec asserting the
   match (positive + negative case).
5. Mention the rule in `src/prompts/system.ts` (the catalog block).
6. Update `docs/RULES.md` and the table in `README.md`.
7. Bump `RULE_PACK_VERSION` in `src/version.ts`.
8. `npm test && npm run build && git commit`.

## Folder layout (high level)

```
action.yml                ← GH Action manifest
src/
  runner.ts               ← @actions/core entrypoint (bundled to dist/)
  orchestrator.ts         ← test-target: top-level pipeline
  config.ts               ← .github/ai-review.yml parser
  diff.ts                 ← unified-diff -> addedLines map
  github/                 ← octokit wrappers
  tools/                  ← static analyzer wrappers
  claude/reasoner.ts      ← @anthropic-ai/sdk wrapper
  prompts/system.ts       ← Claude system prompt + catalog
  rule-packs/             ← one markdown per rule
  aggregator.ts           ← dedupe + verdict policy
  version.ts              ← pinned versions
tests/                    ← jest specs + fixtures
dist/                     ← bundled output (committed)
docs/                     ← RULES.md + INSTALL.md
```

## Common commands

```bash
npm install                # bootstrap
npm test                   # all specs + coverage gate
npm test -- --watch        # TDD loop
npm run build              # ncc -> dist/index.js
npm run lint               # tsc --noEmit
```

## Inherited operating principles

Pulled from the parent `KOTA-PROJECT` operating principles:

- **No raw PII committed** — only synthetic fixtures.
- **No `--no-verify`** — fix the hook, don't bypass it.
- **All commits go through CI** — branch protection enforces it.
- **`@18-ashish-sharma` is the sole code owner** for `.github/`, `.claude/`,
  `action.yml`, `dist/`, and `src/rule-packs/` (anything that changes
  detection semantics).
