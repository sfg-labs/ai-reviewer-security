## What changed
<!-- 1-3 lines on the intent of this PR -->

## Why
<!-- Why is this change needed? Link issue if any. -->

## How
<!-- Brief technical notes on the approach. -->

## Tests
- [ ] `npm test` passes locally at ≥95% coverage
- [ ] `npm run build` ran cleanly; `dist/index.js` is up to date and committed
- [ ] If a rule changed: updated the corresponding `src/rule-packs/<RULE_ID>.md`

## AI review
The 3 AI reviewers (security, quality, qa) will comment automatically.

## Checklist
- [ ] No raw PII committed (use synthetic fixtures only)
- [ ] No `--no-verify` / `--force` ops bypassing CI
- [ ] Updated relevant `CLAUDE.md` if the action contract changed
- [ ] Bumped `RULE_PACK_VERSION` if rule-pack semantics changed
