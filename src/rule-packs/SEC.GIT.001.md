# SEC.GIT.001 — `--no-verify` used to bypass commit hooks

| Field | Value |
|---|---|
| Severity | MEDIUM |
| Confidence baseline | 0.92 |
| Analyzer | semgrep |

## Description

The PR introduces a script, doc, or Makefile target that invokes git with
`--no-verify` — which skips pre-commit / pre-push hooks (lint, tests, signed
commits, secret scanning).

Bypassing hooks defeats the very CI gates you've put in place to catch the
other 12 rules on this list. It's almost always a smell.

## Bad

```sh
git commit --no-verify -m "wip"
git push --no-verify origin main
```

```Makefile
release:
\tgit tag v$(VERSION) && git push --no-verify --tags
```

## Good

```sh
git commit -m "wip"                 # let the hook run; fix it if it fails
git push origin main
```

If a hook is genuinely broken, **fix the hook**, don't bypass it.

## Remediation

- Remove `--no-verify` from the script.
- If the hook is too slow, profile it and either parallelise (e.g. `lint-staged`) or move heavy checks to CI.
- If the hook is wrong, fix the hook.
- For emergencies (incident response), an admin can bypass branch protection — but commits should still go through the hook locally.

## References

- [git-commit(1) — --no-verify](https://git-scm.com/docs/git-commit#Documentation/git-commit.txt---no-verify)
