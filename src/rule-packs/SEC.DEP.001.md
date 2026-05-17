# SEC.DEP.001 — Dependency with known CVE

| Field | Value |
|---|---|
| Severity | inherits npm audit severity (CRITICAL / HIGH / MEDIUM / LOW) |
| Confidence baseline | 0.98 |
| Analyzer | `npm audit --json` |

## Description

The PR adds or upgrades a dependency that has a known vulnerability in the
GitHub Advisory Database (npm audit's source).

## Triggering condition

The rule only fires when **this PR touches `package.json` or `package-lock.json`** —
CVEs in dependencies that were already present (and not modified) are tracked
separately via Dependabot, not flagged here.

## Bad

```json
{
  "dependencies": {
    "lodash": "4.17.10"   // CVE-2019-10744 prototype pollution
  }
}
```

## Good

```json
{
  "dependencies": {
    "lodash": "^4.17.21"
  }
}
```

## Remediation

1. `npm audit fix` — auto-upgrades patched versions.
2. If no patch exists yet:
   - Pin to the closest patched alternative.
   - Replace the dependency (most CVE-ridden libs have well-maintained alternatives).
   - Document the exception and a tracking-date in `SECURITY.md`.

## References

- [GitHub Advisory Database](https://github.com/advisories)
- [npm audit docs](https://docs.npmjs.com/cli/v10/commands/npm-audit)
