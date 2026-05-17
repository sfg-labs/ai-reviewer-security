# SEC.SECRET.001 — Hardcoded credential

| Field | Value |
|---|---|
| Severity | CRITICAL |
| Confidence baseline | 0.92 |
| Analyzer | gitleaks (pattern-based) |
| Suppress | `// ai-review-ignore: SEC.SECRET.001 — <reason>` |

## Description

A long-form secret (AWS access key id, private-key PEM block, Anthropic / OpenAI / GitHub / Slack token) is committed to the repository in source, tests, or fixtures.

Even if the key is revoked, the leaked value persists forever in git history and any fork.

## Why it matters

- Credential theft is the #1 root cause of breaches in startups (Mandiant M-Trends 2025).
- DPDP §8(7) requires "reasonable security practices" — committing a secret violates this on its own.
- A leaked AWS key can incur five-figure compute bills within minutes of a public push.

## Bad

```ts
const client = new AWS.S3({
  accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
  secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
});
```

## Good

```ts
// Load from a secret store at process start; fail fast if missing.
const accessKeyId = required(process.env.AWS_ACCESS_KEY_ID);
const secretAccessKey = required(process.env.AWS_SECRET_ACCESS_KEY);
const client = new AWS.S3({ accessKeyId, secretAccessKey });
```

## Remediation

1. **Revoke the credential at the issuer** (AWS IAM / GitHub PAT settings / etc.).
2. Replace with `process.env.*` reads and load from GitHub Actions secrets, AWS Secrets Manager, or HashiCorp Vault.
3. Rewrite history with `git filter-repo` if the leaked value still poses risk.
4. Add the pattern to `.gitleaks.toml` or a pre-commit hook to block recurrence.

## References

- [OWASP A07:2021 — Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [Gitleaks default rules](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml)
