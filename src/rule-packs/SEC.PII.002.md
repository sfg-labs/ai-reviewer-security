# SEC.PII.002 — PII written to logs

| Field | Value |
|---|---|
| Severity | MEDIUM |
| Confidence baseline | 0.75 |
| Analyzer | semgrep (logger-call pattern) |

## Description

A `console.log` / `logger.*` call references a field whose name suggests PII
or credential material: `aadhaar`, `pan`, `cin`, `otp`, `password`, `ssn`,
`dob`, `email`, `phone`.

Logs are typically shipped to a third-party SIEM and retained for 30-90 days —
once PII lands there, every retention guarantee in your privacy policy is moot.

## Bad

```ts
logger.info('user login', { email: user.email, otp: input.otp });
console.log('verifying', user);   // whole user object often contains PII
```

## Good

```ts
logger.info('user login', {
  userId: user.id,                 // synthetic id is fine
  emailHash: sha256(user.email),   // hash if you must correlate
  // never log raw OTP / password
});
```

## Remediation

- Add a log-redaction middleware (`pino-redaction`, `winston` `format.redact`).
- Maintain an org-wide deny-list of PII field names. Bake into a lint rule (`no-pii-in-logs`).
- For incident debugging, log a stable `userId`, not the email/phone itself.

## References

- [OWASP Cheat Sheet: Logging — Sensitive Data Exposure](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude)
- DPDP Act 2023 §6 (purpose limitation)
