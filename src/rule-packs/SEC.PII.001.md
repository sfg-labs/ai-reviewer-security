# SEC.PII.001 — Real PII committed to source

| Field | Value |
|---|---|
| Severity | HIGH |
| Confidence baseline | 0.90 |
| Analyzer | semgrep (PII regex) |
| Suppress | `// ai-review-ignore: SEC.PII.001 — <reason>` (or include `synthetic` / `fixture` / `example` in the line) |

## Description

A value that matches the format of a real Indian identifier — Aadhaar (12 digits),
PAN (`AAAAA9999A`), or CIN (`L99999XX9999AAA999999`) — appears in source code,
fixtures, or test data.

DPDP Act 2023 §8(7) and §10 require strict minimisation of personal data; even
"sample" PII in a public repo is a breach trigger.

## Bad

```ts
const aadhaarSample = '2345 6789 0123';   // 12-digit Aadhaar format
const panSample     = 'ABCDE1234F';        // PAN format
```

## Good

```ts
// Use synthetic generators that produce format-valid but provably-fake values.
import { syntheticAadhaar, syntheticPAN } from 'nma-india-shared/synthetic-pii';
const aadhaarSample = syntheticAadhaar();  // e.g. '0000 1111 2222' — fails checksum
const panSample     = syntheticPAN();      // e.g. 'XXXXX0000X'
```

## Remediation

1. Replace every match with a synthetic value (use `nma-india-shared/synthetic-pii`).
2. If the value is real, report immediately to your DPO and rotate / notify the data principal per DPDP §8(6).
3. Rewrite git history if the value is sensitive (`git filter-repo --replace-text`).

## References

- [DPDP Act 2023](https://www.meity.gov.in/writereaddata/files/Digital%20Personal%20Data%20Protection%20Act%202023.pdf) §8(7), §10
- [OWASP A02:2021 — Cryptographic Failures (PII at rest)](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
