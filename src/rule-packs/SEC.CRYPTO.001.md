# SEC.CRYPTO.001 — Broken hash / cipher

| Field | Value |
|---|---|
| Severity | HIGH |
| Confidence baseline | 0.92 |
| Analyzer | semgrep |

## Description

The code instantiates a broken cryptographic primitive: MD5 / SHA1 for hashing,
or DES / RC4 for encryption.

- **MD5 / SHA1** — collision attacks are practical; never use for integrity, signatures, or password hashing.
- **DES / RC4** — broken ciphers, do not use.

## Bad

```ts
const fingerprint = crypto.createHash('md5').update(data).digest('hex');
const cipher = crypto.createCipheriv('des-ecb', key, null);
```

## Good

```ts
const fingerprint = crypto.createHash('sha256').update(data).digest('hex');

// For passwords use a KDF, not a raw hash:
import { hash, verify } from '@node-rs/argon2';
const stored = await hash(password);

// Authenticated symmetric encryption:
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
```

## Remediation

- Replace MD5 / SHA1 with SHA-256 (or BLAKE3 for performance).
- Replace DES / RC4 with AES-256-GCM or use libsodium / `@noble/ciphers`.
- For passwords, use Argon2id or bcrypt — never a raw hash.

## References

- [OWASP A02:2021 — Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
- [NIST SP 800-131A — Disallowed Algorithms](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)
