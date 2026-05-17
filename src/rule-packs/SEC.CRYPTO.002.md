# SEC.CRYPTO.002 — Math.random for a security-sensitive value

| Field | Value |
|---|---|
| Severity | HIGH |
| Confidence baseline | 0.85 |
| Analyzer | semgrep |
| Suppress | `// ai-review-ignore: SEC.CRYPTO.002 — jitter only` or include the word `jitter` / `backoff` / `not security` in the line |

## Description

`Math.random()` is a PRNG seeded from a low-entropy source — it is NOT
cryptographically secure. Using it for tokens, session ids, password reset
links, OTPs, or any other security-relevant value lets an attacker predict
future values.

## Bad

```ts
function makeResetToken(): string {
  return Math.random().toString(36).slice(2);  // guessable
}
```

## Good

```ts
import { randomBytes, randomUUID } from 'node:crypto';

function makeResetToken(): string {
  return randomBytes(32).toString('base64url');
}

// Or for an id:
const id = randomUUID();
```

## Acceptable uses

- Backoff jitter (`Math.random() * 1000`) — not security-relevant.
- Picking a random animation delay.

In those cases add a trailing comment, e.g. `Math.random() * 1000 // jitter`,
to silence the rule.

## References

- [MDN — Math.random()](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Math/random#description)
- [Node crypto.randomBytes](https://nodejs.org/api/crypto.html#cryptorandombytessize-callback)
