# SEC.AUTH.001 — JWT signature not verified

| Field | Value |
|---|---|
| Severity | CRITICAL |
| Confidence baseline | 0.85 |
| Analyzer | semgrep + Claude reasoning |

## Description

The code calls `jwt.decode()` (or equivalent) on a token from an untrusted
source. `decode` parses the JWT but does NOT verify its signature — any
attacker can mint a token with arbitrary claims.

This is a complete authentication bypass.

## Bad

```ts
const payload = jwt.decode(req.headers.authorization?.split(' ')[1]);
if (payload?.role === 'admin') {   // attacker-controlled — no signature check
  // grant admin access...
}
```

## Good

```ts
const token = req.headers.authorization?.split(' ')[1];
let payload: JwtPayload;
try {
  payload = jwt.verify(token!, JWT_SECRET, {
    algorithms: ['HS256'],   // pin the algorithm — never accept "none"
  }) as JwtPayload;
} catch {
  return res.status(401).end();
}
```

## Remediation

- Use `jwt.verify(token, secret, { algorithms: ['HS256'] })` and pin the
  expected algorithm explicitly (defeat the classic "alg: none" attack).
- Reject tokens with `audience`, `issuer`, or `expiry` mismatches.
- Centralise verification in middleware so route handlers can't forget.

## References

- [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [CVE-2015-2951 — `alg: none` bypass](https://nvd.nist.gov/vuln/detail/CVE-2015-2951)
