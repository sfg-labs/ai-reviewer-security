# SEC.HTTP.001 — TLS certificate validation disabled

| Field | Value |
|---|---|
| Severity | HIGH |
| Confidence baseline | 0.95 |
| Analyzer | semgrep |

## Description

The code disables TLS certificate validation:

- `rejectUnauthorized: false` (Node.js `https` / `tls` / `https-agent`)
- `NODE_TLS_REJECT_UNAUTHORIZED=0` env var
- `insecure: true` (axios / fetch wrappers)
- `verify=False` (python requests, occasionally found in scripts)

Disabling TLS verification enables trivial man-in-the-middle attacks. An
attacker on the same wifi / corporate proxy can intercept and modify every
request.

## Bad

```ts
const agent = new https.Agent({ rejectUnauthorized: false });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
```

## Good

```ts
// If you trust a self-signed cert, pin its public key:
const agent = new https.Agent({
  ca: [fs.readFileSync('/etc/ssl/internal-ca.pem')],
});

// For dev against localhost, isolate with an env guard and never ship it:
if (process.env.NODE_ENV === 'development' && process.env.ALLOW_SELF_SIGNED === '1') {
  // ...
}
```

## Remediation

- Remove the bypass flag.
- If you must trust an internal CA, pin it via the `ca` option.
- For dev-only loopholes, gate them behind an `NODE_ENV !== 'production'`
  assertion that *crashes* at startup if violated.

## References

- [OWASP TLS Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [Node.js `tls` docs — rejectUnauthorized](https://nodejs.org/api/tls.html#tlsconnectoptions-callback)
