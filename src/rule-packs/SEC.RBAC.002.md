# SEC.RBAC.002 — Route bypasses tenancy / auth middleware

| Field | Value |
|---|---|
| Severity | HIGH |
| Confidence baseline | 0.85 |
| Analyzer | semgrep (route-decl pattern) |

## Description

A route declaration includes an explicit auth-bypass flag (`skipAuth: true`,
`public: true`, `requireAuth: false`) or sits outside the protected router
group. These flags are sometimes added "just for testing" and forgotten.

## Bad

```ts
router.get('/admin/users', { skipAuth: true }, listAllUsers);
app.post('/internal/migrate', { public: true }, runMigration);
```

## Good

```ts
// Default to authenticated; opt OUT only with a code-owner-approved comment.
router.get(
  '/admin/users',
  requireAuth({ role: 'admin' }),
  listAllUsers,
);

// Truly public endpoint? Use a dedicated router group with IP allow-list + rate-limit.
publicRouter.get('/health', getHealth);
```

## Remediation

- Remove the bypass flag and add the standard auth middleware.
- If the endpoint genuinely needs to be public (e.g. healthcheck, webhook), move
  it into a dedicated `publicRouter` and apply IP allow-list + per-IP rate-limit.
- Add a regression test that calls the endpoint without credentials and asserts 401.

## References

- [OWASP A01:2021 — Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
