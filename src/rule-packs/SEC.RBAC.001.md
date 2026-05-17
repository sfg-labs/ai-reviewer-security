# SEC.RBAC.001 — DB query missing tenant scope

| Field | Value |
|---|---|
| Severity | HIGH |
| Confidence baseline | 0.70 |
| Analyzer | semgrep heuristic + Claude reasoning |

## Description

A multi-row query (`findMany`, `findFirst`, `findUnique`, `updateMany`,
`deleteMany`, etc.) was introduced without a `tenant_id` / `org_id` /
`companyId` clause.

In a multi-tenant SaaS, the *most common* path to cross-tenant data leakage
is forgetting the tenancy filter on a new endpoint — an IDOR (insecure direct
object reference) at scale.

## Bad

```ts
// Returns ALL invoices in the database, not just the caller's org's invoices.
const invoices = await prisma.invoice.findMany({
  where: { status: 'OPEN' },
});
```

## Good

```ts
const invoices = await prisma.invoice.findMany({
  where: {
    status: 'OPEN',
    tenantId: ctx.tenantId,   // scoped to the caller's tenant
  },
});

// Even better — enforce at the Prisma extension layer so it can't be forgotten:
//   prisma.$extends({ query: { $allModels: { $allOperations: scopeByTenant } } })
```

## Remediation

- Add the tenancy field to the `where` clause.
- Adopt a Prisma `$extends` or a row-level-security policy in PostgreSQL so the
  filter is automatic on every query.
- Add an integration test that calls the endpoint as Tenant A and asserts
  Tenant B's data is NOT returned.

## References

- [OWASP A01:2021 — Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [Postgres Row-Level Security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
