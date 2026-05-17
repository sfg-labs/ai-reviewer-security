# SEC.SQL.002 — Prisma raw query with unsafe interpolation

| Field | Value |
|---|---|
| Severity | HIGH |
| Confidence baseline | 0.90 |
| Analyzer | semgrep (custom Prisma pack) |

## Description

The code uses `prisma.$queryRawUnsafe()` or `prisma.$executeRawUnsafe()`.
The `Unsafe` suffix exists for a reason — these variants do NOT parameterise
their inputs; the value is concatenated straight into the SQL string.

## Bad

```ts
const id = req.params.id;
const rows = await prisma.$queryRawUnsafe(
  `SELECT * FROM "User" WHERE id = '${id}'`,
);
```

## Good

```ts
const id = req.params.id;
// Tagged-template form binds ${id} as a parameter.
const rows = await prisma.$queryRaw`
  SELECT * FROM "User" WHERE id = ${id}
`;

// Or use the typed model API:
const user = await prisma.user.findUnique({ where: { id } });
```

## Remediation

- Replace `$queryRawUnsafe` with the tagged-template `$queryRaw` form.
- If you absolutely need `$queryRawUnsafe` (rare — usually dynamic identifiers), validate inputs against an allow-list first and document the reason in a comment.

## References

- [Prisma docs: Raw database access — safety](https://www.prisma.io/docs/orm/prisma-client/queries/raw-database-access)
