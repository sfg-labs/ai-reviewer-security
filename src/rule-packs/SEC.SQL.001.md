# SEC.SQL.001 — String-concatenated SQL

| Field | Value |
|---|---|
| Severity | HIGH |
| Confidence baseline | 0.90 |
| Analyzer | semgrep (`p/owasp-top-ten`) + Claude confirm |
| Suppress | `// ai-review-ignore: SEC.SQL.001 — <reason>` |

## Description

A SQL query is built via string concatenation or template-literal interpolation with values that ultimately originate from a user request (path params, query params, request body, header).

This is classic SQL injection (OWASP A03:2021 — Injection).

## Bad

```ts
const rows = await db.query(
  'SELECT * FROM users WHERE email = "' + req.body.email + '"',
);

// Or template literal form:
const rows = await db.query(
  `SELECT * FROM users WHERE id = ${req.params.id}`,
);
```

## Good

```ts
const rows = await db.query(
  'SELECT * FROM users WHERE email = $1',
  [req.body.email],
);

// Prisma:
const rows = await prisma.$queryRaw`
  SELECT * FROM users WHERE id = ${Prisma.sql`${id}`}
`;

// Or just use the typed query builder:
const user = await prisma.user.findUnique({ where: { id } });
```

## Remediation

- Use parameterised queries (`$1` / `?` placeholders) or your ORM's safe builder.
- For dynamic table/column names (which can't be parameterised), maintain an explicit allow-list and reject anything else.

## References

- [OWASP A03:2021 — Injection](https://owasp.org/Top10/A03_2021-Injection/)
- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
