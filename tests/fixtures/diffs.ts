/**
 * Anonymized PR diff fixtures used across the test suite. Each is a single
 * unified-diff `patch` (as returned by the GitHub PR list-files API) plus
 * the filename it belongs to.
 */
import { ChangedFile } from '../../src/types';
import { toChangedFile } from '../../src/diff';

function f(filename: string, patch: string, status: ChangedFile['status'] = 'modified'): ChangedFile {
  return toChangedFile({ filename, patch, status, additions: 1, deletions: 0 });
}

/** SQL injection via string-concat. */
export const sqlConcatFixture: ChangedFile = f(
  'src/db/users.ts',
  `@@ -10,3 +10,5 @@
 export async function findByEmail(req) {
+  const email = req.body.email;
+  return db.query('SELECT * FROM users WHERE email = "' + email + '"');
 }
`,
);

/** SQL injection via template literal. */
export const sqlTemplateFixture: ChangedFile = f(
  'src/db/orders.ts',
  `@@ -1,2 +1,4 @@
+export async function getOrder(id) {
+  return db.query(\`SELECT * FROM orders WHERE id = \${id}\`);
+}
`,
);

/** Prisma unsafe raw. */
export const prismaUnsafeFixture: ChangedFile = f(
  'src/db/prisma-raw.ts',
  `@@ -1,1 +1,3 @@
+export async function rawLookup(id) {
+  return prisma.$queryRawUnsafe(\`SELECT * FROM "User" WHERE id = '\${id}'\`);
+}
`,
);

/** AWS access key id leak. */
export const awsKeyFixture: ChangedFile = f(
  'src/config/secrets.ts',
  `@@ -1,1 +1,2 @@
+const accessKey = 'AKIAIOSFODNN7EXAMPLE';
+const secret = '-----BEGIN RSA PRIVATE KEY-----';
`,
);

/** Anthropic / OpenAI token leak. */
export const tokenLeakFixture: ChangedFile = f(
  'src/clients/llm.ts',
  `@@ -1,1 +1,2 @@
+const anthropicKey = 'sk-ant-api03-AAAAAAAAAAAAAAAAAAAA';
+const ghToken = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij';
`,
);

/** PII regex match. */
export const piiFixture: ChangedFile = f(
  'src/fixtures/users.ts',
  `@@ -1,1 +1,3 @@
+export const sampleAadhaar = '2345 6789 0123';
+export const samplePAN = 'ABCDE1234F';
+export const fixtureAadhaar = '2345 6789 9999'; // synthetic fixture
`,
);

/** PII in logger call. */
export const piiInLogFixture: ChangedFile = f(
  'src/auth/login.ts',
  `@@ -1,1 +1,2 @@
+  logger.info('login', { email: user.email, otp: input.otp });
+  console.log('details', user.aadhaar);
`,
);

/** Broken crypto. */
export const cryptoFixture: ChangedFile = f(
  'src/util/hash.ts',
  `@@ -1,1 +1,3 @@
+  const h = crypto.createHash('md5').update(s).digest('hex');
+  const id = Math.random().toString(36);
+  const id2 = Math.random() * 1000; // jitter only
`,
);

/** TLS disabled. */
export const tlsDisabledFixture: ChangedFile = f(
  'src/http/agent.ts',
  `@@ -1,1 +1,2 @@
+const agent = new https.Agent({ rejectUnauthorized: false });
+process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
`,
);

/** JWT decode (auth bypass). */
export const jwtDecodeFixture: ChangedFile = f(
  'src/auth/verify.ts',
  `@@ -1,1 +1,2 @@
+  const payload = jwt.decode(token);
+  if (payload.role === 'admin') return next();
`,
);

/** RBAC: query without tenant filter + bypassed route. */
export const rbacFixture: ChangedFile = f(
  'src/api/invoices.ts',
  `@@ -1,1 +1,3 @@
+  const all = await prisma.invoice.findMany({ where: { status: 'OPEN' } });
+  router.get('/internal/admin', { skipAuth: true }, listAll);
+  const scoped = await prisma.invoice.findMany({ where: { tenantId: ctx.tenantId } });
`,
);

/** --no-verify bypass. */
export const noVerifyFixture: ChangedFile = f(
  'scripts/release.sh',
  `@@ -1,1 +1,2 @@
+git commit --no-verify -m "skip hooks"
+git push --no-verify origin main
`,
);

/** package.json with a vulnerable dep. */
export const packageJsonFixture: ChangedFile = f(
  'package.json',
  `@@ -1,3 +1,5 @@
   "dependencies": {
+    "lodash": "4.17.10",
+    "moment": "2.29.0"
   }
`,
);

/** Suppressed line via ai-review-ignore comment. */
export const suppressedFixture: ChangedFile = f(
  'src/util/insecure.ts',
  `@@ -1,1 +1,2 @@
+  const id = Math.random(); // ai-review-ignore: SEC.CRYPTO.002 — jitter
+  const h = crypto.createHash('md5').update(s).digest(); // ai-review-ignore: SEC.CRYPTO.001 — legacy compat
`,
);

/** Removed file (should be skipped entirely). */
export const removedFile: ChangedFile = f(
  'old/dead.ts',
  '',
  'removed',
);

/** Lockfile (should be filtered out by shouldScan). */
export const lockfileFixture: ChangedFile = f(
  'package-lock.json',
  `@@ -1,1 +1,2 @@
+const accessKey = 'AKIAIOSFODNN7EXAMPLE';
`,
);

/** A clean PR — no findings expected. */
export const cleanFixture: ChangedFile = f(
  'src/util/safe.ts',
  `@@ -1,1 +1,3 @@
+export function add(a: number, b: number): number {
+  return a + b;
+}
`,
);

export const ALL_FIXTURES: ChangedFile[] = [
  sqlConcatFixture,
  sqlTemplateFixture,
  prismaUnsafeFixture,
  awsKeyFixture,
  tokenLeakFixture,
  piiFixture,
  piiInLogFixture,
  cryptoFixture,
  tlsDisabledFixture,
  jwtDecodeFixture,
  rbacFixture,
  noVerifyFixture,
  packageJsonFixture,
  suppressedFixture,
  cleanFixture,
];
