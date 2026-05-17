import * as path from 'path';
import { ChangedFile, Finding } from '../types';
import { ANALYZER_VERSIONS, RULE_PACK_VERSION, citationUrl } from '../version';
import { isSuppressed } from './patterns';

/**
 * Lightweight RBAC heuristics implemented as regex patterns. Labelled under
 * the `semgrep` analyzer slot since they are SAST-style rules in spirit.
 *
 * SEC.RBAC.001 — DB query missing `tenant_id` / `org_id` filter
 * SEC.RBAC.002 — route handler appears to bypass tenancy middleware
 */

const QUERY_CALL_RE =
  /\b(?:prisma|db|knex|sequelize)\s*\.\s*\w+\s*\.\s*(?:findMany|findFirst|findUnique|update|delete|deleteMany|updateMany)\s*\(/;
const TENANT_HINT_RE = /\b(tenant_?id|org_?id|orgId|tenantId|companyId|company_?id)\b/i;
const ROUTE_DECL_RE =
  /\b(?:router|app)\.(?:get|post|put|patch|delete)\s*\(\s*['"`][^'"`]+['"`]/;
const BYPASS_HINT_RE = /\b(?:skipAuth|noAuth|public\s*:\s*true|requireAuth\s*:\s*false)\b/i;

export function runRbac(files: ChangedFile[]): Finding[] {
  const findings: Finding[] = [];
  for (const file of files) {
    const ext = path.extname(file.filename).toLowerCase();
    if (!['.ts', '.tsx', '.js', '.jsx', '.mjs'].includes(ext)) continue;

    for (const [lineNo, content] of file.addedLines) {
      if (QUERY_CALL_RE.test(content) && !TENANT_HINT_RE.test(content)) {
        if (!isSuppressed(content, 'SEC.RBAC.001')) {
          findings.push({
            rule_id: 'SEC.RBAC.001',
            severity: 'HIGH',
            confidence: 0.7,
            file: file.filename,
            line: lineNo,
            explanation:
              'Multi-row DB query without a tenant_id / org_id filter — risks cross-tenant data leakage.',
            remediation:
              'Add `where: { tenantId: ctx.tenantId, … }` (or your equivalent scoping field) to the query.',
            citation_url: citationUrl('SEC.RBAC.001'),
            analyzer: 'semgrep',
            rule_pack_version: RULE_PACK_VERSION,
            analyzer_versions: { semgrep: ANALYZER_VERSIONS.semgrep },
          });
        }
      }

      if (ROUTE_DECL_RE.test(content) && BYPASS_HINT_RE.test(content)) {
        if (!isSuppressed(content, 'SEC.RBAC.002')) {
          findings.push({
            rule_id: 'SEC.RBAC.002',
            severity: 'HIGH',
            confidence: 0.85,
            file: file.filename,
            line: lineNo,
            explanation:
              'Route handler declares an auth-bypass flag (skipAuth / public:true / requireAuth:false).',
            remediation:
              'Remove the bypass and route the handler through the standard tenancy middleware. If it is genuinely public, gate by IP allow-list or rate limit instead.',
            citation_url: citationUrl('SEC.RBAC.002'),
            analyzer: 'semgrep',
            rule_pack_version: RULE_PACK_VERSION,
            analyzer_versions: { semgrep: ANALYZER_VERSIONS.semgrep },
          });
        }
      }
    }
  }
  return findings;
}
