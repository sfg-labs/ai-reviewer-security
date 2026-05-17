import { ChangedFile, Finding, Severity } from '../types';
import { ANALYZER_VERSIONS, RULE_PACK_VERSION, citationUrl } from '../version';

interface NpmAuditAdvisory {
  name: string;
  severity: string;
  via?: Array<string | { title?: string; url?: string }>;
  fixAvailable?: boolean | { name: string; version: string };
}

interface NpmAuditReport {
  vulnerabilities?: Record<string, NpmAuditAdvisory>;
}

const SEVERITY_MAP: Record<string, Severity> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  moderate: 'MEDIUM',
  low: 'LOW',
  info: 'LOW',
};

/**
 * Parse the JSON output of `npm audit --json` into our Finding shape, but
 * only emit findings if the PR actually touches a manifest file (package.json
 * or package-lock.json) — otherwise CVEs aren't *this PR's* responsibility.
 */
export function runNpmAudit(
  files: ChangedFile[],
  report: NpmAuditReport | null,
): Finding[] {
  if (!report || !report.vulnerabilities) return [];

  const manifestTouched = files.find(
    (f) => f.filename === 'package.json' || f.filename.endsWith('/package.json'),
  );
  if (!manifestTouched) return [];

  const findings: Finding[] = [];
  for (const [pkg, vuln] of Object.entries(report.vulnerabilities)) {
    const sev = SEVERITY_MAP[vuln.severity?.toLowerCase()] ?? 'MEDIUM';
    const titles: string[] = [];
    if (Array.isArray(vuln.via)) {
      for (const v of vuln.via) {
        if (typeof v === 'object' && v.title) titles.push(v.title);
      }
    }
    const explanation =
      titles.length > 0
        ? `Dependency \`${pkg}\` has a known CVE: ${titles[0]}.`
        : `Dependency \`${pkg}\` has a known ${vuln.severity} vulnerability.`;

    const remediation =
      vuln.fixAvailable === true || (typeof vuln.fixAvailable === 'object' && vuln.fixAvailable !== null)
        ? `Run \`npm audit fix\` to upgrade \`${pkg}\` to a patched version.`
        : `No automatic fix yet — pin to a patched version when published, or replace \`${pkg}\`.`;

    findings.push({
      rule_id: 'SEC.DEP.001',
      severity: sev,
      confidence: 0.98,
      file: manifestTouched.filename,
      line: locatePackageLine(manifestTouched, pkg),
      explanation,
      remediation,
      citation_url: citationUrl('SEC.DEP.001'),
      analyzer: 'npm-audit',
      rule_pack_version: RULE_PACK_VERSION,
      analyzer_versions: { 'npm-audit': ANALYZER_VERSIONS['npm-audit'] },
    });
  }
  return findings;
}

function locatePackageLine(manifest: ChangedFile, pkg: string): number {
  for (const [lineNo, content] of manifest.addedLines) {
    if (content.includes(`"${pkg}"`)) return lineNo;
  }
  // fall back to the first added line (or 1 if patch is empty)
  for (const lineNo of manifest.addedLines.keys()) return lineNo;
  return 1;
}
