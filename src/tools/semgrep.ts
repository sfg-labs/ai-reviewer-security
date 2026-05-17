import * as path from 'path';
import { ChangedFile, Finding } from '../types';
import { ANALYZER_VERSIONS, RULE_PACK_VERSION, citationUrl } from '../version';
import { SEMGREP_PATTERNS, isSuppressed } from './patterns';

/**
 * Pattern-based scan over the added lines of changed files. Mirrors the
 * high-confidence semgrep `p/owasp-top-ten` + `p/security-audit` packs so we
 * still emit findings on runners without semgrep installed.
 */
export function runSemgrep(files: ChangedFile[]): Finding[] {
  const findings: Finding[] = [];
  for (const file of files) {
    const ext = path.extname(file.filename).toLowerCase();
    for (const [lineNo, content] of file.addedLines) {
      for (const rule of SEMGREP_PATTERNS) {
        if (rule.fileExt && !rule.fileExt.includes(ext)) continue;
        if (rule.exclude && rule.exclude.test(content)) continue;
        if (isSuppressed(content, rule.rule_id)) continue;
        if (!rule.pattern.test(content)) continue;
        findings.push({
          rule_id: rule.rule_id,
          severity: rule.severity,
          confidence: rule.confidence,
          file: file.filename,
          line: lineNo,
          explanation: rule.explanation,
          remediation: rule.remediation,
          citation_url: citationUrl(rule.rule_id),
          analyzer: 'semgrep',
          rule_pack_version: RULE_PACK_VERSION,
          analyzer_versions: { semgrep: ANALYZER_VERSIONS.semgrep },
        });
      }
    }
  }
  return findings;
}
