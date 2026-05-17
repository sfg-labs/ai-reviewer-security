import { ChangedFile, Finding } from '../types';
import { ANALYZER_VERSIONS, RULE_PACK_VERSION, citationUrl } from '../version';
import { SECRET_PATTERNS, isSuppressed } from './patterns';

/**
 * Pattern-based secret scan. Mirrors the gitleaks default ruleset for the
 * high-confidence patterns (AWS keys, PEM blocks, provider tokens) so we
 * always catch the obvious ones even when the gitleaks CLI is absent.
 */
export function runGitleaks(files: ChangedFile[]): Finding[] {
  const findings: Finding[] = [];
  for (const file of files) {
    for (const [lineNo, content] of file.addedLines) {
      for (const rule of SECRET_PATTERNS) {
        /* istanbul ignore next — SECRET_PATTERNS currently has no exclude clause */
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
          analyzer: 'gitleaks',
          rule_pack_version: RULE_PACK_VERSION,
          analyzer_versions: { gitleaks: ANALYZER_VERSIONS.gitleaks },
        });
      }
    }
  }
  return findings;
}
