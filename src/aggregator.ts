import { Finding, ReviewerConfig, Verdict } from './types';
import { SEVERITY_RANK, isRuleEnabled, meetsSeverityFloor } from './config';

/**
 * Dedupe findings by (rule_id, file, line). When duplicates exist, keep the
 * one with the highest confidence (ties broken by analyzer order:
 * gitleaks > semgrep > npm-audit — secret leaks outrank SAST hits which
 * outrank dependency CVE matches when they collide on the same line).
 */
const ANALYZER_PRIORITY: Record<string, number> = {
  gitleaks: 3,
  semgrep: 2,
  'npm-audit': 1,
};

export function dedupe(findings: Finding[]): Finding[] {
  const map = new Map<string, Finding>();
  for (const f of findings) {
    const key = `${f.rule_id}|${f.file}|${f.line}`;
    const cur = map.get(key);
    if (!cur || preferred(f, cur)) {
      map.set(key, f);
    }
  }
  return [...map.values()];
}

function preferred(a: Finding, b: Finding): boolean {
  if (a.confidence !== b.confidence) return a.confidence > b.confidence;
  /* istanbul ignore next — defensive `?? 0` for analyzers outside our enum */
  const aPri = ANALYZER_PRIORITY[a.analyzer] ?? 0;
  /* istanbul ignore next */
  const bPri = ANALYZER_PRIORITY[b.analyzer] ?? 0;
  return aPri > bPri;
}

/**
 * Apply the user's config — drops disabled rules and severities below the floor.
 */
export function applyConfig(findings: Finding[], config: ReviewerConfig): Finding[] {
  return findings.filter(
    (f) =>
      isRuleEnabled(f.rule_id, config) &&
      meetsSeverityFloor(f.severity, config.severity_floor),
  );
}

/**
 * Sort by severity desc, then confidence desc, then file/line asc.
 */
export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    if (SEVERITY_RANK[a.severity] !== SEVERITY_RANK[b.severity]) {
      return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    }
    if (a.confidence !== b.confidence) return b.confidence - a.confidence;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return a.line - b.line;
  });
}

/**
 * Cap to max findings (most severe survive). Comment count rationale: GitHub
 * silently truncates reviews with >100 inline comments, and reviewers
 * complain about noise above ~50.
 */
export function capFindings(findings: Finding[], max: number): Finding[] {
  return findings.slice(0, max);
}

/**
 * Verdict policy for the **security** reviewer:
 *   REQUEST_CHANGES if any CRITICAL or HIGH finding survives the config filter.
 *   COMMENT         otherwise (even when zero findings — we always post a summary).
 *
 * When `failOnCritical` is false (escape hatch), CRITICAL/HIGH downgrade to COMMENT.
 */
export function computeVerdict(
  findings: Finding[],
  failOnCritical: boolean = true,
): Verdict {
  if (!failOnCritical) return 'COMMENT';
  const hasBlocker = findings.some(
    (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
  );
  return hasBlocker ? 'REQUEST_CHANGES' : 'COMMENT';
}

/**
 * Convenience pipeline used by the runner: dedupe -> applyConfig -> sort -> cap.
 */
export function aggregate(
  findings: Finding[],
  config: ReviewerConfig,
): Finding[] {
  return capFindings(sortFindings(applyConfig(dedupe(findings), config)), config.max_findings);
}
