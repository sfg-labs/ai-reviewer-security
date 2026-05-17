/**
 * Core types shared across the runner.
 * Keep this file dependency-free so it can be imported from any module.
 */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type Verdict = 'APPROVE' | 'COMMENT' | 'REQUEST_CHANGES' | 'SKIPPED';

export type AnalyzerName = 'semgrep' | 'gitleaks' | 'npm-audit' | 'claude';

export interface Finding {
  rule_id: string;
  severity: Severity;
  confidence: number; // 0.0-1.0
  file: string;
  line: number;
  explanation: string;
  remediation: string;
  citation_url: string;
  analyzer: AnalyzerName;
  rule_pack_version: string;
  analyzer_versions: Record<string, string>;
}

export interface ChangedFile {
  filename: string;
  patch: string;
  status: 'added' | 'modified' | 'removed' | 'renamed' | 'copied' | 'changed' | 'unchanged';
  additions: number;
  deletions: number;
  /** Map of post-image line numbers -> raw line content (for line-targeted analysis). */
  addedLines: Map<number, string>;
}

export interface PullRequestContext {
  owner: string;
  repo: string;
  pull_number: number;
  head_sha: string;
  base_sha: string;
}

export interface ReviewerConfig {
  enabled_rules: string[] | 'all';
  disabled_rules: string[];
  severity_floor: Severity;
  max_findings: number;
}

export interface RunResult {
  verdict: Verdict;
  findings: Finding[];
  summary: string;
  rule_pack_version: string;
  skipped_reason?: string;
}
