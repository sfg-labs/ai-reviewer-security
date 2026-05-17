import {
  dedupe,
  applyConfig,
  sortFindings,
  capFindings,
  computeVerdict,
  aggregate,
} from '../src/aggregator';
import { Finding, ReviewerConfig } from '../src/types';
import { RULE_PACK_VERSION, citationUrl } from '../src/version';

function mk(overrides: Partial<Finding> = {}): Finding {
  return {
    rule_id: 'SEC.SQL.001',
    severity: 'HIGH',
    confidence: 0.9,
    file: 'src/db.ts',
    line: 12,
    explanation: 'x',
    remediation: 'y',
    citation_url: citationUrl('SEC.SQL.001'),
    analyzer: 'semgrep',
    rule_pack_version: RULE_PACK_VERSION,
    analyzer_versions: {},
    ...overrides,
  };
}

const fullConfig: ReviewerConfig = {
  enabled_rules: 'all',
  disabled_rules: [],
  severity_floor: 'LOW',
  max_findings: 50,
};

describe('dedupe', () => {
  it('keeps the highest-confidence finding per (rule, file, line)', () => {
    const out = dedupe([
      mk({ confidence: 0.5, analyzer: 'npm-audit' }),
      mk({ confidence: 0.9, analyzer: 'semgrep' }),
    ]);
    expect(out.length).toBe(1);
    expect(out[0].confidence).toBe(0.9);
    expect(out[0].analyzer).toBe('semgrep');
  });

  it('breaks ties by analyzer priority (gitleaks > semgrep > npm-audit)', () => {
    const out = dedupe([
      mk({ confidence: 0.9, analyzer: 'npm-audit' }),
      mk({ confidence: 0.9, analyzer: 'gitleaks' }),
    ]);
    expect(out[0].analyzer).toBe('gitleaks');
  });

  it('handles unknown analyzer for priority lookup', () => {
    const out = dedupe([
      mk({ confidence: 0.9, analyzer: 'semgrep' }),
      mk({ confidence: 0.9, analyzer: 'unknown' as Finding['analyzer'] }),
    ]);
    // semgrep priority (3) > unknown (0)
    expect(out[0].analyzer).toBe('semgrep');
  });

  it('keeps distinct (rule,file,line) triples', () => {
    const out = dedupe([
      mk({ line: 1 }),
      mk({ line: 2 }),
      mk({ file: 'b.ts' }),
    ]);
    expect(out.length).toBe(3);
  });
});

describe('applyConfig', () => {
  it('drops disabled rules', () => {
    const out = applyConfig([mk(), mk({ rule_id: 'SEC.PII.001' })], {
      ...fullConfig,
      disabled_rules: ['SEC.SQL.001'],
    });
    expect(out.length).toBe(1);
    expect(out[0].rule_id).toBe('SEC.PII.001');
  });

  it('drops rules not in enabled allow-list', () => {
    const out = applyConfig([mk(), mk({ rule_id: 'SEC.PII.001' })], {
      ...fullConfig,
      enabled_rules: ['SEC.PII.001'],
    });
    expect(out.length).toBe(1);
    expect(out[0].rule_id).toBe('SEC.PII.001');
  });

  it('drops below severity_floor', () => {
    const out = applyConfig(
      [mk({ severity: 'LOW' }), mk({ severity: 'HIGH', line: 2 })],
      { ...fullConfig, severity_floor: 'HIGH' },
    );
    expect(out.length).toBe(1);
    expect(out[0].severity).toBe('HIGH');
  });
});

describe('sortFindings', () => {
  it('sorts by severity desc, confidence desc, file/line asc', () => {
    const out = sortFindings([
      mk({ severity: 'LOW', line: 1 }),
      mk({ severity: 'CRITICAL', line: 5, confidence: 0.8 }),
      mk({ severity: 'CRITICAL', line: 3, confidence: 0.9 }),
      mk({ severity: 'MEDIUM', line: 2 }),
      mk({ severity: 'CRITICAL', line: 4, confidence: 0.9, file: 'a.ts' }),
    ]);
    expect(out.map((f) => f.severity)).toEqual([
      'CRITICAL', 'CRITICAL', 'CRITICAL', 'MEDIUM', 'LOW',
    ]);
    // ties broken by confidence then file
    expect(out[0].confidence).toBe(0.9);
  });
});

describe('capFindings', () => {
  it('truncates to max', () => {
    expect(capFindings([mk(), mk({ line: 2 }), mk({ line: 3 })], 2).length).toBe(2);
  });
});

describe('computeVerdict', () => {
  it('returns REQUEST_CHANGES when any CRITICAL or HIGH is present', () => {
    expect(computeVerdict([mk({ severity: 'HIGH' })])).toBe('REQUEST_CHANGES');
    expect(computeVerdict([mk({ severity: 'CRITICAL' })])).toBe('REQUEST_CHANGES');
    expect(computeVerdict([mk({ severity: 'LOW' })])).toBe('COMMENT');
    expect(computeVerdict([])).toBe('COMMENT');
  });

  it('honors failOnCritical=false escape hatch', () => {
    expect(computeVerdict([mk({ severity: 'CRITICAL' })], false)).toBe('COMMENT');
  });
});

describe('aggregate (pipeline)', () => {
  it('runs dedupe -> applyConfig -> sort -> cap in one call', () => {
    const findings = [
      mk({ severity: 'CRITICAL', line: 1, rule_id: 'SEC.SECRET.001' }),
      mk({ severity: 'CRITICAL', line: 1, rule_id: 'SEC.SECRET.001', analyzer: 'npm-audit' }), // dup
      mk({ severity: 'LOW', line: 2, rule_id: 'SEC.GIT.001' }),
      mk({ severity: 'MEDIUM', line: 3, rule_id: 'SEC.PII.002' }),
    ];
    const out = aggregate(findings, {
      enabled_rules: 'all',
      disabled_rules: ['SEC.GIT.001'],
      severity_floor: 'MEDIUM',
      max_findings: 2,
    });
    expect(out.length).toBe(2);
    expect(out[0].severity).toBe('CRITICAL'); // sorted
  });
});
