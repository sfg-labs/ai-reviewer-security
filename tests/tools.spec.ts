import { runSemgrep } from '../src/tools/semgrep';
import { runGitleaks } from '../src/tools/gitleaks';
import { runNpmAudit } from '../src/tools/npm-audit';
import { runRbac } from '../src/tools/rbac';
import { isSuppressed, SECRET_PATTERNS, SEMGREP_PATTERNS } from '../src/tools/patterns';
import {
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
} from './fixtures/diffs';

describe('runSemgrep (pattern fallback)', () => {
  it('flags string-concatenated SQL', () => {
    const findings = runSemgrep([sqlConcatFixture]);
    expect(findings.some((f) => f.rule_id === 'SEC.SQL.001')).toBe(true);
  });

  it('flags template-literal SQL', () => {
    const findings = runSemgrep([sqlTemplateFixture]);
    expect(findings.some((f) => f.rule_id === 'SEC.SQL.001')).toBe(true);
  });

  it('flags prisma queryRawUnsafe', () => {
    const findings = runSemgrep([prismaUnsafeFixture]);
    expect(findings.some((f) => f.rule_id === 'SEC.SQL.002')).toBe(true);
  });

  it('flags Aadhaar / PAN patterns but skips synthetic-tagged lines', () => {
    const findings = runSemgrep([piiFixture]);
    const piiFindings = findings.filter((f) => f.rule_id === 'SEC.PII.001');
    expect(piiFindings.length).toBeGreaterThan(0);
    expect(piiFindings.every((f) => !/synthetic|fixture/i.test(piiFixture.addedLines.get(f.line) || ''))).toBe(true);
  });

  it('flags PII in logger calls', () => {
    const findings = runSemgrep([piiInLogFixture]);
    expect(findings.some((f) => f.rule_id === 'SEC.PII.002')).toBe(true);
  });

  it('flags MD5 + Math.random but respects jitter comment', () => {
    const findings = runSemgrep([cryptoFixture]);
    const ruleIds = findings.map((f) => f.rule_id);
    expect(ruleIds).toContain('SEC.CRYPTO.001');
    expect(ruleIds).toContain('SEC.CRYPTO.002');
    const cryptoLines = findings.filter((f) => f.rule_id === 'SEC.CRYPTO.002').map((f) => f.line);
    // The "// jitter only" line should NOT be flagged
    expect(cryptoLines.length).toBe(1);
  });

  it('flags TLS-disabled patterns', () => {
    const findings = runSemgrep([tlsDisabledFixture]);
    expect(findings.filter((f) => f.rule_id === 'SEC.HTTP.001').length).toBeGreaterThanOrEqual(2);
  });

  it('flags jwt.decode', () => {
    const findings = runSemgrep([jwtDecodeFixture]);
    expect(findings.some((f) => f.rule_id === 'SEC.AUTH.001')).toBe(true);
  });

  it('flags --no-verify in any file type', () => {
    const findings = runSemgrep([noVerifyFixture]);
    expect(findings.some((f) => f.rule_id === 'SEC.GIT.001')).toBe(true);
  });

  it('honors // ai-review-ignore: <RULE_ID> suppression', () => {
    const findings = runSemgrep([suppressedFixture]);
    expect(findings.length).toBe(0);
  });

  it('produces no findings on a clean fixture', () => {
    expect(runSemgrep([cleanFixture])).toHaveLength(0);
  });

  it('produces findings with rule_pack_version + analyzer metadata', () => {
    const findings = runSemgrep([sqlConcatFixture]);
    expect(findings[0].rule_pack_version).toMatch(/^\d/);
    expect(findings[0].analyzer_versions.semgrep).toBeDefined();
    expect(findings[0].citation_url).toMatch(/^https:\/\/github\.com\/sfg-labs\//);
  });
});

describe('runGitleaks (pattern fallback)', () => {
  it('flags AWS access key + PEM block', () => {
    const findings = runGitleaks([awsKeyFixture]);
    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(findings.every((f) => f.rule_id === 'SEC.SECRET.001')).toBe(true);
  });

  it('flags Anthropic and GitHub tokens', () => {
    const findings = runGitleaks([tokenLeakFixture]);
    expect(findings.length).toBeGreaterThanOrEqual(2);
  });

  it('returns no findings on a clean fixture', () => {
    expect(runGitleaks([cleanFixture])).toHaveLength(0);
  });
});

describe('runNpmAudit', () => {
  it('returns [] when no audit report', () => {
    expect(runNpmAudit([packageJsonFixture], null)).toHaveLength(0);
  });

  it('returns [] when package.json was not touched', () => {
    expect(runNpmAudit([cleanFixture], {
      vulnerabilities: { lodash: { name: 'lodash', severity: 'high' } },
    })).toHaveLength(0);
  });

  it('emits findings when package.json is touched + vuln present', () => {
    const findings = runNpmAudit([packageJsonFixture], {
      vulnerabilities: {
        lodash: {
          name: 'lodash',
          severity: 'high',
          via: [{ title: 'Prototype pollution in lodash', url: 'https://example.com' }],
          fixAvailable: true,
        },
        moment: {
          name: 'moment',
          severity: 'critical',
          via: ['indirect'],
          fixAvailable: { name: 'moment', version: '2.29.4' },
        },
        unknown: {
          name: 'unknown',
          severity: 'banana', // unknown severity -> MEDIUM
        },
      },
    });
    expect(findings.length).toBe(3);
    const lodash = findings.find((f) => f.explanation.includes('lodash'))!;
    expect(lodash.severity).toBe('HIGH');
    expect(lodash.remediation).toMatch(/npm audit fix/);
    const moment = findings.find((f) => f.explanation.includes('moment'))!;
    expect(moment.severity).toBe('CRITICAL');
    const unknown = findings.find((f) => f.explanation.includes('unknown'))!;
    expect(unknown.severity).toBe('MEDIUM');
  });

  it('handles missing-fix advisories', () => {
    const findings = runNpmAudit([packageJsonFixture], {
      vulnerabilities: {
        somepkg: { name: 'somepkg', severity: 'low' },
      },
    });
    expect(findings[0].remediation).toMatch(/No automatic fix/);
  });

  it('locates the package line number from the patch', () => {
    const findings = runNpmAudit([packageJsonFixture], {
      vulnerabilities: { lodash: { name: 'lodash', severity: 'low' } },
    });
    expect(findings[0].line).toBeGreaterThan(0);
  });

  it('falls back to line 1 when no added line mentions the package', () => {
    const noLineFixture = {
      ...packageJsonFixture,
      addedLines: new Map<number, string>(),
    };
    const findings = runNpmAudit([noLineFixture], {
      vulnerabilities: { lodash: { name: 'lodash', severity: 'low' } },
    });
    expect(findings[0].line).toBe(1);
  });
});

describe('runRbac', () => {
  it('flags unscoped queries and bypassed routes, skips scoped ones', () => {
    const findings = runRbac([rbacFixture]);
    const ruleIds = findings.map((f) => f.rule_id);
    expect(ruleIds).toContain('SEC.RBAC.001');
    expect(ruleIds).toContain('SEC.RBAC.002');
    // The scoped query (`tenantId: ctx.tenantId`) must NOT be flagged
    const rbac001 = findings.filter((f) => f.rule_id === 'SEC.RBAC.001');
    expect(rbac001.length).toBe(1);
  });

  it('respects ai-review-ignore suppression on RBAC rules', () => {
    const suppressed = {
      ...rbacFixture,
      addedLines: new Map<number, string>([
        [1, '  const all = await prisma.invoice.findMany({ where: { status: 1 } }); // ai-review-ignore: SEC.RBAC.001 — public'],
        [2, '  router.get(\'/x\', { skipAuth: true }, h); // ai-review-ignore: SEC.RBAC.002 — health'],
      ]),
    };
    expect(runRbac([suppressed])).toHaveLength(0);
  });

  it('skips non-JS/TS files', () => {
    const py = { ...rbacFixture, filename: 'src/x.py' };
    expect(runRbac([py])).toHaveLength(0);
  });
});

describe('patterns helpers', () => {
  it('isSuppressed matches the exact RULE_ID', () => {
    expect(isSuppressed('foo // ai-review-ignore: SEC.SQL.001 — x', 'SEC.SQL.001')).toBe(true);
    expect(isSuppressed('foo // ai-review-ignore: SEC.SQL.001 — x', 'SEC.PII.001')).toBe(false);
    expect(isSuppressed('foo // no marker', 'SEC.SQL.001')).toBe(false);
  });

  it('pattern arrays have non-empty content (sanity)', () => {
    expect(SECRET_PATTERNS.length).toBeGreaterThan(0);
    expect(SEMGREP_PATTERNS.length).toBeGreaterThan(0);
  });
});
