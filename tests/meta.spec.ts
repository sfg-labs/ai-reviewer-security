import * as fs from 'fs';
import * as path from 'path';
import { ANALYZER_VERSIONS, RULE_PACK_VERSION, citationUrl } from '../src/version';
import { SECURITY_SYSTEM_PROMPT } from '../src/prompts/system';

describe('version metadata', () => {
  it('has a semver-ish rule pack version', () => {
    expect(RULE_PACK_VERSION).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('exposes analyzer versions for every analyzer', () => {
    expect(ANALYZER_VERSIONS.semgrep).toBeTruthy();
    expect(ANALYZER_VERSIONS.gitleaks).toBeTruthy();
    expect(ANALYZER_VERSIONS['npm-audit']).toBeTruthy();
    expect(ANALYZER_VERSIONS.claude).toBeTruthy();
  });

  it('builds a github citation URL for any rule id', () => {
    expect(citationUrl('SEC.SQL.001')).toContain('SEC.SQL.001.md');
  });
});

describe('rule pack markdown — one file per rule', () => {
  const expectedRules = [
    'SEC.SECRET.001',
    'SEC.SQL.001', 'SEC.SQL.002',
    'SEC.PII.001', 'SEC.PII.002',
    'SEC.RBAC.001', 'SEC.RBAC.002',
    'SEC.AUTH.001',
    'SEC.CRYPTO.001', 'SEC.CRYPTO.002',
    'SEC.HTTP.001',
    'SEC.DEP.001',
    'SEC.GIT.001',
  ];

  for (const rule of expectedRules) {
    it(`has rule pack file ${rule}.md`, () => {
      const file = path.join(__dirname, '..', 'src', 'rule-packs', `${rule}.md`);
      expect(fs.existsSync(file)).toBe(true);
      const content = fs.readFileSync(file, 'utf-8');
      expect(content).toMatch(new RegExp(`^# ${rule.replace(/\./g, '\\.')}`, 'm'));
    });
  }
});

describe('system prompt', () => {
  it('mentions every rule id', () => {
    const ids = [
      'SEC.SECRET.001', 'SEC.SQL.001', 'SEC.SQL.002',
      'SEC.PII.001', 'SEC.PII.002', 'SEC.RBAC.001', 'SEC.RBAC.002',
      'SEC.AUTH.001', 'SEC.CRYPTO.001', 'SEC.CRYPTO.002',
      'SEC.HTTP.001', 'SEC.DEP.001', 'SEC.GIT.001',
    ];
    for (const id of ids) {
      expect(SECURITY_SYSTEM_PROMPT).toContain(id);
    }
  });
});
