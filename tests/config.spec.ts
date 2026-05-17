import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { loadConfig, isRuleEnabled, meetsSeverityFloor, SEVERITY_RANK } from '../src/config';

describe('loadConfig', () => {
  let workspace: string;

  beforeEach(() => {
    workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-rev-cfg-'));
  });

  afterEach(() => {
    fs.rmSync(workspace, { recursive: true, force: true });
  });

  it('returns defaults when file is missing', () => {
    const { config, warnings } = loadConfig('.github/ai-review.yml', workspace);
    expect(config.enabled_rules).toBe('all');
    expect(config.severity_floor).toBe('LOW');
    expect(warnings).toHaveLength(0);
  });

  it('parses a flat config', () => {
    const file = path.join(workspace, 'config.yml');
    fs.writeFileSync(
      file,
      `enabled_rules:\n  - SEC.SQL.001\ndisabled_rules:\n  - SEC.PII.002\nseverity_floor: HIGH\nmax_findings: 10`,
    );
    const { config, warnings } = loadConfig(file);
    expect(config.enabled_rules).toEqual(['SEC.SQL.001']);
    expect(config.disabled_rules).toEqual(['SEC.PII.002']);
    expect(config.severity_floor).toBe('HIGH');
    expect(config.max_findings).toBe(10);
    expect(warnings).toHaveLength(0);
  });

  it('reads the nested `security:` section when present', () => {
    const file = path.join(workspace, 'nested.yml');
    fs.writeFileSync(
      file,
      `security:\n  severity_floor: CRITICAL\n  disabled_rules: [SEC.GIT.001]\nquality:\n  ignore: true`,
    );
    const { config } = loadConfig(file);
    expect(config.severity_floor).toBe('CRITICAL');
    expect(config.disabled_rules).toEqual(['SEC.GIT.001']);
  });

  it('warns on a malformed yaml file but still returns defaults', () => {
    const file = path.join(workspace, 'bad.yml');
    fs.writeFileSync(file, 'enabled_rules: [unterminated');
    const { config, warnings } = loadConfig(file);
    expect(config.enabled_rules).toBe('all');
    expect(warnings.length).toBeGreaterThan(0);
    expect(warnings[0]).toMatch(/failed to parse/);
  });

  it('warns on an invalid severity_floor and falls back', () => {
    const file = path.join(workspace, 'badsev.yml');
    fs.writeFileSync(file, 'severity_floor: NUCLEAR');
    const { config, warnings } = loadConfig(file);
    expect(config.severity_floor).toBe('LOW');
    expect(warnings[0]).toMatch(/severity_floor/);
  });

  it('warns on an invalid enabled_rules shape and falls back', () => {
    const file = path.join(workspace, 'bader.yml');
    fs.writeFileSync(file, 'enabled_rules: "SEC.SQL.001"');
    const { config, warnings } = loadConfig(file);
    expect(config.enabled_rules).toBe('all');
    expect(warnings[0]).toMatch(/enabled_rules/);
  });

  it('ignores non-string entries in disabled_rules', () => {
    const file = path.join(workspace, 'mix.yml');
    fs.writeFileSync(file, 'disabled_rules:\n  - SEC.SQL.001\n  - 42');
    const { config } = loadConfig(file);
    expect(config.disabled_rules).toEqual(['SEC.SQL.001']);
  });

  it('ignores invalid max_findings', () => {
    const file = path.join(workspace, 'maxfind.yml');
    fs.writeFileSync(file, 'max_findings: -1');
    const { config } = loadConfig(file);
    expect(config.max_findings).toBe(50);
  });

  it('returns defaults when yaml top-level is not an object', () => {
    const file = path.join(workspace, 'scalar.yml');
    fs.writeFileSync(file, '42');
    const { config } = loadConfig(file);
    expect(config.enabled_rules).toBe('all');
  });

  it('accepts absolute config paths', () => {
    const file = path.join(workspace, 'abs.yml');
    fs.writeFileSync(file, 'severity_floor: MEDIUM');
    const { config } = loadConfig(file);
    expect(config.severity_floor).toBe('MEDIUM');
  });
});

describe('isRuleEnabled', () => {
  it('respects disabled_rules first', () => {
    expect(
      isRuleEnabled('SEC.SQL.001', {
        enabled_rules: 'all',
        disabled_rules: ['SEC.SQL.001'],
        severity_floor: 'LOW',
        max_findings: 50,
      }),
    ).toBe(false);
  });

  it('returns true for "all" enabled_rules', () => {
    expect(
      isRuleEnabled('SEC.SQL.001', {
        enabled_rules: 'all',
        disabled_rules: [],
        severity_floor: 'LOW',
        max_findings: 50,
      }),
    ).toBe(true);
  });

  it('returns true only for listed enabled_rules', () => {
    expect(
      isRuleEnabled('SEC.SQL.001', {
        enabled_rules: ['SEC.SQL.001'],
        disabled_rules: [],
        severity_floor: 'LOW',
        max_findings: 50,
      }),
    ).toBe(true);
    expect(
      isRuleEnabled('SEC.PII.001', {
        enabled_rules: ['SEC.SQL.001'],
        disabled_rules: [],
        severity_floor: 'LOW',
        max_findings: 50,
      }),
    ).toBe(false);
  });
});

describe('meetsSeverityFloor', () => {
  it('orders severities correctly', () => {
    expect(SEVERITY_RANK.CRITICAL).toBeGreaterThan(SEVERITY_RANK.HIGH);
    expect(meetsSeverityFloor('LOW', 'HIGH')).toBe(false);
    expect(meetsSeverityFloor('HIGH', 'HIGH')).toBe(true);
    expect(meetsSeverityFloor('CRITICAL', 'LOW')).toBe(true);
  });
});
