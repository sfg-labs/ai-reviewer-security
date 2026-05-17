import * as fs from 'fs';
import * as path from 'path';
import * as yaml from 'js-yaml';
import { ReviewerConfig, Severity } from './types';

const DEFAULT_CONFIG: ReviewerConfig = {
  enabled_rules: 'all',
  disabled_rules: [],
  severity_floor: 'LOW',
  max_findings: 50,
};

/**
 * Loads ai-review.yml from the target repo (the repo being reviewed).
 * Missing file = sensible defaults. Malformed file = defaults + warning string returned.
 */
export function loadConfig(
  configPath: string,
  workspace: string = process.cwd(),
): { config: ReviewerConfig; warnings: string[] } {
  const warnings: string[] = [];
  const fullPath = path.isAbsolute(configPath)
    ? configPath
    : path.join(workspace, configPath);

  if (!fs.existsSync(fullPath)) {
    return { config: { ...DEFAULT_CONFIG }, warnings };
  }

  let raw: unknown;
  try {
    raw = yaml.load(fs.readFileSync(fullPath, 'utf-8'));
  } catch (err) {
    warnings.push(`config: failed to parse ${configPath} — ${(err as Error).message}`);
    return { config: { ...DEFAULT_CONFIG }, warnings };
  }

  const merged = mergeConfig(DEFAULT_CONFIG, raw, warnings);
  return { config: merged, warnings };
}

function mergeConfig(
  defaults: ReviewerConfig,
  raw: unknown,
  warnings: string[],
): ReviewerConfig {
  if (!raw || typeof raw !== 'object') {
    return { ...defaults };
  }
  // Support root-level OR nested under `security:` so a single ai-review.yml
  // can configure all three reviewers.
  const obj = raw as Record<string, unknown>;
  const section = (obj.security && typeof obj.security === 'object')
    ? (obj.security as Record<string, unknown>)
    : obj;

  const result: ReviewerConfig = { ...defaults };

  if (section.enabled_rules === 'all' || Array.isArray(section.enabled_rules)) {
    result.enabled_rules = section.enabled_rules as 'all' | string[];
  } else if (section.enabled_rules !== undefined) {
    warnings.push('config: enabled_rules must be "all" or a string[]');
  }

  if (Array.isArray(section.disabled_rules)) {
    result.disabled_rules = section.disabled_rules.filter(
      (x): x is string => typeof x === 'string',
    );
  }

  if (isSeverity(section.severity_floor)) {
    result.severity_floor = section.severity_floor;
  } else if (section.severity_floor !== undefined) {
    warnings.push('config: severity_floor must be CRITICAL|HIGH|MEDIUM|LOW');
  }

  if (typeof section.max_findings === 'number' && section.max_findings > 0) {
    result.max_findings = Math.floor(section.max_findings);
  }

  return result;
}

function isSeverity(v: unknown): v is Severity {
  return v === 'CRITICAL' || v === 'HIGH' || v === 'MEDIUM' || v === 'LOW';
}

export function isRuleEnabled(ruleId: string, config: ReviewerConfig): boolean {
  if (config.disabled_rules.includes(ruleId)) return false;
  if (config.enabled_rules === 'all') return true;
  return config.enabled_rules.includes(ruleId);
}

export const SEVERITY_RANK: Record<Severity, number> = {
  LOW: 0,
  MEDIUM: 1,
  HIGH: 2,
  CRITICAL: 3,
};

export function meetsSeverityFloor(s: Severity, floor: Severity): boolean {
  return SEVERITY_RANK[s] >= SEVERITY_RANK[floor];
}
