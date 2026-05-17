/**
 * Pinned rule-pack + analyzer version metadata.
 * Every finding embeds these so the same commit re-reviewed = identical output.
 */

export const RULE_PACK_VERSION = '1.0.0';

export const ANALYZER_VERSIONS: Record<string, string> = {
  semgrep: 'pinned:1.95.0',
  gitleaks: 'pinned:8.21.2',
  'npm-audit': 'npm-cli',
  claude: 'claude-sonnet-4-6',
};

export const RULE_PACK_BASE_URL =
  'https://github.com/sfg-labs/ai-reviewer-security/blob/main/src/rule-packs';

export function citationUrl(ruleId: string): string {
  return `${RULE_PACK_BASE_URL}/${ruleId}.md`;
}
