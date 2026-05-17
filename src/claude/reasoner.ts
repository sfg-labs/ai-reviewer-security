import { ChangedFile, Finding, Severity } from '../types';
import { ANALYZER_VERSIONS, RULE_PACK_VERSION, citationUrl } from '../version';
import { SECURITY_SYSTEM_PROMPT } from '../prompts/system';

const VALID_RULE_IDS = new Set<string>([
  'SEC.SECRET.001',
  'SEC.SQL.001',
  'SEC.SQL.002',
  'SEC.PII.001',
  'SEC.PII.002',
  'SEC.RBAC.001',
  'SEC.RBAC.002',
  'SEC.AUTH.001',
  'SEC.CRYPTO.001',
  'SEC.CRYPTO.002',
  'SEC.HTTP.001',
  'SEC.DEP.001',
  'SEC.GIT.001',
]);

const VALID_SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

/**
 * Anthropic SDK is loaded dynamically so tests don't need to mock at the
 * module-resolution layer. The shape is minimal — just what we call.
 */
export interface AnthropicClient {
  messages: {
    create: (params: {
      model: string;
      max_tokens: number;
      system: string;
      messages: Array<{ role: 'user'; content: string }>;
    }) => Promise<{
      content: Array<{ type: string; text?: string }>;
      model?: string;
    }>;
  };
}

export interface ReasonerInput {
  files: ChangedFile[];
  /** Findings already produced by static analyzers — given as context so Claude doesn't duplicate. */
  existing: Finding[];
  model: string;
  /** Allow tests to inject a stub client. If undefined, the real SDK is loaded. */
  client?: AnthropicClient;
  apiKey: string;
}

export async function runClaudeReasoner(input: ReasonerInput): Promise<Finding[]> {
  if (input.files.length === 0) return [];

  const client = input.client ?? createDefaultClient(input.apiKey);
  const prompt = buildPrompt(input.files, input.existing);

  let resp;
  try {
    resp = await client.messages.create({
      model: input.model,
      max_tokens: 4096,
      system: SECURITY_SYSTEM_PROMPT,
      messages: [{ role: 'user', content: prompt }],
    });
  } catch {
    // Network / auth failure — degrade gracefully (we still have static findings)
    return [];
  }

  const text = extractText(resp);
  return parseFindings(text, input.model);
}

/* istanbul ignore next — pulls the real SDK; covered by injected client in tests */
function createDefaultClient(apiKey: string): AnthropicClient {
  // Lazy require so tests can run without installing @anthropic-ai/sdk.
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const Anthropic = require('@anthropic-ai/sdk').default;
  return new Anthropic({ apiKey });
}

function buildPrompt(files: ChangedFile[], existing: Finding[]): string {
  const existingSummary = existing
    .slice(0, 30)
    .map((f) => `- ${f.file}:${f.line} ${f.rule_id}`)
    .join('\n');

  const diffBlocks = files
    .map((f) => {
      const added = [...f.addedLines.entries()]
        .map(([ln, c]) => `${ln}: ${c}`)
        .join('\n');
      return `### ${f.filename}\n\`\`\`\n${added}\n\`\`\``;
    })
    .join('\n\n');

  return [
    `Pull-request diff (added lines only, line numbers in the post-image):`,
    diffBlocks,
    '',
    `Static analyzers already flagged the following — do NOT duplicate these:`,
    existingSummary || '(none)',
    '',
    `Return strict JSON per the system prompt.`,
  ].join('\n');
}

function extractText(resp: { content: Array<{ type: string; text?: string }> }): string {
  for (const block of resp.content) {
    if (block.type === 'text' && typeof block.text === 'string') return block.text;
  }
  return '';
}

interface RawFinding {
  rule_id?: unknown;
  severity?: unknown;
  confidence?: unknown;
  file?: unknown;
  line?: unknown;
  explanation?: unknown;
  remediation?: unknown;
}

/**
 * Robust JSON extraction: Claude *should* return strict JSON, but we strip
 * leading/trailing prose and code fences just in case.
 */
export function parseFindings(text: string, model: string): Finding[] {
  if (!text) return [];

  const json = extractJsonObject(text);
  if (!json) return [];

  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return [];
  }

  if (!parsed || typeof parsed !== 'object') return [];
  const obj = parsed as { findings?: unknown; verdict?: unknown };
  const rawList = Array.isArray(obj.findings) ? obj.findings : [];

  const out: Finding[] = [];
  for (const raw of rawList) {
    const f = coerceFinding(raw, model);
    if (f) out.push(f);
  }
  return out;
}

function extractJsonObject(text: string): string | null {
  // Strip ```json fences
  const fenced = /```(?:json)?\s*([\s\S]*?)```/.exec(text);
  const body = fenced ? fenced[1] : text;
  const start = body.indexOf('{');
  const end = body.lastIndexOf('}');
  if (start === -1 || end === -1 || end <= start) return null;
  return body.slice(start, end + 1);
}

function coerceFinding(raw: unknown, model: string): Finding | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as RawFinding;

  const rule_id = typeof r.rule_id === 'string' ? r.rule_id : null;
  if (!rule_id || !VALID_RULE_IDS.has(rule_id)) return null;

  const severity = typeof r.severity === 'string' ? r.severity.toUpperCase() : '';
  if (!VALID_SEVERITIES.includes(severity as Severity)) return null;

  const file = typeof r.file === 'string' ? r.file : null;
  if (!file) return null;

  const line = typeof r.line === 'number' && r.line > 0 ? Math.floor(r.line) : null;
  if (line === null) return null;

  const confidence =
    typeof r.confidence === 'number' && r.confidence >= 0 && r.confidence <= 1
      ? r.confidence
      : 0.7;

  const explanation =
    typeof r.explanation === 'string' && r.explanation.trim().length > 0
      ? r.explanation
      : 'Security concern detected.';
  const remediation =
    typeof r.remediation === 'string' && r.remediation.trim().length > 0
      ? r.remediation
      : 'Review the flagged line and consult the cited rule for guidance.';

  return {
    rule_id,
    severity: severity as Severity,
    confidence,
    file,
    line,
    explanation,
    remediation,
    citation_url: citationUrl(rule_id),
    analyzer: 'claude',
    rule_pack_version: RULE_PACK_VERSION,
    analyzer_versions: { claude: model || ANALYZER_VERSIONS.claude },
  };
}
