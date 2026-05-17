import { runClaudeReasoner, parseFindings, AnthropicClient } from '../src/claude/reasoner';
import { cleanFixture, sqlConcatFixture } from './fixtures/diffs';

function makeClient(text: string): AnthropicClient {
  return {
    messages: {
      create: jest.fn(async () => ({
        content: [{ type: 'text', text }],
        model: 'claude-sonnet-4-6',
      })),
    },
  };
}

describe('parseFindings', () => {
  it('returns [] on empty text', () => {
    expect(parseFindings('', 'model')).toEqual([]);
  });

  it('returns [] when no JSON object found', () => {
    expect(parseFindings('just prose, no json', 'model')).toEqual([]);
  });

  it('returns [] on malformed JSON', () => {
    expect(parseFindings('{ this is not json }', 'model')).toEqual([]);
  });

  it('parses a single valid finding', () => {
    const json = JSON.stringify({
      verdict: 'FINDINGS_PRESENT',
      findings: [
        {
          rule_id: 'SEC.SQL.001',
          severity: 'HIGH',
          confidence: 0.9,
          file: 'src/db.ts',
          line: 10,
          explanation: 'concat sql',
          remediation: 'parameterise',
        },
      ],
    });
    const findings = parseFindings(json, 'm');
    expect(findings.length).toBe(1);
    expect(findings[0].analyzer).toBe('claude');
    expect(findings[0].citation_url).toContain('SEC.SQL.001');
  });

  it('strips ```json fences', () => {
    const fenced = '```json\n' + JSON.stringify({
      findings: [{
        rule_id: 'SEC.SECRET.001', severity: 'CRITICAL', confidence: 0.99,
        file: 'a.ts', line: 1, explanation: 'leak', remediation: 'rotate',
      }],
    }) + '\n```';
    const findings = parseFindings(fenced, 'm');
    expect(findings.length).toBe(1);
    expect(findings[0].severity).toBe('CRITICAL');
  });

  it('drops findings with unknown rule_id', () => {
    const json = JSON.stringify({
      findings: [{ rule_id: 'SEC.FAKE.999', severity: 'HIGH', confidence: 0.5, file: 'a.ts', line: 1 }],
    });
    expect(parseFindings(json, 'm')).toHaveLength(0);
  });

  it('drops findings with invalid severity', () => {
    const json = JSON.stringify({
      findings: [{ rule_id: 'SEC.SQL.001', severity: 'NUCLEAR', confidence: 0.5, file: 'a.ts', line: 1 }],
    });
    expect(parseFindings(json, 'm')).toHaveLength(0);
  });

  it('drops findings missing file or line', () => {
    const json = JSON.stringify({
      findings: [
        { rule_id: 'SEC.SQL.001', severity: 'HIGH', confidence: 0.5, line: 1 },
        { rule_id: 'SEC.SQL.001', severity: 'HIGH', confidence: 0.5, file: 'a.ts' },
        { rule_id: 'SEC.SQL.001', severity: 'HIGH', confidence: 0.5, file: 'a.ts', line: -1 },
      ],
    });
    expect(parseFindings(json, 'm')).toHaveLength(0);
  });

  it('uses defaults for missing optional fields', () => {
    const json = JSON.stringify({
      findings: [{ rule_id: 'SEC.SQL.001', severity: 'high', file: 'a.ts', line: 1 }],
    });
    const out = parseFindings(json, 'm');
    expect(out.length).toBe(1);
    expect(out[0].confidence).toBe(0.7);
    expect(out[0].explanation).toBeDefined();
    expect(out[0].remediation).toBeDefined();
  });

  it('skips non-object findings', () => {
    const json = JSON.stringify({ findings: ['a string', null, 42] });
    expect(parseFindings(json, 'm')).toHaveLength(0);
  });

  it('handles object with no findings array', () => {
    expect(parseFindings('{"verdict":"CLEAN"}', 'm')).toHaveLength(0);
  });

  it('handles scalar top-level JSON', () => {
    expect(parseFindings('"just a string"', 'm')).toHaveLength(0);
  });

  it('handles clamped confidence out of range', () => {
    const json = JSON.stringify({
      findings: [{ rule_id: 'SEC.SQL.001', severity: 'HIGH', confidence: 5, file: 'a.ts', line: 1 }],
    });
    const out = parseFindings(json, 'm');
    expect(out[0].confidence).toBe(0.7); // fallback default
  });

  it('substitutes default explanation/remediation when blank', () => {
    const json = JSON.stringify({
      findings: [{
        rule_id: 'SEC.SQL.001', severity: 'HIGH', confidence: 0.8,
        file: 'a.ts', line: 1,
        explanation: '   ',
        remediation: '',
      }],
    });
    const out = parseFindings(json, 'm');
    expect(out[0].explanation).toBe('Security concern detected.');
    expect(out[0].remediation).toMatch(/Review the flagged line/);
  });

  it('drops findings with non-string rule_id', () => {
    const json = JSON.stringify({
      findings: [{ rule_id: 42, severity: 'HIGH', confidence: 0.5, file: 'a.ts', line: 1 }],
    });
    expect(parseFindings(json, 'm')).toHaveLength(0);
  });

  it('handles JSON with empty rule_id string', () => {
    const json = JSON.stringify({
      findings: [{ rule_id: '', severity: 'HIGH', confidence: 0.5, file: 'a.ts', line: 1 }],
    });
    expect(parseFindings(json, 'm')).toHaveLength(0);
  });

  it('uses fallback analyzer version when model is empty string', () => {
    const json = JSON.stringify({
      findings: [{ rule_id: 'SEC.SQL.001', severity: 'HIGH', confidence: 0.5, file: 'a.ts', line: 1 }],
    });
    const out = parseFindings(json, '');
    expect(out[0].analyzer_versions.claude).toBeDefined();
  });
});

describe('runClaudeReasoner', () => {
  it('returns [] when no files provided', async () => {
    const out = await runClaudeReasoner({
      files: [],
      existing: [],
      model: 'claude-sonnet-4-6',
      apiKey: 'k',
      client: makeClient(''),
    });
    expect(out).toEqual([]);
  });

  it('returns parsed findings when client returns valid JSON', async () => {
    const client = makeClient(JSON.stringify({
      findings: [{
        rule_id: 'SEC.SQL.001', severity: 'HIGH', confidence: 0.9,
        file: 'src/db/users.ts', line: 11,
        explanation: 'sql', remediation: 'fix',
      }],
    }));
    const out = await runClaudeReasoner({
      files: [sqlConcatFixture],
      existing: [],
      model: 'm',
      apiKey: 'k',
      client,
    });
    expect(out.length).toBe(1);
  });

  it('returns [] when the client throws', async () => {
    const client: AnthropicClient = {
      messages: {
        create: jest.fn(async () => { throw new Error('boom'); }),
      },
    };
    const out = await runClaudeReasoner({
      files: [cleanFixture],
      existing: [],
      model: 'm',
      apiKey: 'k',
      client,
    });
    expect(out).toEqual([]);
  });

  it('returns [] when response has no text block', async () => {
    const client: AnthropicClient = {
      messages: {
        create: jest.fn(async () => ({ content: [{ type: 'image' }] })),
      },
    };
    const out = await runClaudeReasoner({
      files: [cleanFixture],
      existing: [],
      model: 'm',
      apiKey: 'k',
      client,
    });
    expect(out).toEqual([]);
  });

  it('passes existing findings list into the prompt', async () => {
    let captured: { messages?: Array<{ content: string }> } = {};
    const create = jest.fn(async (p: { messages: Array<{ content: string }> }) => {
      captured = p;
      return { content: [{ type: 'text', text: '{}' }] };
    });
    const client: AnthropicClient = { messages: { create } };
    await runClaudeReasoner({
      files: [sqlConcatFixture],
      existing: [{
        rule_id: 'SEC.SQL.001', severity: 'HIGH', confidence: 0.9,
        file: 'src/db/users.ts', line: 11,
        explanation: 'x', remediation: 'y',
        citation_url: 'http://x', analyzer: 'semgrep',
        rule_pack_version: '1.0.0', analyzer_versions: {},
      }],
      model: 'm',
      apiKey: 'k',
      client,
    });
    expect(captured.messages?.[0]?.content).toContain('SEC.SQL.001');
  });

  it('falls back to (none) when no existing findings', async () => {
    let captured: { messages?: Array<{ content: string }> } = {};
    const create = jest.fn(async (p: { messages: Array<{ content: string }> }) => {
      captured = p;
      return { content: [{ type: 'text', text: '{}' }] };
    });
    const client: AnthropicClient = { messages: { create } };
    await runClaudeReasoner({
      files: [sqlConcatFixture],
      existing: [],
      model: 'm',
      apiKey: 'k',
      client,
    });
    expect(captured.messages?.[0]?.content).toContain('(none)');
  });
});
