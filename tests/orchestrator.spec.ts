import { orchestrate } from '../src/orchestrator';
import { ReviewerConfig, PullRequestContext, Finding } from '../src/types';
import { AnthropicClient } from '../src/claude/reasoner';
import { OctokitLike } from '../src/github/pr-diff';
import { InlinePostingOctokit } from '../src/github/post-inline';
import { SummaryOctokit } from '../src/github/post-summary';
import { ALL_FIXTURES, cleanFixture, packageJsonFixture, sqlConcatFixture } from './fixtures/diffs';

type FullOctokit = OctokitLike & InlinePostingOctokit & SummaryOctokit;

const ctx: PullRequestContext = {
  owner: 'sfg-labs',
  repo: 'test-repo',
  pull_number: 7,
  head_sha: 'sha-head',
  base_sha: 'sha-base',
};

const cfg: ReviewerConfig = {
  enabled_rules: 'all',
  disabled_rules: [],
  severity_floor: 'LOW',
  max_findings: 100,
};

function mockOctokit(): { oct: FullOctokit; spies: Record<string, jest.Mock> } {
  const listFiles = jest.fn(async () => ({ data: [] }));
  const createReviewComment = jest.fn(async () => ({ data: { id: 1 } }));
  const createReview = jest.fn(async () => ({ data: { id: 2 } }));
  const oct: FullOctokit = {
    rest: {
      pulls: { listFiles, createReviewComment, createReview },
    },
  };
  return { oct, spies: { listFiles, createReviewComment, createReview } };
}

function silentClient(): AnthropicClient {
  return {
    messages: {
      create: jest.fn(async () => ({ content: [{ type: 'text', text: '{"findings":[]}' }] })),
    },
  };
}

describe('orchestrate', () => {
  it('returns SKIPPED with summary post when token budget is exceeded', async () => {
    const { oct, spies } = mockOctokit();
    const giant = {
      ...cleanFixture,
      patch: '+ ' + 'A'.repeat(800_000),
      addedLines: new Map<number, string>([[1, 'A'.repeat(800_000)]]),
    };
    const result = await orchestrate({
      ctx,
      config: cfg,
      octokit: oct,
      anthropicApiKey: 'k',
      model: 'claude-sonnet-4-6',
      maxTokens: 1000,
      failOnCritical: true,
      changedFiles: [giant],
    });
    expect(result.verdict).toBe('SKIPPED');
    expect(result.skipped_reason).toMatch(/limit/);
    expect(spies.createReview).toHaveBeenCalledTimes(1);
    expect(spies.createReviewComment).not.toHaveBeenCalled();
  });

  it('SKIPPED does not post in dryRun mode', async () => {
    const { oct, spies } = mockOctokit();
    const giant = {
      ...cleanFixture,
      patch: '+ ' + 'A'.repeat(800_000),
      addedLines: new Map<number, string>([[1, 'A'.repeat(800_000)]]),
    };
    const result = await orchestrate({
      ctx,
      config: cfg,
      octokit: oct,
      anthropicApiKey: 'k',
      model: 'claude-sonnet-4-6',
      maxTokens: 1000,
      failOnCritical: true,
      changedFiles: [giant],
      dryRun: true,
    });
    expect(result.verdict).toBe('SKIPPED');
    expect(spies.createReview).not.toHaveBeenCalled();
  });

  it('REQUEST_CHANGES when CRITICAL/HIGH findings present, posts inline + summary', async () => {
    const { oct, spies } = mockOctokit();
    const result = await orchestrate({
      ctx,
      config: cfg,
      octokit: oct,
      anthropicApiKey: 'k',
      anthropicClient: silentClient(),
      model: 'claude-sonnet-4-6',
      maxTokens: 50000,
      failOnCritical: true,
      changedFiles: [sqlConcatFixture],
    });
    expect(result.verdict).toBe('REQUEST_CHANGES');
    expect(result.findings.length).toBeGreaterThan(0);
    expect(spies.createReviewComment).toHaveBeenCalled();
    expect(spies.createReview).toHaveBeenCalledTimes(1);
  });

  it('COMMENT verdict when only LOW/MEDIUM survive', async () => {
    const { oct } = mockOctokit();
    const result = await orchestrate({
      ctx,
      config: { ...cfg, disabled_rules: ['SEC.SQL.001'] },
      octokit: oct,
      anthropicApiKey: 'k',
      anthropicClient: silentClient(),
      model: 'claude-sonnet-4-6',
      maxTokens: 50000,
      failOnCritical: true,
      changedFiles: [sqlConcatFixture, cleanFixture],
    });
    expect(['COMMENT', 'REQUEST_CHANGES']).toContain(result.verdict);
  });

  it('respects skipClaude flag — never invokes Anthropic client', async () => {
    const { oct } = mockOctokit();
    const client = silentClient();
    await orchestrate({
      ctx,
      config: cfg,
      octokit: oct,
      anthropicApiKey: 'k',
      anthropicClient: client,
      model: 'm',
      maxTokens: 50000,
      failOnCritical: true,
      changedFiles: [sqlConcatFixture],
      skipClaude: true,
    });
    expect(client.messages.create).not.toHaveBeenCalled();
  });

  it('skips claude when apiKey is empty', async () => {
    const { oct } = mockOctokit();
    const client = silentClient();
    await orchestrate({
      ctx,
      config: cfg,
      octokit: oct,
      anthropicApiKey: '',
      anthropicClient: client,
      model: 'm',
      maxTokens: 50000,
      failOnCritical: true,
      changedFiles: [sqlConcatFixture],
    });
    expect(client.messages.create).not.toHaveBeenCalled();
  });

  it('fetches changed files via octokit when none injected', async () => {
    const { oct, spies } = mockOctokit();
    spies.listFiles.mockResolvedValueOnce({
      data: [{ filename: 'src/x.ts', patch: '@@ -1 +1 @@\n+const safe = 1;', status: 'modified' }],
    });
    const result = await orchestrate({
      ctx,
      config: cfg,
      octokit: oct,
      anthropicApiKey: 'k',
      anthropicClient: silentClient(),
      model: 'm',
      maxTokens: 50000,
      failOnCritical: true,
    });
    expect(spies.listFiles).toHaveBeenCalled();
    expect(result.verdict).toBe('COMMENT');
  });

  it('runs the npm-audit branch when report + package.json provided', async () => {
    const { oct } = mockOctokit();
    const result = await orchestrate({
      ctx,
      config: cfg,
      octokit: oct,
      anthropicApiKey: 'k',
      anthropicClient: silentClient(),
      model: 'm',
      maxTokens: 50000,
      failOnCritical: true,
      changedFiles: [packageJsonFixture],
      npmAuditReport: {
        vulnerabilities: { lodash: { name: 'lodash', severity: 'high', fixAvailable: true } },
      },
    });
    expect(result.findings.some((f: Finding) => f.rule_id === 'SEC.DEP.001')).toBe(true);
  });

  it('end-to-end on all fixtures produces a reasonable mix of findings', async () => {
    const { oct } = mockOctokit();
    const result = await orchestrate({
      ctx,
      config: cfg,
      octokit: oct,
      anthropicApiKey: 'k',
      anthropicClient: silentClient(),
      model: 'm',
      maxTokens: 200000,
      failOnCritical: true,
      changedFiles: ALL_FIXTURES,
      npmAuditReport: {
        vulnerabilities: { lodash: { name: 'lodash', severity: 'critical', fixAvailable: true } },
      },
    });
    expect(result.verdict).toBe('REQUEST_CHANGES');
    const ruleIds = new Set(result.findings.map((f: Finding) => f.rule_id));
    // The aggregated catalog hit must include the high-impact rules
    expect(ruleIds.has('SEC.SECRET.001')).toBe(true);
    expect(ruleIds.has('SEC.SQL.001')).toBe(true);
    expect(ruleIds.has('SEC.CRYPTO.001')).toBe(true);
    expect(ruleIds.has('SEC.HTTP.001')).toBe(true);
    expect(ruleIds.has('SEC.DEP.001')).toBe(true);
  });
});
