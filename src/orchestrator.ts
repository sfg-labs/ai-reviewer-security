import { ChangedFile, Finding, PullRequestContext, ReviewerConfig, RunResult } from './types';
import { totalTokens } from './diff';
import { fetchChangedFiles, filterScannable, OctokitLike } from './github/pr-diff';
import { postInlineComments, InlinePostingOctokit } from './github/post-inline';
import { postSummary, SummaryOctokit } from './github/post-summary';
import { runSemgrep } from './tools/semgrep';
import { runGitleaks } from './tools/gitleaks';
import { runNpmAudit } from './tools/npm-audit';
import { runRbac } from './tools/rbac';
import { runClaudeReasoner, AnthropicClient } from './claude/reasoner';
import { aggregate, computeVerdict } from './aggregator';
import { RULE_PACK_VERSION } from './version';

export interface OrchestrateOptions {
  ctx: PullRequestContext;
  config: ReviewerConfig;
  octokit: OctokitLike & InlinePostingOctokit & SummaryOctokit;
  anthropicClient?: AnthropicClient;
  anthropicApiKey: string;
  model: string;
  maxTokens: number;
  failOnCritical: boolean;
  /** Pre-loaded npm-audit report (the action loads this via `npm audit --json`). */
  npmAuditReport?: unknown;
  /** Inject changed files directly (used by tests; otherwise fetched from octokit). */
  changedFiles?: ChangedFile[];
  /** Skip the Claude reasoner — used by tests / cheap mode. */
  skipClaude?: boolean;
  /** Skip posting (dry-run). */
  dryRun?: boolean;
}

/**
 * Top-level pipeline. Returns a structured result. The action wrapper
 * (runner.ts) translates this into action outputs + process exit code.
 */
export async function orchestrate(opts: OrchestrateOptions): Promise<RunResult> {
  const files = opts.changedFiles ?? (await fetchChangedFiles(opts.octokit, opts.ctx));
  const scannable = filterScannable(files);

  // Token-budget guard — polite skip per spec
  const tokens = totalTokens(scannable);
  if (tokens > opts.maxTokens) {
    const reason = `PR is ${tokens.toLocaleString()} tokens (limit ${opts.maxTokens.toLocaleString()}). Review skipped; add ai-review.yml \`max_tokens\` override to raise the cap.`;
    if (!opts.dryRun) {
      await postSummary(opts.octokit, opts.ctx, 'SKIPPED', [], reason);
    }
    return {
      verdict: 'SKIPPED',
      findings: [],
      summary: reason,
      rule_pack_version: RULE_PACK_VERSION,
      skipped_reason: reason,
    };
  }

  // Static analyzers
  const staticFindings: Finding[] = [
    ...runSemgrep(scannable),
    ...runGitleaks(scannable),
    ...runRbac(scannable),
    ...runNpmAudit(
      scannable,
      (opts.npmAuditReport as Parameters<typeof runNpmAudit>[1]) ?? null,
    ),
  ];

  // Claude reasoner over the same chunks (skips when no API key or skip flag)
  let claudeFindings: Finding[] = [];
  if (!opts.skipClaude && opts.anthropicApiKey) {
    claudeFindings = await runClaudeReasoner({
      files: scannable,
      existing: staticFindings,
      model: opts.model,
      apiKey: opts.anthropicApiKey,
      client: opts.anthropicClient,
    });
  }

  const all = [...staticFindings, ...claudeFindings];
  const final = aggregate(all, opts.config);
  const verdict = computeVerdict(final, opts.failOnCritical);

  if (!opts.dryRun) {
    await postInlineComments(opts.octokit, opts.ctx, final);
    await postSummary(opts.octokit, opts.ctx, verdict, final);
  }

  return {
    verdict,
    findings: final,
    summary: `verdict=${verdict} findings=${final.length}`,
    rule_pack_version: RULE_PACK_VERSION,
  };
}
