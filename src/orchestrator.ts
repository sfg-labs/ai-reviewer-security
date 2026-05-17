import { ChangedFile, Finding, PullRequestContext, ReviewerConfig, RunResult } from './types';
import { totalTokens } from './diff';
import { fetchChangedFiles, filterScannable, OctokitLike } from './github/pr-diff';
import { postInlineComments, InlinePostingOctokit } from './github/post-inline';
import { postSummary, SummaryOctokit } from './github/post-summary';
import { runSemgrep } from './tools/semgrep';
import { runGitleaks } from './tools/gitleaks';
import { runNpmAudit } from './tools/npm-audit';
import { runRbac } from './tools/rbac';
import { aggregate, computeVerdict } from './aggregator';
import { RULE_PACK_VERSION } from './version';

export interface OrchestrateOptions {
  ctx: PullRequestContext;
  config: ReviewerConfig;
  octokit: OctokitLike & InlinePostingOctokit & SummaryOctokit;
  maxTokens: number;
  failOnCritical: boolean;
  /** Pre-loaded npm-audit report (the action loads this via `npm audit --json`). */
  npmAuditReport?: unknown;
  /** Inject changed files directly (used by tests; otherwise fetched from octokit). */
  changedFiles?: ChangedFile[];
  /** Skip posting (dry-run). */
  dryRun?: boolean;
}

/**
 * Top-level pipeline. Returns a structured result. The action wrapper
 * (runner.ts) translates this into action outputs + process exit code.
 *
 * Deterministic-only: findings come exclusively from static analyzers
 * (semgrep, gitleaks, npm-audit, RBAC AST checks). No LLM call.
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

  // Static analyzers — the only source of findings
  const staticFindings: Finding[] = [
    ...runSemgrep(scannable),
    ...runGitleaks(scannable),
    ...runRbac(scannable),
    ...runNpmAudit(
      scannable,
      (opts.npmAuditReport as Parameters<typeof runNpmAudit>[1]) ?? null,
    ),
  ];

  const final = aggregate(staticFindings, opts.config);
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
