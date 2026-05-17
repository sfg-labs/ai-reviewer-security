import { Finding, PullRequestContext } from '../types';

/**
 * Octokit interface for inline review comments.
 */
export interface InlinePostingOctokit {
  rest: {
    pulls: {
      createReviewComment: (params: {
        owner: string;
        repo: string;
        pull_number: number;
        commit_id: string;
        path: string;
        body: string;
        line: number;
        side: 'RIGHT';
      }) => Promise<{ data: { id: number } }>;
    };
  };
}

export function formatInlineBody(f: Finding): string {
  return [
    `**[${f.severity}] ${f.rule_id}** (confidence ${f.confidence.toFixed(2)} · analyzer: \`${f.analyzer}\`)`,
    '',
    f.explanation,
    '',
    `**Fix:** ${f.remediation}`,
    '',
    `[Rule details](${f.citation_url}) · rule-pack \`v${f.rule_pack_version}\``,
    '',
    `<!-- ai-reviewer-security:${f.rule_id}:v${f.rule_pack_version} -->`,
  ].join('\n');
}

/**
 * Post inline comments for each finding. Failures are caught per-comment so
 * one bad path doesn't abort the entire review.
 */
export async function postInlineComments(
  octokit: InlinePostingOctokit,
  ctx: PullRequestContext,
  findings: Finding[],
): Promise<{ posted: number; failed: number }> {
  let posted = 0;
  let failed = 0;
  for (const f of findings) {
    try {
      await octokit.rest.pulls.createReviewComment({
        owner: ctx.owner,
        repo: ctx.repo,
        pull_number: ctx.pull_number,
        commit_id: ctx.head_sha,
        path: f.file,
        body: formatInlineBody(f),
        line: f.line,
        side: 'RIGHT',
      });
      posted += 1;
    } catch {
      failed += 1;
    }
  }
  return { posted, failed };
}
