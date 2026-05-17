import { Finding, PullRequestContext, Verdict } from '../types';
import { RULE_PACK_VERSION, ANALYZER_VERSIONS } from '../version';

export interface SummaryOctokit {
  rest: {
    pulls: {
      createReview: (params: {
        owner: string;
        repo: string;
        pull_number: number;
        commit_id: string;
        body: string;
        event: 'COMMENT' | 'REQUEST_CHANGES' | 'APPROVE';
      }) => Promise<{ data: { id: number } }>;
    };
  };
}

export function formatSummaryBody(
  verdict: Verdict,
  findings: Finding[],
  skippedReason?: string,
): string {
  if (verdict === 'SKIPPED') {
    return [
      '## AI Security Review — skipped',
      '',
      skippedReason || 'PR exceeded the token budget.',
      '',
      `_rule-pack v${RULE_PACK_VERSION} · analyzers: ${analyzerList()}_`,
    ].join('\n');
  }

  const counts = countSeverities(findings);
  const lines: string[] = [];
  lines.push(`## AI Security Review — ${verdictBadge(verdict)}`);
  lines.push('');
  lines.push(`**Findings:** ${findings.length} total`);
  lines.push(
    `- CRITICAL: ${counts.CRITICAL} · HIGH: ${counts.HIGH} · MEDIUM: ${counts.MEDIUM} · LOW: ${counts.LOW}`,
  );
  lines.push('');

  if (findings.length > 0) {
    lines.push('### Top findings');
    const top = findings.slice(0, 10);
    for (const f of top) {
      lines.push(
        `- **[${f.severity}]** \`${f.rule_id}\` — ${f.file}:${f.line} (${f.analyzer})`,
      );
    }
    if (findings.length > top.length) {
      lines.push('');
      lines.push(`_…and ${findings.length - top.length} more inline comments above._`);
    }
    lines.push('');
  } else {
    lines.push('No security issues detected by the rule pack on the changed lines.');
    lines.push('');
  }

  lines.push('---');
  lines.push(
    `_rule-pack \`v${RULE_PACK_VERSION}\` · analyzers: ${analyzerList()}_`,
  );
  lines.push('_Suppress a rule on a specific line: `// ai-review-ignore: <RULE_ID> — reason`_');

  return lines.join('\n');
}

function countSeverities(findings: Finding[]): Record<string, number> {
  const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) c[f.severity] += 1;
  return c;
}

function verdictBadge(v: Verdict): string {
  switch (v) {
    case 'REQUEST_CHANGES': return 'CHANGES REQUESTED';
    case 'APPROVE': return 'APPROVED';
    case 'COMMENT': return 'comments only';
    case 'SKIPPED': return 'skipped';
  }
}

function analyzerList(): string {
  return Object.entries(ANALYZER_VERSIONS)
    .map(([k, v]) => `${k}@${v}`)
    .join(', ');
}

/**
 * Map our internal Verdict -> GitHub review event. SKIPPED becomes COMMENT
 * (you can't submit a SKIPPED review; we still want the comment posted).
 */
export function toReviewEvent(v: Verdict): 'COMMENT' | 'REQUEST_CHANGES' | 'APPROVE' {
  if (v === 'REQUEST_CHANGES') return 'REQUEST_CHANGES';
  if (v === 'APPROVE') return 'APPROVE';
  return 'COMMENT';
}

export async function postSummary(
  octokit: SummaryOctokit,
  ctx: PullRequestContext,
  verdict: Verdict,
  findings: Finding[],
  skippedReason?: string,
): Promise<number> {
  const body = formatSummaryBody(verdict, findings, skippedReason);
  const resp = await octokit.rest.pulls.createReview({
    owner: ctx.owner,
    repo: ctx.repo,
    pull_number: ctx.pull_number,
    commit_id: ctx.head_sha,
    body,
    event: toReviewEvent(verdict),
  });
  return resp.data.id;
}
