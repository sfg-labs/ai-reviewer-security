import { ChangedFile } from './types';

/**
 * Parse a unified-diff `patch` field (as returned by the GitHub API) into a
 * map of post-image line numbers -> raw source line content (the added line,
 * without the leading `+`).
 *
 * Only lines added in the PR are returned — context + deletions are skipped
 * so analyzers operate only on what the author introduced.
 */
export function parseAddedLines(patch: string | undefined): Map<number, string> {
  const out = new Map<number, string>();
  if (!patch) return out;

  const lines = patch.split('\n');
  let newLine = 0;

  for (const line of lines) {
    if (line.startsWith('@@')) {
      // @@ -a,b +c,d @@
      const m = /\+([0-9]+)(?:,[0-9]+)?/.exec(line);
      if (m) newLine = parseInt(m[1], 10);
      continue;
    }
    if (line.startsWith('+++') || line.startsWith('---')) continue;

    if (line.startsWith('+')) {
      out.set(newLine, line.slice(1));
      newLine += 1;
    } else if (line.startsWith('-')) {
      // deletion — no advance
    } else {
      // context line — advances post-image
      newLine += 1;
    }
  }

  return out;
}

/**
 * Estimate token count from raw text. Uses a conservative 4-chars-per-token
 * heuristic (Claude tokenizer is ~3.5-4 chars/token for English+code).
 */
export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

/**
 * Aggregate token estimate across all changed files (patch + filename).
 */
export function totalTokens(files: ChangedFile[]): number {
  let n = 0;
  for (const f of files) {
    n += estimateTokens(f.filename);
    n += estimateTokens(f.patch || '');
  }
  return n;
}

/**
 * Helper: turn a raw octokit changed-file object into our ChangedFile shape.
 */
export function toChangedFile(raw: {
  filename: string;
  patch?: string;
  status?: string;
  additions?: number;
  deletions?: number;
}): ChangedFile {
  const patch = raw.patch || '';
  return {
    filename: raw.filename,
    patch,
    status: (raw.status as ChangedFile['status']) || 'modified',
    additions: raw.additions ?? 0,
    deletions: raw.deletions ?? 0,
    addedLines: parseAddedLines(patch),
  };
}
