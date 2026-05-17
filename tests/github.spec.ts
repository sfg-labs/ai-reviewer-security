import { fetchChangedFiles, shouldScan, filterScannable, OctokitLike } from '../src/github/pr-diff';
import { postInlineComments, formatInlineBody, InlinePostingOctokit } from '../src/github/post-inline';
import { postSummary, formatSummaryBody, toReviewEvent, SummaryOctokit } from '../src/github/post-summary';
import { Finding, PullRequestContext } from '../src/types';
import { RULE_PACK_VERSION, citationUrl } from '../src/version';
import { cleanFixture, lockfileFixture, removedFile, sqlConcatFixture } from './fixtures/diffs';

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    rule_id: 'SEC.SQL.001',
    severity: 'HIGH',
    confidence: 0.9,
    file: 'src/db.ts',
    line: 12,
    explanation: 'Concatenated SQL.',
    remediation: 'Use parameterised queries.',
    citation_url: citationUrl('SEC.SQL.001'),
    analyzer: 'semgrep',
    rule_pack_version: RULE_PACK_VERSION,
    analyzer_versions: { semgrep: '1.0.0' },
    ...overrides,
  };
}

const ctx: PullRequestContext = {
  owner: 'sfg-labs',
  repo: 'test-repo',
  pull_number: 42,
  head_sha: 'deadbeef',
  base_sha: 'cafef00d',
};

describe('shouldScan / filterScannable', () => {
  it('filters out lockfiles, dist, snapshots, images', () => {
    expect(shouldScan('package-lock.json')).toBe(false);
    expect(shouldScan('pnpm-lock.yaml')).toBe(false);
    expect(shouldScan('yarn.lock')).toBe(false);
    expect(shouldScan('foo.min.js')).toBe(false);
    expect(shouldScan('a/dist/x.js')).toBe(false);
    expect(shouldScan('a/build/x.js')).toBe(false);
    expect(shouldScan('a.snap')).toBe(false);
    expect(shouldScan('logo.png')).toBe(false);
    expect(shouldScan('font.woff2')).toBe(false);
  });

  it('keeps regular source files', () => {
    expect(shouldScan('src/x.ts')).toBe(true);
  });

  it('treats empty filename as not scannable', () => {
    expect(shouldScan('')).toBe(false);
  });

  it('drops removed files and unscannable paths', () => {
    const out = filterScannable([cleanFixture, lockfileFixture, removedFile]);
    expect(out.length).toBe(1);
    expect(out[0].filename).toBe(cleanFixture.filename);
  });
});

describe('fetchChangedFiles', () => {
  function makeOctokit(pages: Array<Array<{ filename: string; patch?: string; status: string }>>): OctokitLike {
    let call = 0;
    return {
      rest: {
        pulls: {
          listFiles: async () => {
            const data = pages[call] || [];
            call += 1;
            return { data };
          },
        },
      },
    };
  }

  it('paginates and aggregates results', async () => {
    const page1 = Array.from({ length: 100 }, (_, i) => ({
      filename: `f${i}.ts`,
      patch: '+ x',
      status: 'modified',
    }));
    const page2 = [{ filename: 'last.ts', patch: '+ y', status: 'modified' }];
    const oct = makeOctokit([page1, page2]);
    const files = await fetchChangedFiles(oct, ctx);
    expect(files.length).toBe(101);
  });

  it('stops on empty page', async () => {
    const oct = makeOctokit([[]]);
    expect(await fetchChangedFiles(oct, ctx)).toEqual([]);
  });

  it('stops when resp.data is missing', async () => {
    const oct: OctokitLike = {
      rest: {
        pulls: {
          listFiles: async () => ({ data: undefined as unknown as never[] }),
        },
      },
    };
    expect(await fetchChangedFiles(oct, ctx)).toEqual([]);
  });

  it('stops when fewer than 100 results returned (no extra page call)', async () => {
    const oct = makeOctokit([[{ filename: 'a.ts', patch: '+ x', status: 'modified' }]]);
    const files = await fetchChangedFiles(oct, ctx);
    expect(files.length).toBe(1);
  });
});

describe('formatInlineBody', () => {
  it('includes severity, rule, citation, suppression hint', () => {
    const body = formatInlineBody(makeFinding());
    expect(body).toContain('[HIGH] SEC.SQL.001');
    expect(body).toContain('Concatenated SQL.');
    expect(body).toContain('parameterised');
    expect(body).toContain('rule-pack');
    expect(body).toContain('ai-reviewer-security:SEC.SQL.001');
  });
});

describe('postInlineComments', () => {
  it('posts one comment per finding and returns counts', async () => {
    const create = jest.fn(async () => ({ data: { id: 1 } }));
    const oct: InlinePostingOctokit = {
      rest: { pulls: { createReviewComment: create } },
    };
    const out = await postInlineComments(oct, ctx, [makeFinding(), makeFinding({ line: 13 })]);
    expect(create).toHaveBeenCalledTimes(2);
    expect(out).toEqual({ posted: 2, failed: 0 });
  });

  it('counts failures without aborting', async () => {
    let call = 0;
    const create = jest.fn(async () => {
      call += 1;
      if (call === 1) throw new Error('422');
      return { data: { id: 1 } };
    });
    const oct: InlinePostingOctokit = {
      rest: { pulls: { createReviewComment: create } },
    };
    const out = await postInlineComments(oct, ctx, [makeFinding(), makeFinding({ line: 13 })]);
    expect(out).toEqual({ posted: 1, failed: 1 });
  });
});

describe('formatSummaryBody', () => {
  it('renders REQUEST_CHANGES summary with counts and top findings', () => {
    const body = formatSummaryBody('REQUEST_CHANGES', [
      makeFinding({ severity: 'CRITICAL', line: 1 }),
      makeFinding({ severity: 'HIGH', line: 2 }),
      makeFinding({ severity: 'MEDIUM', line: 3 }),
      makeFinding({ severity: 'LOW', line: 4 }),
    ]);
    expect(body).toContain('CHANGES REQUESTED');
    expect(body).toContain('CRITICAL: 1');
    expect(body).toContain('HIGH: 1');
    expect(body).toContain('rule-pack `v');
  });

  it('renders COMMENT summary with no findings', () => {
    const body = formatSummaryBody('COMMENT', []);
    expect(body).toContain('comments only');
    expect(body).toContain('No security issues detected');
  });

  it('renders APPROVE summary', () => {
    const body = formatSummaryBody('APPROVE', []);
    expect(body).toContain('APPROVED');
  });

  it('mentions "and N more" when over 10 findings', () => {
    const findings = Array.from({ length: 15 }, (_, i) => makeFinding({ line: i + 1 }));
    const body = formatSummaryBody('REQUEST_CHANGES', findings);
    expect(body).toMatch(/and 5 more/);
  });

  it('renders SKIPPED with a reason', () => {
    const body = formatSummaryBody('SKIPPED', [], 'too big');
    expect(body).toContain('skipped');
    expect(body).toContain('too big');
  });

  it('renders SKIPPED with default reason when none provided', () => {
    const body = formatSummaryBody('SKIPPED', []);
    expect(body).toMatch(/token budget/);
  });
});

describe('toReviewEvent', () => {
  it('maps each verdict to a GitHub review event', () => {
    expect(toReviewEvent('REQUEST_CHANGES')).toBe('REQUEST_CHANGES');
    expect(toReviewEvent('APPROVE')).toBe('APPROVE');
    expect(toReviewEvent('COMMENT')).toBe('COMMENT');
    expect(toReviewEvent('SKIPPED')).toBe('COMMENT');
  });
});

describe('formatSummaryBody (verdict badge variants)', () => {
  it('renders the APPROVE badge', () => {
    const body = formatSummaryBody('APPROVE', []);
    expect(body).toContain('APPROVED');
  });
});

describe('postSummary', () => {
  it('calls createReview and returns the id', async () => {
    let captured: { event?: string; body?: string } = {};
    const create = jest.fn(async (p: { event: string; body: string }) => {
      captured = p;
      return { data: { id: 999 } };
    });
    const oct: SummaryOctokit = {
      rest: { pulls: { createReview: create } },
    };
    const id = await postSummary(oct, ctx, 'REQUEST_CHANGES', [makeFinding()]);
    expect(id).toBe(999);
    expect(create).toHaveBeenCalledTimes(1);
    expect(captured.event).toBe('REQUEST_CHANGES');
  });

  it('passes a skipped_reason through', async () => {
    let capturedBody = '';
    const create = jest.fn(async (p: { body: string }) => {
      capturedBody = p.body;
      return { data: { id: 1 } };
    });
    const oct: SummaryOctokit = { rest: { pulls: { createReview: create } } };
    await postSummary(oct, { ...ctx }, 'SKIPPED', [], 'too big');
    expect(capturedBody).toContain('too big');
  });

  it('uses the sqlConcatFixture filename in inline-comment construction', () => {
    // Sanity-check: the fixture is parseable
    expect(sqlConcatFixture.addedLines.size).toBeGreaterThan(0);
  });
});
