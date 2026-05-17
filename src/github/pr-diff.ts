import { ChangedFile, PullRequestContext } from '../types';
import { toChangedFile } from '../diff';

/**
 * Minimal octokit-shaped interface we need. Kept narrow so tests can mock it
 * trivially without pulling the full @octokit/rest types.
 */
export interface OctokitLike {
  rest: {
    pulls: {
      listFiles: (params: {
        owner: string;
        repo: string;
        pull_number: number;
        per_page?: number;
        page?: number;
      }) => Promise<{
        data: Array<{
          filename: string;
          status: string;
          patch?: string;
          additions?: number;
          deletions?: number;
        }>;
      }>;
    };
  };
}

const MAX_PAGES = 30; // 30 * 100 = 3000 files cap (GitHub PR hard limit)

/**
 * Fetch all changed files for a PR, paginating through octokit.
 * Returns a list of ChangedFile records ready for analyzer consumption.
 */
export async function fetchChangedFiles(
  octokit: OctokitLike,
  ctx: PullRequestContext,
): Promise<ChangedFile[]> {
  const all: ChangedFile[] = [];
  for (let page = 1; page <= MAX_PAGES; page += 1) {
    const resp = await octokit.rest.pulls.listFiles({
      owner: ctx.owner,
      repo: ctx.repo,
      pull_number: ctx.pull_number,
      per_page: 100,
      page,
    });
    if (!resp.data || resp.data.length === 0) break;
    for (const f of resp.data) {
      all.push(toChangedFile(f));
    }
    if (resp.data.length < 100) break;
  }
  return all;
}

/**
 * Filter to only files we want to scan (skip lockfiles, generated, binary
 * paths). Keeps analyzer runs fast and noise low.
 */
const SKIP_PATTERNS: RegExp[] = [
  /package-lock\.json$/,
  /pnpm-lock\.yaml$/,
  /yarn\.lock$/,
  /\.min\.(js|css)$/,
  /\/dist\//,
  /\/build\//,
  /\.snap$/,
  /\.(png|jpg|jpeg|gif|svg|ico|woff2?|ttf|otf|pdf|zip|tar|gz)$/i,
];

export function shouldScan(filename: string): boolean {
  if (!filename) return false;
  return !SKIP_PATTERNS.some((re) => re.test(filename));
}

export function filterScannable(files: ChangedFile[]): ChangedFile[] {
  return files.filter((f) => shouldScan(f.filename) && f.status !== 'removed');
}
