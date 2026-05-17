/**
 * GitHub Action entry point. Bundled by ncc -> dist/index.js.
 *
 * This file is excluded from coverage (see jest.config.js) because it is
 * almost pure glue between @actions/core/@actions/github and the
 * orchestrator. The orchestrator is what holds the testable logic.
 */
import * as core from '@actions/core';
import * as github from '@actions/github';
import * as fs from 'fs';
import * as path from 'path';
import { execSync } from 'child_process';

import { orchestrate } from './orchestrator';
import { loadConfig } from './config';
import { PullRequestContext } from './types';
import { RULE_PACK_VERSION } from './version';

async function main(): Promise<void> {
  try {
    const anthropicApiKey = core.getInput('anthropic-api-key', { required: true });
    const githubToken = core.getInput('github-token', { required: true });
    const configPath = core.getInput('config-path') || '.github/ai-review.yml';
    const model = core.getInput('model') || 'claude-sonnet-4-6';
    const maxTokens = parseInt(core.getInput('max-tokens') || '50000', 10);
    const failOnCritical = (core.getInput('fail-on-critical') || 'true').toLowerCase() !== 'false';

    const pr = github.context.payload.pull_request;
    if (!pr) {
      core.warning('No pull_request in context — skipping AI review.');
      core.setOutput('verdict', 'SKIPPED');
      return;
    }

    const ctx: PullRequestContext = {
      owner: github.context.repo.owner,
      repo: github.context.repo.repo,
      pull_number: pr.number,
      head_sha: pr.head.sha,
      base_sha: pr.base.sha,
    };

    const { config, warnings } = loadConfig(configPath);
    for (const w of warnings) core.warning(w);

    const npmAuditReport = await maybeRunNpmAudit();

    const octokit = github.getOctokit(githubToken) as unknown as Parameters<typeof orchestrate>[0]['octokit'];

    const result = await orchestrate({
      ctx,
      config,
      octokit,
      anthropicApiKey,
      model,
      maxTokens,
      failOnCritical,
      npmAuditReport,
    });

    core.setOutput('verdict', result.verdict);
    core.setOutput('findings-count', String(result.findings.length));
    core.setOutput('rule-pack-version', RULE_PACK_VERSION);

    // Action never fails the job for a security verdict — that's the PR's job
    // (the REQUEST_CHANGES review blocks the merge via branch protection).
    core.info(`AI security review complete: ${result.summary}`);
  } catch (err) {
    core.setFailed(`ai-reviewer-security crashed: ${(err as Error).message}`);
  }
}

async function maybeRunNpmAudit(): Promise<unknown> {
  const workspace = process.env.GITHUB_WORKSPACE || process.cwd();
  if (!fs.existsSync(path.join(workspace, 'package.json'))) return null;
  try {
    const out = execSync('npm audit --json --omit=dev', {
      cwd: workspace,
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 16 * 1024 * 1024,
    });
    return JSON.parse(out.toString('utf-8'));
  } catch (err) {
    // npm audit exits 1 when vulns are found — the JSON is still on stdout.
    const e = err as { stdout?: Buffer };
    if (e.stdout) {
      try {
        return JSON.parse(e.stdout.toString('utf-8'));
      } catch {
        return null;
      }
    }
    return null;
  }
}

void main();
