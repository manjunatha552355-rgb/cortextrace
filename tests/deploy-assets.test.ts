// The deployment files are what customers copy. Cortextrace publishes no npm package and no container image, so none of them
// may fetch one by a bare name: whoever registers that name would run code in the customer's CI job or cluster.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deploy assets: nothing is installed or pulled under an unclaimed cortextrace name', () => {
  const root = new URL('../deploy', import.meta.url);
  for (const f of readdirSync(root, { recursive: true, withFileTypes: true })) {
    if (!f.isFile()) continue;
    const text = readFileSync(join(f.parentPath, f.name), 'utf8');
    assert.doesNotMatch(text, /\b(?:npx|npm (?:i|install|exec))\b[^\n]*\bcortextrace\b/, f.name);
    assert.doesNotMatch(text, /^\s*(?:- )?(?:image|repository):\s*["']?cortextrace\//m, f.name);
    assert.doesNotMatch(text, /npm ci[^\n]*--omit=dev/, `${f.name}: the runtime dependencies are listed with the dev dependencies`);
  }
  assert.match(read('deploy/docker-compose.yml'), /pull_policy: \$\{CORTEXTRACE_PULL_POLICY:-build\}/);
});

test('deploy assets: the GitHub action never pastes an input into its script', () => {
  const a = parse(read('deploy/ci/github-action/action.yml'));
  for (const s of a.runs.steps) assert.doesNotMatch(s.run ?? '', /\$\{\{/);
  assert.equal(a.runs.steps.at(-1).env.CORTEXTRACE_RUN, '${{ inputs.run }}');
});

test('deploy assets: the GitLab template pins the tag of this version', () => {
  const t = parse(read('deploy/ci/gitlab-ci-template.yml'))['.cortextrace'];
  assert.equal(t.variables.CORTEXTRACE_REF, `v${JSON.parse(read('package.json')).version}`);
  assert.ok(t.before_script.every((l: unknown) => typeof l === 'string'));
});
