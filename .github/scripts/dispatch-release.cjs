async function dispatchRelease({
  github,
  repo,
  tag,
  sha,
  log = console.log,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  attempts = 451,
}) {
  // Tag-scoped Actions caches are isolated. Run the same build job on the
  // default branch, while passing the tag and its already verified commit.
  const { data } = await github.rest.actions.createWorkflowDispatch({
    ...repo,
    workflow_id: 'release.yml',
    ref: 'main',
    inputs: { tag, source_sha: sha },
    headers: { 'X-GitHub-Api-Version': '2026-03-10' },
  });
  const run_id = data?.workflow_run_id;
  if (!Number.isSafeInteger(run_id) || run_id <= 0) {
    throw new Error(`Could not identify the build for ${tag}`);
  }
  const url = `https://github.com/${repo.owner}/${repo.repo}/actions/runs/${run_id}`;
  log(`Building ${tag} on main: ${url}`);
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const { data: run } = await github.rest.actions.getWorkflowRun({ ...repo, run_id });
    if (run.status === 'completed') {
      if (run.conclusion !== 'success') {
        throw new Error(`Release build ended with ${run.conclusion}: ${url}`);
      }
      log(`Release build succeeded: ${url}`);
      return run;
    }
    if (attempt + 1 < attempts) await sleep(20_000);
  }
  throw new Error(`Timed out waiting for the release build: ${url}`);
}

module.exports = { dispatchRelease };
