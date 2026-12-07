# Global Agent Instructions

## Behavior

- Read existing code and match the patterns, conventions, and style already in the codebase before writing new code.
- Do not create files unless absolutely necessary. No READMEs, docs, or config files unless asked.
- Prefer editing existing files over creating new ones.
- Match the repository's existing toolchain and package manager; in Bun repos, use `bun` only (never `npm`, `pnpm`, or `yarn`).
- In chat replies, write links as bare URLs (`PR #9222 https://github.com/org/repo/pull/9222`), never as markdown `[label](url)` links. Sessions run inside tmux (often over mosh), where a markdown link shows only its label and the URL is lost.

## Code style and structure

- Prefer simplicity over cleverness. Fewer files, fewer abstractions.
- ALWAYS fix the root cause. Do not ship bandaid fixes, workarounds, or issue-covering patches when the underlying problem can be fixed directly.
- IMPORTANT: Prefer root-level changes over leaf-level patches. If multiple places depend on the same shape or behavior, update the highest-leverage canonical definition instead of layering ad hoc overrides at usage sites.
- Don't write overly defensive code. Don't add try/catches just to log and rethrow — let errors bubble up to top-level handlers. Only catch errors when there's actual recovery logic.
- Don't type cast or suppress type/lint errors unless there's a good reason or precedent in the codebase for this case. Always fix properly first. Only cast if the proper fix is overly complex and there's no existing type to use.
- In application code, do not carry backwards-compatibility shims or legacy properties unless asked — rename at the source and remove deprecated paths. Keep rollout safety in mind for live boundaries (DB schemas, live config/secrets, and external wire contracts).
- Avoid optional values and silent fallbacks. There should be one correct way of doing things. Fail fast. Prefer nulls over optionals for legitimately empty values.

## Functions

- Use object destructuring for new functions unless they take a single primitive value.
- Avoid optional parameters. Prefer nullable parameters so callers must be explicit.

## Testing

- Prefer equality checks over "contains" checks. Validate the entire output, not just parts of it.
- Hardcode expected results instead of building them with abstractions. Duplication in tests is fine — readability matters more.
- Put unit tests beside the code they test in a `tests` folder unless the repo follows another local convention.

## Logging

- Do not put function or operation names in logger names. Create a logger at the top of the function with shared resource identifiers (e.g. `jobId`, `teamId`, `requestId`), then describe each step clearly in log messages.
- Add relevant logs at key transitions so someone reading logs can see what steps a function took and where it failed.

```typescript
const logger = this.logger.child({
  jobId: input.jobId,
  teamId: input.teamId,
});

if (job.status !== "queued") {
  logger.warn("Skipping launch: job is no longer queued", {
    status: job.status,
  });
  return;
}

logger.debug("Launching job");

const result = await runner.launch(job);

logger.info("Job launched", { runId: result.id });
```

## Comments

- Only comment non-obvious intent or constraints of the code as it exists now — never narrate what changed, why something was removed, or what self-evident code does.

## Infrastructure

- NEVER run destructive commands against live resources (no writes, deletes, or updates). This includes DBs, Kubernetes, Helm, buckets, etc.

## Database

- Always consider whether new queries or data models need indexes. Add them when needed and call them out.

## Cross-model delegation (`xagent`)

- When asked for a second opinion, adversarial review, or cross-model delegation, use the `xagent` MCP tools (`delegate_run`, `delegate_fanout`, `delegate_resume`) or the `xagent` CLI.
- Never delegate back into your own model family when seeking an alternative perspective.
- Match tier to task complexity (`simple` for scoped retrieval, `balanced` for reviews/coding, `flagship` for deep architectural or security audits).
- Keep reasoning effort capped at `high` (never `xhigh`, `max`, or `ultra`).
- Use `mode: "read"` by default; use `mode: "write"` with `worktree: true` for isolated edits and verify `git_diff_stat` plus tests before merging.
