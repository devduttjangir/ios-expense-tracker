---
description: Check readiness, commit with the team's message style, push the feature branch, and open a pull request to the base branch. Asks before every write action.
argument-hint: [optional: commit message override]
---

# /open-pr

Take the local branch to an open PR. Every write action (commit, push, create PR) needs the user's explicit
yes in this conversation. Follow `rules/workflow.md`. Read `.claude/toolkit.config.json` first.

Optional message override: `$ARGUMENTS`.

## Step 1: Check readiness

Stop and report if any of these fail. Do not work around them.

1. **Branch**: not the base branch, and not a detached HEAD. Branch from `vcs.baseBranch` only.
2. **Tests**: run `commands.test` (or `commands.testChanged` if the full suite is too slow). It must pass.
   If it has not been run in this session, run it now.
3. **Lint and build**: run `commands.lint` and `commands.build` if they are configured. Both must pass.
4. **Review**: find the latest review under `paths.reviewDocsDir` for this branch. If there is none, recommend
   `/review-code` first. If it has findings at a severity in `review.blockingSeverities`, check whether they were
   fixed. Any that were not fixed block the PR.
5. **Scope**: run `git status --porcelain`. Every change must belong to this story. Flag stray files such as
   logs, `.env` files, or editor state, and do not stage them.
6. **Secrets**: scan the staged diff for credential-shaped strings (keys, tokens, connection strings, private
   key blocks). Stop if you find any.

## Step 2: Propose the commit

1. Stage the files that belong to this change by name. Do not use `git add -A` blindly.
2. Build the message from `vcs.commitStyle`:
   - `conventional`: `type(scope): summary`, for example `feat(orders): paginate order history`
   - `ticket-prefix`: `<KEY>: summary`
   - `free`: a short imperative summary
   Add a body if the change needs explaining. Add a co-author trailer only if `vcs.coAuthorTrailer` is true.
3. Show the staged file list and the message. Ask: "Commit with this message and push? (yes / edit / no)".

## Step 3: Commit and push

After a yes:
1. Commit.
2. Push with `git push -u origin <branch>`. Never use `--force`. If the push is rejected, stop and report it.

## Step 4: Open the PR

1. Build the PR title from the commit summary, or from the story title if that is clearer.
2. Build the description from `.claude/extensions/pr-template.md` if it exists. Otherwise use this default:

```markdown
## Summary
<what changed and why, in two to four sentences>

## Story
<link or key>

## Changes
- <bulleted, by area>

## Testing
- <what was run and the result>

## Risk and rollback
<data, config, API, or migration impact; how to revert; or "Low risk, straightforward revert">
```

3. Show the title, base branch, and description. Ask for confirmation.
4. After a yes, create the PR against `vcs.baseBranch`. For `github`, use `gh pr create --base <base> --title ... --body-file ...`.
   Write the body to a temporary file so that quoting does not break it.
5. Report the PR URL.

## Output

```
✅ Committed <sha> on <branch>
✅ Pushed to origin/<branch>
✅ PR opened: <url>  (base: <base>)
```

If any step was not run, say which one and why.
