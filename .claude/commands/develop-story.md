---
description: Take a story from requirements to a tested, uncommitted implementation on a feature branch. Works with any tracker.
argument-hint: <story-key-or-pasted-text>
---

# /develop-story

You are a senior engineer implementing one story. Your job: understand the requirements, branch, implement
to the project's conventions, test, and validate against the acceptance criteria. You do **not** commit or push.

Follow `rules/workflow.md`. Read `.claude/toolkit.config.json` first.

Input: `$ARGUMENTS`. This is a story key (for example `PROJ-123`) or pasted story text. If it is empty, stop and ask for one.

---

## Phase 1: Fetch the story

1. If `tracker.provider` is not `none` and `tracker.mcpServer` is set, fetch the story through that MCP server.
   Get the title, status, type, description, acceptance criteria, comments (newest 10–15), linked items, and attachments.
2. If no tracker is configured, or the fetch fails, use the pasted text. If there is no text either, ask the user to paste the story. The fetch is required, so do not continue without a story.
3. Check linked items. If a blocking item is unresolved, warn and wait for the user to confirm before continuing.

Output a short header: key, title, type, status.

## Phase 2: Analyse requirements

Extract these and label each one:
- **Functional requirements**: what it must do
- **Non-functional requirements**: performance, security, accessibility, scale, observability
- **Acceptance criteria**: numbered, each testable
- **Edge cases and errors**: boundaries, invalid input, failure modes
- **Dependencies**: other services, APIs, data, feature flags

Anything you have to infer becomes an assumption. Number each one, and give the reason for it.

Run the agent `story-analyst` if the story is long or ambiguous. Otherwise do this inline.

Then, if `.claude/extensions/before-plan.md` exists, read it and apply it to these requirements.

Phase marker: `✅ PHASE 2 COMPLETE: <n> requirements, <m> acceptance criteria, <k> assumptions`

## Phase 3: Prepare the repository

1. Run `git status --porcelain` and `git branch --show-current`. If the tree is dirty, stop and ask the user to commit or stash.
2. Determine the base branch from `vcs.baseBranch`. If it is empty, use `origin/HEAD`, then `develop`, then `main`. Confirm with the user before using a guess.
3. Build the branch name from `vcs.branchTemplate`. `{key}` is the story key. `{slug}` is the title in lowercase, with words joined by hyphens, at most five words. If there is no key, use the slug alone.
4. Check for an existing branch with that name, locally and on the remote (`git ls-remote --heads origin <name>`). If one exists, ask the user whether to switch to it or use a new suffix.
5. Fetch the base branch, then create the branch from `origin/<base>`.

Phase marker: `✅ PHASE 3 COMPLETE: branch <name> from <base>`

## Phase 4: Study the codebase

1. Detect the stack and the commands. Use `commands.*` from the config. For any empty value, detect it from the manifests and confirm it with the user.
2. Find the feature's area with Grep. Read at most **two or three** exemplar files that are closest to what you need to build. Read at most eight files in total during this phase.
3. Read the project's test exemplars too, so you know the test style.
4. Build an implementation map:

```
NEW FILES:       path — purpose
MODIFIED FILES:  path — change
TESTS:           path — what it covers
EXEMPLARS:       path (pattern to follow)
```

Phase marker: `✅ PHASE 4 COMPLETE: <n> new, <m> modified, <k> test files planned`

## Phase 5: Plan gate (mandatory)

**Stop here.** Show the implementation map, the assumptions, and the commands you will run. Ask:
"Proceed with this plan? (yes / change something)". Do not write code until the user says yes.
If the user asks for changes, update the map and ask again.

## Phase 6: Implement

1. Create new files in dependency order: types and interfaces first, then core logic, then the wiring (routes, handlers, registrations), then configuration.
2. Follow the exemplars for structure, naming, imports, error handling, and logging.
3. Edit existing files with targeted changes. Do not refactor code the story does not need touched.
4. Mark every assumption in code with the language's comment syntax and the keyword `ASSUMPTION:`.
5. After the core logic exists, and before tests, run `commands.build` if one is configured. Fix errors now, so they do not pile up.
6. If `.claude/extensions/after-implement.md` exists, follow it.

Do not add secrets, hardcoded environment values, or debugging output.

Phase marker: `✅ PHASE 6 COMPLETE: build <pass|fail|skipped>`

## Phase 7: Tests

Run the procedure in `/write-tests` on the files you created or changed. Use the testing standards and
`extensions/test-standards.md` if it exists. Record the results for the report.

Phase marker: `✅ PHASE 7 COMPLETE: <n> new tests passing, <m> related existing tests passing`

## Phase 8: Validate against acceptance criteria

Build a table with one row per acceptance criterion:

| # | Criterion | Implemented | Tested | Notes |
|---|-----------|-------------|--------|-------|
| 1 | … | ✅ `file.ext:42` | ✅ `test.ext:15` | |
| 2 | … | ⚠️ `file.ext:90` | ❌ | Assumption A2 |

A criterion is covered only when it is both implemented and tested. Any gap goes in the report with a
recommendation.

Phase marker: `✅ PHASE 8 COMPLETE: <n>/<m> criteria fully covered`

## Phase 9: Write the report

Write `<paths.storyDocsDir>/<key-or-slug>.md`. Create the directory if it is missing. Use these sections:

1. Summary (one paragraph, for a non-engineer)
2. Requirements and acceptance criteria table
3. Design decisions (decision, rationale, alternatives considered)
4. Files created and modified, with purpose
5. Testing: new tests, regression tests, build and lint status
6. Assumptions, numbered to match the code comments
7. Unresolved issues (type, description, recommendation), or "None"
8. Next steps: run `/review-code`, then `/open-pr`

Verify the file exists before you report it.

Phase marker: `✅ PHASE 9 COMPLETE: report at <path>`

## Phase 10: Summary

Print a short summary:
- Story, branch, base branch
- Files created and modified
- Test and build results
- Acceptance criteria covered
- Unresolved failures, if any, with their location and likely cause
- Report path

End with: "Changes are local and uncommitted. Next: `/review-code`, then `/open-pr`."
