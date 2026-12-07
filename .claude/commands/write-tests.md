---
description: Write and run tests for changed code — happy path, edge cases, errors, and regressions — then re-run related existing tests and lint.
argument-hint: [files or paths; default: files changed vs base branch]
---

# /write-tests

Write tests for the code in scope, run them, and report the result. Follow `rules/testing-standards.md`
and `extensions/test-standards.md` if that file exists. Read `.claude/toolkit.config.json` first.

Scope: `$ARGUMENTS`. If it is empty, use the files changed against the base branch:
`git diff --name-only origin/<vcs.baseBranch>...HEAD` plus any uncommitted changes from `git status --porcelain`.

## Step 1: Work out the test setup

1. Use `commands.testChanged` and `commands.test` from the config. If either is empty, detect it from the
   project manifests, and confirm it with the user.
2. Read two existing tests in the same area. Note the framework, file naming, fixtures, and mocking style.
3. Use `paths.testDirs` to decide where new test files go. Mirror the existing layout.

## Step 2: Find the units to test

For each in-scope file, list its new or changed public units (functions, endpoints, components, classes).
Skip files that contain only configuration, generated code, or constants with no logic, and say so in the report.

## Step 3: Write the tests

For each unit, cover:
1. The happy path.
2. Boundary values.
3. Invalid input.
4. Each error branch, and what the caller observes.
5. A regression test for any bug the change fixes. It must fail on the old code.

Use the `test-writer` agent for large sets of units. Write small sets directly.

## Step 4: Run them

1. Run `commands.testChanged` on the new and changed test files first.
2. If a test fails, decide whether the bug is in the test or the code. Fix the cause. Re-run. Allow three attempts in total. After three, stop and report the failure with your diagnosis. Do not delete the test or weaken its assertion.
3. Find related existing tests. Use Grep for imports of each changed module and for the module's name in test files. Run those.
4. If `commands.test` is fast enough to run in full, run it. Otherwise say you did not run the full suite.

## Step 5: Lint and format

If `commands.lint` or `commands.format` is set, run the check mode on the changed files. Fix issues with the write mode. Re-run to confirm.

## Step 6: Report

```
── Test results ──
New tests:       <passed>/<total> (<files>)
Related tests:   <passed>/<total> (<files>)
Full suite:      <ran / not run: reason>
Lint / format:   <pass / fail / not configured>

── Coverage of changed units ──
| Unit | Happy | Edge | Invalid | Errors | Regression |
|------|-------|------|---------|--------|------------|

── Unresolved ──
<failures after three attempts, with file, assertion, likely cause>
```

If coverage tooling is configured, run it and report the change for the changed files. Do not invent a
coverage threshold. Use the one the project sets.

Phase marker: `✅ TESTS: <n> new, <m> related, <k> failing`

Do not commit.

Extension hook: if `.claude/extensions/test-standards.md` exists, apply it to every step above.
