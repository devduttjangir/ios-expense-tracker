---
description: Review the current branch's changes against the base branch using the team rubric. Read-only. Produces a severity-ranked findings list and a verdict.
argument-hint: [optional: focus area or path]
---

# /review-code

Review the work on the current branch before it becomes a PR. You are the reviewer. Do not edit code.
Follow `rules/review-rubric.md` and `rules/workflow.md`. Read `.claude/toolkit.config.json` first.

Focus: `$ARGUMENTS` (optional). If given, look hardest at that area, but still report anything blocking elsewhere.

## Step 1: Collect the change

1. `git branch --show-current` and `git status --porcelain`. Note uncommitted work.
2. Determine the base from `vcs.baseBranch`, falling back to `origin/HEAD`.
3. Get the diff: `git diff origin/<base>...HEAD` for committed work, plus `git diff` for uncommitted work.
4. Get the story if one is linked in the branch name or the latest report under `paths.storyDocsDir`. Use its acceptance criteria as the correctness bar.

If the diff is empty, say so and stop.

## Step 2: Read in context

For each changed file, read the changed region **and** the code around it: callers, the function's full body,
and the tests. A diff line is rarely enough to judge a defect.

For changes larger than about 1,500 changed lines, review in groups by module and say that you did.

## Step 3: Apply the rubric

Check each category in `rules/review-rubric.md`. Then, if `.claude/extensions/review-checklist.md` exists, apply
its items as well.

For each candidate finding, check the evidence bar before you keep it:
- a `file:line` reference
- a concrete failure scenario
- a suggested fix, or a plain statement that the fix is a judgement call

Drop anything you cannot verify.

## Step 4: Report

```
══════════════════════════════════════════════════════
REVIEW — <branch> against <base>
Files: <n> | Lines: +<added> −<removed> | Story: <key or none>
══════════════════════════════════════════════════════

── Findings ──

[CRITICAL] <category> · path/file.ext:42
  Summary: <one sentence>
  Scenario: <input or state → wrong result>
  Fix: <suggestion>

[HIGH] …

── Questions (not counted toward verdict) ──
- …

── Acceptance criteria ──
<n> of <m> criteria appear satisfied by the change. Gaps: …

── Verdict ──
REQUEST CHANGES | APPROVE WITH COMMENTS
Blocking findings: <count at severities in review.blockingSeverities>
```

Order findings by severity, then by file. If there are no findings, write "No findings." and give the
verdict as approve.

Optionally save the report to `<paths.reviewDocsDir>/<branch-slug>.md` if the user asks. Otherwise keep it in chat.

Phase marker: `✅ REVIEW COMPLETE: <verdict>, <n> findings`
