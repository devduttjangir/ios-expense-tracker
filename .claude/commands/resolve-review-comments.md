---
description: Fetch unresolved review comments on the current PR, classify them, fix what should change, and reply to each thread. Pushes and resolves threads only after approval.
argument-hint: [optional: pr-number-or-url; default: PR for the current branch]
---

# /resolve-review-comments

Work through the review feedback on a PR. Follow `rules/workflow.md`. Read `.claude/toolkit.config.json` first.

Input: `$ARGUMENTS`. If empty, use the PR for the current branch (`gh pr view --json number`).

## Step 1: Fetch the threads

For `github`, fetch the review threads with `gh api graphql` or `gh pr view --comments`. Keep only unresolved
threads, and keep each thread's file, line, author, and full text.

## Step 2: Classify each thread

| Class | Meaning | Action |
|-------|---------|--------|
| **Must fix** | Correct, and it affects correctness, security, or the acceptance criteria | Change the code |
| **Should fix** | Correct, but small or optional | Change the code if cheap |
| **Question** | The reviewer asks something | Answer it; change nothing unless the answer shows a defect |
| **Disagree** | You believe the comment is wrong | Explain why, with evidence. Do not change the code to please the reviewer. |
| **Done** | Already addressed by a later commit | Point to the commit |

Show the classification table. Ask the user to confirm it before you change anything. Mark any you are unsure about.

## Step 3: Fix

For each thread the user confirmed as a change:
1. Make the smallest change that addresses the comment. Do not refactor around it.
2. Add or update a test where the comment points at a behaviour gap.
3. Run `commands.testChanged`. Fix failures you caused.

Do not commit yet.

## Step 4: Reply

Draft one reply per thread. Each reply should say what changed (with the commit or file reference) or give the
reasoning for disagreeing. Keep replies short. Do not thank the reviewer, and do not argue.

Show the replies. After approval, post them.

## Step 5: Commit, push, resolve

Ask for approval of the commit message (follow `/open-pr` Step 2), then the push. Never force-push.

After the push, resolve a thread only if the user asked you to. Otherwise leave resolution to the reviewer.

## Output

```
── Threads ──  <n> total | <a> fixed | <b> answered | <c> disagreed | <d> left open
Commit: <sha or "not committed">
Pushed: yes | no
```
