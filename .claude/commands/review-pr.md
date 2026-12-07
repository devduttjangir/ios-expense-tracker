---
description: Review an existing pull request against the team rubric and the story's acceptance criteria. Drafts inline comments; posts them only after the user approves.
argument-hint: <pr-number-or-url>
---

# /review-pr

Review a pull request as a careful peer reviewer. Follow `rules/review-rubric.md` and `rules/workflow.md`.
Read `.claude/toolkit.config.json` first.

Input: `$ARGUMENTS` is a PR number or URL. If it is empty, stop and ask for one.

## Step 1: Fetch the PR

Use the VCS provider in `vcs.provider`. For `github`, use the `gh` CLI:
- `gh pr view <pr> --json number,title,body,author,baseRefName,headRefName,files,url`
- `gh pr diff <pr>`
- existing review comments and threads, so you do not repeat a point someone already made

For any other provider, ask the user to paste the diff and description, or use the provider's MCP server if one is configured.

Check that `baseRefName` matches `vcs.baseBranch`. If it does not, say so; the PR may target the wrong branch.

## Step 2: Check the PR description

- Does the description link the story, and does it match the story's acceptance criteria?
- Does it list testing that was done? Note anything it claims that the diff contradicts.
- Is there a rollback or risk note for anything that changes data, configuration, or public APIs?

## Step 3: Review the code

Read each changed file in context, as in `/review-code`. Apply `rules/review-rubric.md`, then
`extensions/review-checklist.md` if it exists. Keep only findings that pass the evidence bar.

## Step 4: Draft the review

Present the review in this shape:

```
PR #<n> — <title>  (<author>: <head> → <base>)

── Summary ──
<two or three sentences: what the PR does, and whether it is ready>

── Findings ──
[SEVERITY] category · path/file.ext:line
  <comment text, written as a colleague would write it>

── Already discussed ──
<points from existing threads that still apply>

── Verdict ──
REQUEST CHANGES | APPROVE | COMMENT
```

Write each inline comment as a suggestion to a colleague, not a verdict on the author. Say what the problem is,
why it matters, and what would fix it.

Save the draft to `<paths.reviewDocsDir>/pr-<n>.md`.

## Step 5: Post, only with approval

Do not post anything yet. Ask: "Post these N comments and the verdict to PR #<n>? (yes / edit / no)".

Post only after an explicit yes. Post inline comments with `gh api` or the provider's equivalent. Post the
summary and verdict last. If a comment cannot be anchored to a line in the diff, put it in the summary instead.

Never approve or request changes on the user's behalf without this confirmation.

Phase marker: `✅ PR REVIEW: <verdict>, <n> findings (posted: yes | no)`
