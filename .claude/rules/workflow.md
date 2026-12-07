---
name: workflow
description: Guardrails for every story, testing, and review command. Applies to all work in this repository.
---

# Workflow guardrails

These rules hold for every core command, even when a command's steps do not repeat them.

## Configuration
- Read `.claude/toolkit.config.json` before doing anything else. Empty values are gaps: detect the
  value from the repository (package manifests, Makefile, CI config), state what you detected, and
  confirm it with the user before relying on it.
- Never assume a branch name, test command, or tracker. Take them from the config.

## Stories and requirements
- A story is the source of truth for scope. Anything you infer that the story does not state is an
  **assumption**. Record it, mark it in code with the language's comment syntax and the keyword
  `ASSUMPTION:`, and list it in the final report.
- Stop before implementing if a blocking dependency is unresolved, and ask the user.

## Git
- Do not commit, push, rebase, or stash without explicit approval from the user in this conversation.
  Approval for one action does not extend to the next.
- Never force-push. Never push directly to the base branch.
- Create feature branches only from the configured base branch.
- Check `git status` before branching. If the tree is dirty, stop and ask.
- Commit messages follow `vcs.commitStyle`. Add a co-author trailer only when `vcs.coAuthorTrailer` is true.

## Data and secrets
- No credentials, tokens, keys, or connection strings in code, tests, logs, or documentation. Tests
  that need credential-shaped input build it at run time or read it from environment variables.
- Database access during analysis is read-only and bounded (`WHERE` and `LIMIT` on every query), if the
  project provides a database tool at all.

## Retries and stopping
- If a test or build still fails after three fix attempts, stop. Report the failure with your best
  diagnosis, and leave the decision to the user.
- If a tool or connector is unavailable, say so, mark that step skipped, and carry on. A missing
  optional connector must not stop the whole workflow.

## Output
- Name files, lines, and tests exactly. Prefer `path/to/file.ext:42` over prose descriptions.
- Do not narrate every step. Report phase results and anything the user must decide.
