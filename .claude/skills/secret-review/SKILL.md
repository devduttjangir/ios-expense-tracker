---
name: secret-review
description: |
  Credential leak review expert. ALWAYS invoke this skill when checking commits,
  working changes, or a repository for secrets before a push or pull request.
  Triggers: "check for secrets", "scan for credentials", "any tokens in my
  commits", "secret review". Make sure to use this skill whenever work may expose
  provider tokens or private keys, even if the user only says "check before I
  push". Uses offline pattern matching and masked evidence. Do NOT use for
  application security design (use the security rule) or general PR quality
  review (use the review rubric).
when_to_use: |
  Run after terminal or IDE commits, after conflict resolution, before opening a
  PR, before pushing a branch, or when reviewing untracked working files for
  credentials. The installed secret-guard hook is a required dependency.
allowed-tools: Read Bash(node:*) Bash(bash:*) Bash(git:*)
user-invocable: true
metadata:
  priority: P0
  authored: "2026-09-11"
  last-reviewed: "2026-09-11"
  maintainer: maintainers
  framework-version: "Skills v2 · Claude Code v2.1.118+ · Opus 4.7"
  depends-on: [secret-guard]
  related:
    - secret-guard
---

# Secret Review

Review committed or working content for leaked credentials at the last safe point
before publication. The scanner is zero-dependency, masks matches, and never
contacts a provider or any other network service.

## Critical Rules (READ FIRST)

1. **Resolve the scanner in the active scope.** Derive it from `${CLAUDE_SKILL_DIR}/../../hooks/secret-guard/secret-review.sh` when the skill directory is available; otherwise prefer the project-local copy and then fall back to `$HOME/.claude`. — Why: local and user installations must run the dependency installed in the same scope.
2. **Use the narrowest sufficient scan.** Use the default for unpushed commits, `--working` to add tracked and untracked working changes, `--range` for a known comparison, and `--all` only for an explicit repository audit. — Why: narrow scopes keep fixture warnings from burying real leaks.
3. **Preserve scanner exit meaning.** Treat `0` as clean, `1` as findings, and `2` as a usage, environment, or invalid-revision error that must be reported rather than described as clean. — Why: scan failures must never become false reassurance.
4. **Never reveal a matched credential.** Keep the scanner's masked value and report only provider, file, line, and context. — Why: copying the original value into the transcript creates another leak.
5. **Rotate before rewriting history.** For a real credential, instruct the user to rotate it first, then remove it from local history and replace it with an environment or secret-store reference. — Why: a committed credential is compromised even when the push has not happened.
6. **Do not rewrite or force-push autonomously.** Surface the finding and remediation options, but leave shared-history decisions to the user. — Why: destructive Git recovery requires explicit ownership.

## Quick Reference

Resolve the installed script once. The project-local check is anchored to the repository root, not
the current directory — run from a subdirectory, a relative `.claude/` lookup misses the installed
copy and silently falls through to the user-scope one, which may be a different version:

```bash
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
if [[ -n "${CLAUDE_SKILL_DIR:-}" ]]; then
  REVIEW="$CLAUDE_SKILL_DIR/../../hooks/secret-guard/secret-review.sh"
elif [[ -f "$ROOT/.claude/hooks/secret-guard/secret-review.sh" ]]; then
  REVIEW="$ROOT/.claude/hooks/secret-guard/secret-review.sh"
else
  REVIEW="$HOME/.claude/hooks/secret-guard/secret-review.sh"
fi
```

| Scope | Command |
| --- | --- |
| Unpushed commits | `bash "$REVIEW"` |
| Unpushed + working changes | `bash "$REVIEW" --working` |
| Explicit comparison | `bash "$REVIEW" --range develop..HEAD` |
| Every tracked file | `bash "$REVIEW" --all` |
| Strict warnings | add `--strict` |
| Markdown report | add `--report <path>` |

Exit codes: `0` clean · `1` findings · `2` usage/environment/revision error.

## When This Skill Applies

Example prompts that activate (positives):

- "Check this branch for secrets before I push."
- "Scan my untracked changes for credentials too."
- "Are there any tokens in `develop..HEAD`?"
- "Run a full secret review before opening the PR."

Should NOT activate (negatives — wrong skill):

- "Review this PR for bugs" → `/review-code` (review rubric)
- "Design secure credential storage for the app" → the project security rules
- "Validate a live provider token" → unsupported; this scanner never contacts providers

## Core Workflows

### Workflow 1: Review unpushed work

1. Resolve `REVIEW` using the Quick Reference snippet.
2. Run `bash "$REVIEW"`; add `--working` when uncommitted or untracked files are in scope.
3. Preserve the exact exit code and summarize FAILs before WARNs.

### Workflow 2: Review a pull-request range

1. Identify the intended base without fetching solely for this scan.
2. Run `bash "$REVIEW" --range <base>..HEAD`.
3. If the command exits `2`, report the Git revision error and do not call the range clean.

### Workflow 3: Report findings

1. Lead with the FAIL count and list each masked `file:line` with its provider or credential-file classification.
2. Summarize WARNs; enumerate only non-fixture warnings that need human review.
3. For a real leak, state: rotate, remove from local history, replace with a secret reference, then decide whether shared history needs repair.

### Workflow 4: Run an explicit full audit

1. Use `bash "$REVIEW" --all` only when the user asks for the entire tracked repository.
2. Explain that historical objects outside the selected range are not validity-checked and may require a wider Git history review.

## Anti-Patterns (Reject on Sight)

- **Don't hard-code one hook scope — do derive it from `${CLAUDE_SKILL_DIR}` and use the documented fallback.** Why: the skill and its dependency must remain scope-aligned.
- **Don't convert exit `2` to a clean result — do report the scanner or Git error.** Why: invalid ranges otherwise fail open.
- **Don't paste a full token into the response — do retain masking.** Why: the review transcript is also a disclosure surface.
- **Don't use `--all` as the routine pre-push check — do scan unpushed commits or the explicit PR range.** Why: broad fixture noise hides actionable findings.
- **Don't claim a token is live or revoked — do describe shape-based confidence only.** Why: the scanner performs no network validation.
- **Don't rewrite shared history automatically — do provide options and wait for user ownership.** Why: recovery can disrupt collaborators.

## Cross-References

- **Owns:** Offline secret-review scope selection, exit-code interpretation, masked reporting, and credential-remediation ordering.
- **Defers to:** [`../../hooks/secret-guard/secret-guard.md`](../../hooks/secret-guard/secret-guard.md) for detector behavior, hook setup, scanner limitations, and native pre-commit installation.

## Critical Rules (Recency Repeat)

1. **Resolve the scanner in the active scope.** Derive it from `${CLAUDE_SKILL_DIR}/../../hooks/secret-guard/secret-review.sh` when the skill directory is available; otherwise prefer the project-local copy and then fall back to `$HOME/.claude`. — Why: local and user installations must run the dependency installed in the same scope.
2. **Use the narrowest sufficient scan.** Use the default for unpushed commits, `--working` to add tracked and untracked working changes, `--range` for a known comparison, and `--all` only for an explicit repository audit. — Why: narrow scopes keep fixture warnings from burying real leaks.
3. **Preserve scanner exit meaning.** Treat `0` as clean, `1` as findings, and `2` as a usage, environment, or invalid-revision error that must be reported rather than described as clean. — Why: scan failures must never become false reassurance.
4. **Never reveal a matched credential.** Keep the scanner's masked value and report only provider, file, line, and context. — Why: copying the original value into the transcript creates another leak.
5. **Rotate before rewriting history.** For a real credential, instruct the user to rotate it first, then remove it from local history and replace it with an environment or secret-store reference. — Why: a committed credential is compromised even when the push has not happened.
6. **Do not rewrite or force-push autonomously.** Surface the finding and remediation options, but leave shared-history decisions to the user. — Why: destructive Git recovery requires explicit ownership.
