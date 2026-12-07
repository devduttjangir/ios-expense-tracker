---
name: review-rubric
description: Severity levels, review categories, and the evidence bar for code review findings. Used by /review-code, /review-pr, and the code-reviewer agent.
---

# Review rubric

## Severity

| Severity | Meaning | Examples |
|----------|---------|----------|
| **Critical** | Data loss, security exposure, or a crash on a main path. Must not merge. | Auth check skipped, secret logged, unguarded write to shared state |
| **High** | Wrong behaviour in a normal case, or a regression. Must fix before merge. | Off-by-one in pagination, missing error branch that changes the user outcome |
| **Medium** | Real defect with limited reach, or a risk that will bite later. Fix or ticket it. | Missing edge case with a workaround, N+1 query on a small list |
| **Low** | Minor correctness or clarity issue. Optional. | Misleading name, dead branch, unclear error message |
| **Nit** | Style or preference. Never blocks. | Naming taste, a comment that could be shorter |

`review.blockingSeverities` in the config decides which levels block a merge. The default is Critical and High.

## Categories

Tag every finding with one category:

1. **Correctness**: does the code do what the story says, including edge cases?
2. **Security**: input validation at boundaries, authorisation checks, injection, secrets, unsafe deserialisation, sensitive data in logs.
3. **Error handling**: failures surface with the right type and message. Nothing swallowed silently.
4. **Concurrency and state**: races, shared mutable state, ordering assumptions, resource cleanup.
5. **Performance**: unbounded loops or queries, repeated work on hot paths, missing pagination or limits.
6. **Tests**: new behaviour is tested, tests assert behaviour rather than implementation, no flakiness from time or ordering.
7. **Maintainability**: duplication, naming, layering, dead code, unnecessary coupling.
8. **Compatibility**: public API, stored data, configuration, and migration impact.

## Evidence bar

A finding counts only when you can show it:
- Cite `file:line`. Read the surrounding code, not just the changed lines, before you call something a defect.
- State a concrete failure scenario: the input or state, and the wrong result that follows.
- Suggest a fix, or say plainly that the fix is a judgement call.

Drop a finding you cannot verify. Do not raise speculative "what if" issues as defects. Put them under
"Questions" if they matter, and do not count them toward the verdict.

## Verdict

- **Request changes** if any finding is at or above a blocking severity.
- **Approve with comments** otherwise.
- Say "no findings" when there are none. Do not invent findings to look thorough.
