# Project extensions

Extensions are how a client customises the shared workflow **without editing the core commands**.
Every core command checks for the files below in `.claude/extensions/` before it runs a stage. If a
file exists, the command reads it and follows it. If the file is absent, the command uses its default.

Extensions are client-owned. `agent-toolkit init` never overwrites them.

| File | Read by | Use it for |
|------|---------|------------|
| `before-plan.md` | `/develop-story` (before the plan gate) | Extra checks on requirements: compliance questions, mandatory non-functional requirements, areas that need sign-off |
| `after-implement.md` | `/develop-story` (after implementation, before tests) | Project-specific verification: code generation, migrations, schema or config sync, extra build steps |
| `test-standards.md` | `/write-tests`, `/develop-story` | Test conventions: frameworks, mocking rules, fixtures, naming, coverage expectations |
| `review-checklist.md` | `/review-code`, `/review-pr` | Extra review items specific to the project, added to the core rubric |
| `pr-template.md` | `/open-pr` | The team's PR description template, replacing the default |

## Rules for extension files

- Keep each file short and imperative. Commands load these into context, so every line costs tokens.
- Say what the check is and how to tell it failed. "Every endpoint returns RFC 7807 errors; flag any other shape" works. "Be careful with errors" does not.
- An extension can tighten a default. It should not quietly relax a core guardrail. Core guardrails in
  `rules/workflow.md` always apply: no commits or pushes without approval, no force-push, no secrets in code.
- Do not put credentials, tokens, or internal hostnames in extension files. Reference environment variable names instead.

## Checking your setup

`agent-toolkit validate` warns about unrecognised file names here, because a typo such as
`review-checklst.md` would otherwise be silently ignored.
