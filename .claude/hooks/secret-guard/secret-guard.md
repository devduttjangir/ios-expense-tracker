# secret-guard

Stops credentials from leaking through an agent session: into files Claude writes, into commits and pushes, and into the
transcript itself. It runs as a `PreToolUse` hook and as a command-line scanner.

## What it checks

| Tool | Check | Result |
|------|-------|--------|
| `Edit`, `Write`, `MultiEdit` | New content holds a provider token, private key, or basic-auth URL | Deny |
| `Edit`, `Write`, `MultiEdit` | Writes to `.env` or key files | Ask |
| `Edit`, `Write`, `MultiEdit` | Generic `password = "literal"` | Ask |
| `Read` | Reads a credential store, or a text file that holds a token | Deny |
| `Bash` | Reads a credential store with `cat`, `less`, and similar | Deny |
| `Bash` | A token literal appears in the command itself | Deny |
| `Bash` | `git commit` with a secret in the staged diff | Deny |
| `Bash` | `git push` with a secret in the unpushed commits | Deny |

Provider rules cover over 170 token formats, ported from the gitleaks rule set (MIT licence). They include cloud providers,
source hosts, payment and messaging APIs, and private-key blocks. Fixed-prefix token shapes are matched without an entropy
check. Broad keyword-only rules are excluded, because they produce too many false positives.

## Setup

The `common` domain installs this hook. The installer copies it to `.claude/hooks/secret-guard/` and merges
`settings.snippet.json` into `.claude/settings.json`. The hook needs Node 22 or later and has no dependencies.

To run the scanner by hand:

```bash
node .claude/hooks/secret-guard/secret-guard.js --scan              # staged and working changes
node .claude/hooks/secret-guard/secret-guard.js --scan --unpushed   # commits not yet pushed
node .claude/hooks/secret-guard/secret-guard.js --scan <git-range>  # a specific range
```

The scanner exits 1 when it finds something, and 2 on error.

## Escape hatches

- `.secret-guard-allow` in the project root: one regular expression per line. Use it for known false positives, and review it in code review.
- An inline `secret-guard:ignore` marker on the line. The marker is the author's statement, so review every use.
- `CLAUDE_SKIP_HOOKS=1` disables the hooks for one shell. Do not set it in shared configuration.

## Limits

- It finds credentials by their shape. A secret with no recognisable shape, such as a random password in a custom format, may pass.
- It does not contact providers to check whether a token is live.
- Reads that go through an interpreter's own file APIs are not all visible to the hook.
- A token assembled at run time, such as `"ghp_" + "abc…"`, is not recognised.
- It fails open: input it cannot parse, or a tool it does not know, is allowed rather than blocked, so a hook fault never stops work.

Treat it as a safety net, not as the control. Keep secrets in a secret store, rotate anything that leaks, and use the secret
review skill before a push.

## Testing

Run `--scan` on a sample repository that contains a fake credential built at run time, not a literal secret, and confirm it
reports a finding. Then confirm a clean repository exits 0.
