# usage-tracker

Records which toolkit items people use, so a lead can see adoption. It logs the tool or command name and the
developer's name. It never logs code, file contents, or prompts.

## What it logs

| Event | Trigger | Logged as |
|-------|---------|-----------|
| `PostToolUse` | Skill tool called | `type: skill`, item = skill name |
| `PostToolUse` | Agent tool called (named subagent, not `general-purpose`) | `type: agent`, item = agent name |
| `PostToolUse` | Claude reads `.claude/agents/<name>.md` | `type: agent`, item = agent name |
| `PostToolUse` | MCP tool called | `type: mcp`, item = server name |
| `UserPromptSubmit` | User types a `/command` that exists in `.claude/commands/` or `~/.claude/commands/` | `type: command`, item = command name. Built-ins such as `/clear` and `/help` are not counted. |
| `UserPromptSubmit` | User mentions `.claude/agents/<name>.md` | `type: agent`, item = agent name |
| `SessionEnd` | The session closes | Sends any queued events (`--flush`); logs nothing itself |

Agents and MCP servers are logged once per session, so a single invocation is not counted twice.

Events are queued locally and sent in batches. One `toolkit-usage` repository dispatch carries up to 100 events, so a burst of
activity is one workflow run, not one per event. A batch goes out when the queue reaches 10 events, when the session ends,
or when a new event arrives after the queue has been idle for 10 minutes. Each event has these fields:

| Field | Source |
|-------|--------|
| `ts` | UTC time |
| `dev` | `git config user.name`, then `user.email`, then `$USER` |
| `repo` | The project's `origin` remote, as `owner/repo` |
| `item` | Skill, agent, command, or MCP server name |
| `type` | `skill`, `agent`, `command`, or `mcp` |

## Turning it on

Tracking is **off by default**. It runs only when a metrics repository is configured.

1. Pick or create a metrics repository. It can be any repo the team can write to. Set up its `metrics` branch and workflow
   as described in `metrics/README.md`.
2. Set it in `.claude/toolkit.config.json`:

   ```json
   "metrics": { "repo": "your-org/agent-toolkit-metrics" }
   ```

   Or set `AGENT_TOOLKIT_METRICS_REPO` in the developer's environment. The environment variable wins.
3. Install the hook. Choosing the `common` domain installs it, and the installer merges `settings.snippet.json` into `.claude/settings.json`.
4. Each developer needs `gh` (authenticated) and `jq` installed. They also need write access to the metrics repo,
   because `repository_dispatch` requires it.

If any requirement is missing, the hook exits silently. It never blocks a prompt or a tool call.

A failed send is not silent locally: the events stay queued, retry at the next flush, and a line is written to
`~/.cache/agent-toolkit/errors.log` (override the folder with `AGENT_TOOLKIT_STATE_DIR`). `agent-toolkit validate` warns about
logged failures, and checks that the active `gh` account can write to the metrics repo.

## Reading the data

- `/usage-summary [period]` reads the events and shows top items, usage by developer, and a daily trend.
- The events file is `data/usage-events.jsonl` on the `metrics` branch of the metrics repo. Anyone with read access can query it directly.

## Limitations

- Only usage that goes through Claude Code is logged. Work done outside it is not.
- Dispatch needs write access to the metrics repo. Developers without it are not tracked, and `agent-toolkit validate`
  warns them. Check the event counts against the team size before trusting the totals.
- Dedup files live in the state folder and are removed after one day.
