---
description: Summarise toolkit adoption from the usage-tracker's events: top items, usage by developer, and a daily trend for a period.
argument-hint: [period, e.g. "30 days" or "this month"; default 30 days]
allowed-tools: Bash(gh:*), Bash(jq:*), Bash(date:*), Bash(base64:*), Bash(rm:*), Read
---

# /usage-summary

Summarise how the team uses the toolkit, from the events the usage-tracker hook records.
Read `.claude/toolkit.config.json` first. Follow `rules/workflow.md`.

Period: `$ARGUMENTS`. Default to the last 30 days.

## Step 1: Find the metrics repo

Read `metrics.repo` from the config. If it is empty, stop and say:
"Usage tracking is not configured. Set `metrics.repo` in `.claude/toolkit.config.json`. See `docs/USAGE-TRACKING.md`."

## Step 2: Fetch the events

```bash
gh api -H "Accept: application/vnd.github.raw" "repos/<metrics.repo>/contents/data/usage-events.jsonl?ref=metrics" > /tmp/usage-events.jsonl
```

If the request fails with a 404, report that the metrics branch or file is missing and point to `metrics/README.md`.
If the file is empty, report "No usage events yet" and stop.

Access depends on the caller's GitHub permissions. If the call returns 403, say so and do not retry.

## Step 3: Filter the period

Convert the period to a start date with `date -u -d "<period> ago"` (or the equivalent for the platform).
Keep only lines whose `ts` is on or after that date. Do the filtering with `jq`, never by reading the file into the reply.

## Step 4: Summarise

Use `jq` to compute:

1. **Top items**: uses per item, grouped by `type`, with the last-used date. Show the top 10.
2. **By developer**: total uses, active days, and average uses per active day.
3. **Daily trend**: uses per day for the last 7 days of the period.

Output format:

```
── Usage summary: <start> → <end>  (<total> events, <developers> developers) ──

Top items
| # | Item | Type | Uses | Last used |

By developer
| Developer | Uses | Active days | Avg / active day |

Daily (last 7 days)
| Date | Uses |
```

Add one line of interpretation at most. Do not speculate about why usage is high or low.

## Step 5: Clean up

Delete `/tmp/usage-events.jsonl`. It contains developer names, so do not leave it behind.
