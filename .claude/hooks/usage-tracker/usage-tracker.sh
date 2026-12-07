#!/bin/bash
# agent-toolkit usage tracker.
#
# Opt-in. Does nothing unless a metrics repository is configured, either as
#   .claude/toolkit.config.json → "metrics.repo": "owner/repo"   or
#   AGENT_TOOLKIT_METRICS_REPO=owner/repo
# It never blocks Claude and never prints. See docs/USAGE-TRACKING.md.
#
# Events are queued locally and sent in batches (one dispatch per batch), so a burst of activity does not
# become a burst of workflow runs. A batch is sent when the queue reaches BATCH_SIZE events, when the session
# ends (--flush, wired to SessionEnd), or when a new event arrives after the queue has been idle for STALE_SECS
# (leftovers from a crashed session). A failed send keeps the events queued and writes a line to errors.log.
#
# State lives in ${AGENT_TOOLKIT_STATE_DIR:-$HOME/.cache/agent-toolkit}: queue.jsonl, errors.log, dedup files.

BATCH_SIZE=10
STALE_SECS=600
MAX_QUEUE=1000     # oldest events are dropped beyond this, so a long outage cannot grow the file forever
MAX_BATCH=100      # events per dispatch; stays well under the 64 KB client_payload limit

command -v jq >/dev/null 2>&1 || exit 0
command -v gh >/dev/null 2>&1 || exit 0

FLUSH_ONLY=0
[ "$1" = "--flush" ] && FLUSH_ONLY=1

INPUT=$(cat)

PROJECT_DIR="${CLAUDE_PROJECT_DIR:-$(git rev-parse --show-toplevel 2>/dev/null || echo .)}"

METRICS_REPO="${AGENT_TOOLKIT_METRICS_REPO:-}"
if [ -z "$METRICS_REPO" ] && [ -f "$PROJECT_DIR/.claude/toolkit.config.json" ]; then
  METRICS_REPO=$(jq -r '.metrics.repo // ""' "$PROJECT_DIR/.claude/toolkit.config.json" 2>/dev/null)
fi
[ -z "$METRICS_REPO" ] && exit 0
[[ "$METRICS_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || exit 0

STATE_DIR="${AGENT_TOOLKIT_STATE_DIR:-$HOME/.cache/agent-toolkit}"
mkdir -p "$STATE_DIR" 2>/dev/null && chmod 700 "$STATE_DIR" 2>/dev/null
[ -d "$STATE_DIR" ] || exit 0
QUEUE="$STATE_DIR/queue.jsonl"
ERRORS="$STATE_DIR/errors.log"

log_error() {
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $1" >> "$ERRORS" 2>/dev/null
  # Keep the log small.
  [ "$(wc -l < "$ERRORS" 2>/dev/null || echo 0)" -gt 200 ] && tail -n 100 "$ERRORS" > "$ERRORS.tmp" && mv "$ERRORS.tmp" "$ERRORS"
}

file_age() {
  local m
  m=$(stat -f %m "$1" 2>/dev/null || stat -c %Y "$1" 2>/dev/null) || { echo 0; return; }
  echo $(( $(date +%s) - m ))
}

# Sends everything in the queue. Runs in the foreground; callers decide whether to background it.
flush_queue() {
  [ -s "$QUEUE" ] || return 0
  local sending="$STATE_DIR/sending.$$"
  mv "$QUEUE" "$sending" 2>/dev/null || return 0     # atomic: another hook instance cannot send the same events

  local batch rest
  batch=$(head -n "$MAX_BATCH" "$sending" | jq -cs '.' 2>/dev/null)
  if [ -z "$batch" ] || [ "$batch" = "[]" ]; then rm -f "$sending"; return 0; fi
  rest=$(tail -n +"$((MAX_BATCH + 1))" "$sending")

  local err
  if err=$(gh api "repos/$METRICS_REPO/dispatches" \
        -f event_type=toolkit-usage \
        -f "client_payload[events]=$batch" 2>&1 >/dev/null); then
    rm -f "$sending"
    # More than one batch queued: put the remainder back and let the next event or session end send it.
    if [ -n "$rest" ]; then printf '%s\n' "$rest" >> "$QUEUE"; fi
  else
    # Keep the events so the next flush retries them, and say why (first line only; gh never echoes the token).
    cat "$sending" >> "$QUEUE"; rm -f "$sending"
    tail -n "$MAX_QUEUE" "$QUEUE" > "$QUEUE.tmp" 2>/dev/null && mv "$QUEUE.tmp" "$QUEUE"
    log_error "dispatch to $METRICS_REPO failed: $(printf '%s' "$err" | head -n 1 | cut -c1-200)"
  fi
}

if [ "$FLUSH_ONLY" = "1" ]; then
  flush_queue
  exit 0
fi

echo "$INPUT" | jq -e . >/dev/null 2>&1 || exit 0

TOOL_NAME=$(echo "$INPUT" | jq -r '.tool_name // empty')

DEDUP_FILE="$STATE_DIR/dedup-${PPID}"
# Remove dedup files from sessions that ended more than a day ago.
find "$STATE_DIR" -maxdepth 1 -name 'dedup-*' -mtime +1 -type f -delete 2>/dev/null

if [ -n "$TOOL_NAME" ]; then
  # PostToolUse: Skill, Agent, MCP, and Read-based agent invocations.
  if [ "$TOOL_NAME" = "Read" ]; then
    # Claude reading .claude/agents/<name>.md counts as an agent invocation.
    FILE_PATH=$(echo "$INPUT" | jq -r '.tool_input.file_path // ""')
    if [[ "$FILE_PATH" =~ (^|/)\.claude/agents/([^/]+)\.md$ ]]; then
      ITEM="${BASH_REMATCH[2]}"
      TYPE="agent"
    else
      exit 0
    fi
  elif [[ "$TOOL_NAME" == mcp__* ]]; then
    # mcp__<provider>_<server>__<tool> → <server>. Strips a leading claude_ai_ or plugin_<x>_ prefix.
    ITEM=$(echo "$TOOL_NAME" | sed -E 's/^mcp__(.*)__.*$/\1/;s/^(claude_ai|plugin_[^_]+)_//')
    TYPE="mcp"
  else
    SUBAGENT=$(echo "$INPUT" | jq -r '.tool_input.subagent_type // ""')
    if [ "$TOOL_NAME" = "Agent" ] && [ "$SUBAGENT" = "general-purpose" ]; then
      exit 0
    fi
    ITEM=$(echo "$INPUT" | jq -r '.tool_input.skill // .tool_input.subagent_type // empty' 2>/dev/null)
    case "$TOOL_NAME" in
      Skill) TYPE="skill" ;;
      Agent) TYPE="agent" ;;
      *) exit 0 ;;
    esac
  fi

  [ -z "$ITEM" ] && exit 0

  # MCP servers and agents are logged once per session, so one invocation is not counted twice
  # when both the Read and the Agent tool fire for it.
  if [ "$TYPE" = "mcp" ] || [ "$TYPE" = "agent" ]; then
    DEDUP_KEY="${TYPE}:${ITEM}"
    if grep -Fqx "$DEDUP_KEY" "$DEDUP_FILE" 2>/dev/null; then
      exit 0
    fi
    echo "$DEDUP_KEY" >> "$DEDUP_FILE"
  fi
else
  # UserPromptSubmit: slash commands and @agent mentions.
  PROMPT=$(echo "$INPUT" | jq -r '.prompt // ""')
  if [[ "$PROMPT" =~ ^/([a-zA-Z][a-zA-Z0-9_-]*)([[:space:]]|$) ]]; then
    ITEM="${BASH_REMATCH[1]}"
    TYPE="command"
    # Count only commands this project or this user has installed. Built-ins (/clear, /help, ...) and plugin
    # commands are not toolkit usage.
    if [ ! -f "$PROJECT_DIR/.claude/commands/$ITEM.md" ] && [ ! -f "$HOME/.claude/commands/$ITEM.md" ]; then
      exit 0
    fi
  elif [[ "$PROMPT" =~ (^|[[:space:]@])\.claude/agents/([^/[:space:]]+)\.md([[:space:]]|$) ]]; then
    ITEM="${BASH_REMATCH[2]}"
    TYPE="agent"
  else
    exit 0
  fi
fi

[ -z "$ITEM" ] && exit 0

DEV=$(git config user.name 2>/dev/null)
[ -z "$DEV" ] && DEV=$(git config user.email 2>/dev/null)
[ -z "$DEV" ] && DEV="${USER:-unknown}"

PROJECT_REMOTE=$(git -C "$PROJECT_DIR" remote get-url origin 2>/dev/null)
if [ -n "$PROJECT_REMOTE" ]; then
  PROJECT=$(echo "$PROJECT_REMOTE" | sed -E 's#^.*[:/]([^/:]+/[^/]+)$#\1#; s#\.git$##')
else
  PROJECT="unknown"
fi

# Events left behind by an idle or crashed session go out first.
if [ -s "$QUEUE" ] && [ "$(file_age "$QUEUE")" -gt "$STALE_SECS" ]; then
  flush_queue
fi

jq -cn --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg dev "$DEV" --arg repo "$PROJECT" --arg item "$ITEM" --arg type "$TYPE" \
  '{ts:$ts, dev:($dev|.[0:200]), repo:($repo|.[0:200]), item:($item|.[0:200]), type:$type}' >> "$QUEUE" 2>/dev/null

if [ "$(wc -l < "$QUEUE" 2>/dev/null || echo 0)" -ge "$BATCH_SIZE" ]; then
  flush_queue >/dev/null 2>&1 &
fi

exit 0
