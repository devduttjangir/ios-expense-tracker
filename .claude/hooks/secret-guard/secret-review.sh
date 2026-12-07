#!/usr/bin/env bash
# secret-review — company-wide pre-push credential review for repos with the toolkit installed.
#
# Complements the always-on secret-guard PreToolUse hook. The hook gates what an agent writes
# and commits in a session; this reviews what is ALREADY committed locally but not yet pushed —
# the window where a secret typed straight into an editor, or committed from a bare terminal,
# is still recoverable without a history rewrite.
#
#   secret-review.sh                 review unpushed commits (default)
#   secret-review.sh --working       also include uncommitted working-tree changes
#   secret-review.sh --range A..B    review an explicit git range
#   secret-review.sh --all           review every tracked file (full repo audit)
#   secret-review.sh --report PATH   also write a markdown report
#   secret-review.sh --strict        possible-literal warnings fail too
#
# Exit 0 clean · 1 findings · 2 usage/environment error. Never contacts the network.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUARD="${SECRET_GUARD_BIN:-$HERE/secret-guard.js}"

MODE="unpushed"; RANGE=""; REPORT=""; STRICT=""; INCLUDE_WORKING=0
# An option taking a value must check that the value is present and is not itself an option before
# consuming it. `--range --strict` used to store "--strict" as the range and then invoke the guard
# as `--scan --strict`, turning a range review into a full strict scan with no diagnostic. And a
# bare `--range` made `shift 2` fail against a single remaining argument — which, without `set -e`,
# leaves $1 in place and spins the loop forever instead of printing the usage error.
need_value() {
  [[ -n "${2:-}" && "${2:0:1}" != "-" ]] || { echo "secret-review: $1 needs a value" >&2; exit 2; }
}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --working) INCLUDE_WORKING=1; shift ;;
    --range)   need_value "$1" "${2:-}"; MODE="range"; RANGE="$2"; shift 2 ;;
    --all)     MODE="all"; shift ;;
    --report)  need_value "$1" "${2:-}"; REPORT="$2"; shift 2 ;;
    --strict)  STRICT="--strict"; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "secret-review: unknown arg '$1'" >&2; exit 2 ;;
  esac
done

command -v node >/dev/null 2>&1 || { echo "secret-review: node not found" >&2; exit 2; }
[[ -f "$GUARD" ]] || { echo "secret-review: guard not found at $GUARD" >&2; exit 2; }
git rev-parse --git-dir >/dev/null 2>&1 || { echo "secret-review: not a git repository" >&2; exit 2; }

# Resolve what to review. Without an upstream, let the guard enumerate commits
# reachable from HEAD but absent from every locally known remote ref. Its
# --unpushed scope handles root commits without manufacturing a parent range.
describe=""
case "$MODE" in
  unpushed)
    # With an upstream, scan exactly what a push to it would publish. The guard's --unpushed scope
    # subtracts EVERY local remote-tracking ref (--not --remotes), so a commit already on some other
    # remote but absent from this branch's upstream was dropped from the review even though the next
    # push would publish it. The explicit range is the accurate question; --unpushed stays the
    # fallback for a branch with no upstream, where it handles root commits without inventing a parent.
    if upstream="$(git rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null)"; then
      MODE="range"; RANGE="$upstream..HEAD"; describe="unpushed commits vs $upstream"
    else
      MODE="unpushed"; RANGE=""; describe="commits not on any remote (no upstream set)"
    fi
    ;;
  range) [[ -n "$RANGE" ]] || { echo "secret-review: --range needs A..B" >&2; exit 2; }
         describe="range $RANGE" ;;
  all)   RANGE=""; describe="every tracked file" ;;
esac

out=""; rc=0
merge_rc() {
  local next="$1"
  if [[ $next -eq 2 || ($next -eq 1 && $rc -eq 0) ]]; then rc="$next"; fi
}
run_scan() {
  local heading="$1"; shift
  local scan_out scan_rc
  scan_out="$(node "$GUARD" --scan "$@" 2>&1)"; scan_rc=$?
  if [[ -n "$heading" ]]; then out+="$heading"$'\n'; fi
  out+="$scan_out"$'\n'
  merge_rc "$scan_rc"
}

if [[ "$MODE" == "unpushed" ]]; then
  if [[ -n "$STRICT" ]]; then run_scan "" --unpushed "$STRICT"; else run_scan "" --unpushed; fi
elif [[ -n "$RANGE" ]]; then
  if [[ -n "$STRICT" ]]; then run_scan "" "$RANGE" "$STRICT"; else run_scan "" "$RANGE"; fi
else
  if [[ -n "$STRICT" ]]; then run_scan "" "$STRICT"; else run_scan ""; fi
fi

# Uncommitted work is not part of a commit range; --working scans tracked
# modifications plus untracked, non-ignored files as a separate additive scope.
if [[ $INCLUDE_WORKING -eq 1 ]]; then
  if [[ -n "$STRICT" ]]; then
    run_scan "--- uncommitted working-tree changes ---" --working "$STRICT"
  else
    run_scan "--- uncommitted working-tree changes ---" --working
  fi
fi

printf '%s' "$out"

if [[ -n "$REPORT" ]]; then
  mkdir -p "$(dirname "$REPORT")"
  {
    echo "# secret-review"
    echo
    echo "- Repo: \`$(basename "$(git rev-parse --show-toplevel)")\`"
    echo "- Branch: \`$(git rev-parse --abbrev-ref HEAD)\`"
    echo "- Scope: $describe"
    echo "- Generated: $(date -u +%Y-%m-%dT%H:%MZ)"
    echo "- Network calls: none (pattern matching only)"
    echo
    echo '## Findings'
    echo
    if [[ $rc -eq 0 ]]; then
      echo "No high-confidence credentials found."
      # WARN lines do not fail the scan, but they are findings and belong in the report.
      if [[ "$out" == *"WARN "* ]]; then
        echo; echo '```'; printf '%s' "$out" | grep -E '^WARN ' || true; echo '```'
      fi
    else
      echo '```'
      printf '%s' "$out"
      echo '```'
    fi
    echo
    echo '## What FAIL vs WARN means'
    echo
    echo '- **FAIL** — a provider token shape, private key, or basic-auth URL. Treat as a real leak.'
    echo '- **WARN** — a credential-named literal or high-entropy value. Review by hand; often a fixture.'
    echo
    echo '## If a FAIL is real'
    echo
    echo '1. Rotate the credential at the provider first — it is compromised the moment it is committed.'
    echo '2. Remove it from local history before pushing (`git rebase -i`, or `git reset` if it is the tip).'
    echo '3. Replace with an env var or an entry in `.claude/settings.local.json` (gitignored).'
    echo '4. If it was already pushed, rotation is mandatory and history rewrite is not sufficient on its own.'
  } >"$REPORT"
  echo "report: $REPORT"
fi

exit $rc
