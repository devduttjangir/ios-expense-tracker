#!/usr/bin/env node
/**
 * secret-guard — PreToolUse hook + CLI scanner that stops credentials leaking through an
 * agent session: into files, into commits/pushes, or into the transcript itself.
 *
 * Hook mode (stdin = Claude Code PreToolUse JSON):
 *   Edit/Write/MultiEdit  scan new content; ask before writing to .env / key files
 *   Read                  deny credential stores, and any text file whose content holds a token
 *   Bash                  deny cat/less/… of credential stores; deny token literals in the command;
 *                         scan staged diff on `git commit`, unpushed commits on `git push`
 * CLI mode:
 *   secret-guard.js --scan [<git-range>|--unpushed|--working] [--strict]
 *                                                    exit 1 on findings, 2 on errors
 *
 * Verdicts: high-confidence provider tokens / private keys / basic-auth URLs → deny (exit 2);
 *           generic `password = "literal"` → ask (JSON permissionDecision).
 * Escape hatches: `.secret-guard-allow` (one regex per line, project root), inline
 *                 `secret-guard:ignore` marker, CLAUDE_SKIP_HOOKS=1.
 *
 * Node >= 22, zero dependencies. One process per invocation; patterns are compiled once and
 * provider matches are enumerated with stable offsets for per-hit suppression and reporting.
 */
"use strict";
// Everything from here to the end of the Node check below the bypass line has to parse and run on
// an older Node, so keep it to syntax and APIs that every Node still in use has. A rule table that
// will not load there is caught and recorded, not thrown.
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync, spawnSync } = require("child_process");
const vm = require("vm");
// Every bound on regex time in one hook run sits under this deadline: the validation pools, the
// matching cap and the find patterns are each backstops, and together they could otherwise come close
// to the 60 s hook timeout, which fails open. Past it, entries are rejected unprobed, lines are not
// exempted and a find pattern counts as matching: each fails closed.
const HOOK_STARTED = Date.now();
// SECRET_GUARD_REGEX_DEADLINE_MS can only lower it (the tests use 0): a shorter deadline only fails
// closed sooner.
const HOOK_REGEX_DEADLINE_MS = Math.min(45000, Number(process.env.SECRET_GUARD_REGEX_DEADLINE_MS) >= 0
  && process.env.SECRET_GUARD_REGEX_DEADLINE_MS !== undefined && process.env.SECRET_GUARD_REGEX_DEADLINE_MS !== ""
  ? Number(process.env.SECRET_GUARD_REGEX_DEADLINE_MS) : 45000);
// Hook mode only: `--scan` and `--pre-commit` have no 60 s host timeout, and a long CI scan past 45 s
// stopped honouring the allowlist and reported allowlisted fixtures as findings. Their per-entry and
// matching caps still apply. Reported by review.
const DEADLINE_APPLIES = process.argv[2] !== "--scan" && process.argv[2] !== "--pre-commit";
function hookRegexTimeLeft() {
  return DEADLINE_APPLIES ? HOOK_REGEX_DEADLINE_MS - (Date.now() - HOOK_STARTED) : Infinity;
}
// Every byte this process prints is written synchronously. On macOS a write to a pipe through
// `process.stdout`/`process.stderr` is asynchronous, and every verdict here ends in
// `process.exit`, which discards whatever the stream still holds: an ask listing 1,500 rejected
// allowlist entries reached Claude Code as the first 64 KB of a JSON object, which is no decision
// at all, and the allowlist was rewritten with no prompt. Reported by review. `fs.writeSync`
// returns only once the kernel has the bytes; a partial write is continued, and a descriptor
// someone left non-blocking (EAGAIN) is waited on for a millisecond and retried. A closed reader
// (EPIPE) has nobody left to tell.
const writeWait = new Int32Array(new SharedArrayBuffer(4));
// The waits stop after WRITE_WAIT_MS in all, and the hook then exits blocking: a reader that never
// drains would otherwise hold it past its timeout, which fails open. Reported by review.
const WRITE_WAIT_MS = 5000;
function writeFd(fd, text) {
  const buf = Buffer.from(String(text), "utf8");
  const started = Date.now();
  for (let off = 0; off < buf.length;) {
    try { off += fs.writeSync(fd, buf, off, buf.length - off); }
    catch (e) {
      if (e && e.code === "EAGAIN" && Date.now() - started < WRITE_WAIT_MS) { Atomics.wait(writeWait, 0, 0, 1); continue; }
      // Given up, the verdict was not delivered: blocking is the closed answer.
      if (e && e.code === "EAGAIN") process.exit(2);
      if (e && e.code === "EPIPE") return;
      throw e;
    }
  }
}
function writeOut(text) { writeFd(1, text); }
function writeErr(text) { writeFd(2, text); }
// Claude Code treats any exit code but 2 as non-blocking and runs the command, and an uncaught
// exception exits 1 with a stack trace: `printf '\UFFFFFFFF'` threw out of the escape decoder, and
// the staged credential was committed. Whatever throws, the answer is a deny with fixed text (the
// exception's own text can quote the command), and `finally` keeps the exit code at 2 even if the
// write throws. Normal --scan and --pre-commit findings exit 1 as before. Reported by review.
process.on("uncaughtException", () => {
  try { writeErr("BLOCKED by secret-guard: internal error while inspecting the command; it was not checked.\n"); }
  finally { process.exit(2); }
});
// Ported gitleaks provider rules. This is 172 of the guard's detectors, so a load failure is a
// silent loss of most of the security boundary: the hook would keep running, keep reporting clean,
// and allow secrets that the shipped table would have caught. The file ships in the same directory
// as this one and the installer copies the directory whole, so its absence or a compile error means
// a broken install, not a supported configuration. Record the failure and fail closed at the
// decision points rather than degrading quietly.
let GITLEAKS = null;
let GITLEAKS_ERROR = "";
try {
  GITLEAKS = require(path.join(__dirname, "rules-gitleaks.js"));
  if (!GITLEAKS || typeof GITLEAKS.scanAll !== "function") {
    GITLEAKS = null;
    GITLEAKS_ERROR = "rules-gitleaks.js did not export a rule table";
  } else if (!Array.isArray(GITLEAKS.RULES) || GITLEAKS.RULES.length !== GITLEAKS.expected) {
    // Exporting scanAll was the whole check, so a truncated or partially generated table loaded and
    // ran with fewer detectors while the hook went on reporting clean. The table declares the size
    // its generator emitted; a mismatch means the file on disk is not the file that was generated.
    GITLEAKS = null;
    GITLEAKS_ERROR = "rules-gitleaks.js is incomplete: " + ((GITLEAKS.RULES || []).length)
      + " of " + GITLEAKS.expected + " provider rules";
  }
} catch (e) {
  GITLEAKS = null;
  GITLEAKS_ERROR = String((e && e.message) || e);
}

// The bypass applies to hook mode only. It used to sit above the --scan and --pre-commit dispatch,
// so a CI shell that exported CLAUDE_SKIP_HOOKS=1 — a common "skip the agent hooks" convention —
// turned a scan with findings into exit 0 and zero bytes of output, indistinguishable from a clean
// run. The CLI has its own escape hatches (git --no-verify, the allowlist); this one is Claude's.
const CLI_MODE = process.argv[2] === "--scan" || process.argv[2] === "--pre-commit";
if (process.env.CLAUDE_SKIP_HOOKS === "1" && !CLI_MODE) process.exit(0);
// The Node check comes straight after the bypass, so CLAUDE_SKIP_HOOKS=1 skips the hook on any Node
// and every other call on an older Node is blocked with a message that says why. Past this point the
// code may rely on an API an older Node lacks; exit 2 blocks the call instead of leaving that to the
// uncaught-exception handler's generic deny. writeErr is synchronous, so the message is not lost to
// the exit.
const NODE_MINIMUM = 22;
if (parseInt(process.versions.node, 10) < NODE_MINIMUM) {
  writeErr("secret-guard needs Node >= " + NODE_MINIMUM + "; this is Node " + process.versions.node
    + ". Upgrade Node, or remove the hook.\n");
  process.exit(2);
}
// Every git the hook runs reads objects as they are, not their `git replace` stand-ins: a clean
// replacement for a credential-bearing commit or blob was scanned while the push sent the original.
// Inherited by every child process. Reported by review.
// A read the command itself prints is the exception: the real `git show`/`log`/`cat-file` honours
// the stand-ins, so its replay runs as the user's shell would (userGitEnv). Replayed without them,
// a clean blob replaced by a credential-bearing one was scanned clean while the command printed the
// credential. Reported by review.
const INHERITED_NO_REPLACE_OBJECTS = process.env.GIT_NO_REPLACE_OBJECTS;
process.env.GIT_NO_REPLACE_OBJECTS = "1";
function userGitEnv() {
  const env = { ...process.env };
  if (INHERITED_NO_REPLACE_OBJECTS === undefined) delete env.GIT_NO_REPLACE_OBJECTS;
  else env.GIT_NO_REPLACE_OBJECTS = INHERITED_NO_REPLACE_OBJECTS;
  return env;
}

// --strict: generic credential literals become a hard deny instead of an ask. Set it in the hook
// command for repos whose policy is "never a password literal in source", and in --pre-commit.
const STRICT = process.argv.includes("--strict");

// ── Patterns ──────────────────────────────────────────────────────────────────
// One provider per line. Fixed-prefix shapes only; keyword- and entropy-based rules are left out
// on purpose. Every entry must have a generator class in eval/run.sh (coverage gate).
// HIGH-BEGIN
const HIGH = [
  /(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}/,                                          // aws access key
  /ABSK[A-Za-z0-9+/]{109,}/,                                                    // aws bedrock api key
  /(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}/,                                      // github classic / app / refresh
  /github_pat_[A-Za-z0-9_]{60,}/,                                               // github fine-grained
  /gl(pat|dt|ft|ffct|rt|soat|imt|agent|oas)-[0-9a-zA-Z_-]{20,}|glptt-[0-9a-f]{40}/, // gitlab token family
  /sk-ant-[A-Za-z0-9_-]{40,}/,                                                  // anthropic
  /sk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}/,                              // openai
  /pplx-[a-zA-Z0-9]{48}/,                                                       // perplexity
  /hf_[A-Za-z]{34}(?![A-Za-z])/,                                                // hugging face
  /(sk|rk)_(live|prod)_[0-9a-zA-Z]{20,}/,                                       // stripe
  /sq0(atp|csp)-[A-Za-z0-9_-]{22,}/,                                            // square
  /xox[abeoprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+/,       // slack tokens
  /hooks\.slack\.com\/(services|workflows|triggers)\/[A-Za-z0-9+/_-]{30,}/,      // slack webhook
  /webhook\.office\.com\/webhookb2\/[A-Za-z0-9@/-]{40,}/,                        // microsoft teams webhook
  /AIza[0-9A-Za-z_-]{35}/,                                                      // google api key
  /ya29\.[0-9A-Za-z_-]{30,}/,                                                   // google oauth access token
  /GOCSPX-[A-Za-z0-9_-]{28}/,                                                   // google oauth client secret
  /AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{100,}/,                             // firebase cloud messaging server key
  /(?<![A-Za-z0-9_~.])[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])/, // azure ad / entra client secret
  /AccountKey=[A-Za-z0-9+/]{86}==/,                                             // azure storage account key
  /ATATT3[A-Za-z0-9_-]{50,}/,                                                   // atlassian api token
  /npm_[A-Za-z0-9]{36}/,                                                        // npm
  /pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/,                                     // pypi upload token
  /rubygems_[a-f0-9]{48}/,                                                      // rubygems
  /NRAK-[A-Z0-9]{27}|NRJS-[a-f0-9]{19}/,                                        // new relic user / browser key
  /sntryu_[a-f0-9]{64}|sntrys_eyJ[A-Za-z0-9+/=_-]{40,}/,                        // sentry user / org token
  /glc_[A-Za-z0-9+/]{32,}|glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}/,                 // grafana cloud / service account
  /dt0c01\.[A-Za-z0-9]{24}\.[a-z0-9]{64}/,                                      // dynatrace
  /SG\.[A-Za-z0-9=_.-]{60,}/,                                                   // sendgrid
  /xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}/,                                       // brevo / sendinblue
  /(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![A-Za-z0-9])/,                              // twilio api key
  /PMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}/,                                       // postman api key
  /shp(at|ca|pa|ss)_[a-fA-F0-9]{32}/,                                           // shopify
  /do[opr]_v1_[a-f0-9]{64}/,                                                    // digitalocean
  /hv[sb]\.[A-Za-z0-9_-]{90,}/,                                                 // hashicorp vault
  /dapi[a-f0-9]{32}/,                                                           // databricks
  /dp\.pt\.[a-zA-Z0-9]{43}/,                                                    // doppler
  /lin_api_[A-Za-z0-9]{40}/,                                                    // linear
  /ntn_[0-9]{11}[A-Za-z0-9]{35}/,                                               // notion
  /pscale_(tkn|oauth|pw)_[A-Za-z0-9=._-]{32,}/,                                 // planetscale
  /pul-[a-f0-9]{40}/,                                                           // pulumi
  /HRKU-AA[0-9a-zA-Z_-]{58}/,                                                   // heroku
  /sha256~[A-Za-z0-9_-]{43}/,                                                   // openshift user token
  /AGE-SECRET-KEY-1[A-Z0-9]{58}/,                                               // age encryption key
  /EAA[MC][A-Za-z0-9]{100,}/,                                                   // facebook page token
  /(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,                 // gitlab pat (explicit)
  /AC[0-9a-fA-F]{32}/,                                                          // twilio account sid
  /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/,                                   // sendgrid (strict shape)
  /key-[0-9a-zA-Z]{32}(?![A-Za-z0-9])/,                                         // mailgun api key
  /(?<![A-Za-z0-9_])xkeysib-[a-f0-9]{64}/,                                      // brevo (prefix-only)
  /(?<![A-Za-z0-9_])re_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,                    // resend api key
  /(?<![A-Za-z0-9_])pk_(live|prod)_[0-9a-zA-Z]{20,}/,                           // stripe publishable live
  /(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{32,}/,                                    // stripe webhook signing secret
  /(?<![A-Za-z0-9_])access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32}/,      // square production access token
  /(?<![A-Za-z0-9_])EAAA[A-Za-z0-9_-]{60,}/,                                    // square oauth
  /(?<![A-Za-z0-9_])A21[A-Za-z0-9_-]{20,}/,                                     // paypal / braintree access token
  /(?<![A-Za-z0-9_])sk_[a-f0-9]{32}(?![A-Za-z0-9])/,                            // braintree private key
  /(?<![A-Za-z0-9_])adobe_[A-Za-z0-9]{32}|(?<![A-Za-z0-9_])p8e-[A-Za-z0-9-]{32}/, // adobe
  /(?<![A-Za-z0-9_])AGPA[0-9A-Z]{16}|(?<![A-Za-z0-9_])AROA[0-9A-Z]{16}|(?<![A-Za-z0-9_])AIPA[0-9A-Z]{16}|(?<![A-Za-z0-9_])ANPA[0-9A-Z]{16}|(?<![A-Za-z0-9_])ANVA[0-9A-Z]{16}|(?<![A-Za-z0-9_])APKA[0-9A-Z]{16}/, // aws iam principal ids
  /(?<![A-Za-z0-9_])AIzaSy[A-Za-z0-9_-]{33}/,                                   // google api key (strict)
  /(?<![A-Za-z0-9_])1\/\/0[A-Za-z0-9_-]{30,}/,                                  // google oauth refresh token
  /(?<![A-Za-z0-9_])SK[a-f0-9]{32}(?![A-Za-z0-9])/,                             // twilio api key (lowercase hex)
  /(?<![A-Za-z0-9_])sq0idp-[A-Za-z0-9_-]{22,}/,                                 // square application id
  /(?<![A-Za-z0-9_])amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/, // amazon mws
  /(?<![A-Za-z0-9_])EAACEdEose0cBA[0-9A-Za-z]{20,}/,                            // facebook access token (legacy)
  /(?<![A-Za-z0-9_])[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/,          // telegram bot token
  /(?<![A-Za-z0-9_])discord[A-Za-z0-9_]{0,20}["']?[ \t]{0,8}[:=][ \t]{0,8}["'][A-Za-z0-9_.-]{50,}["']/i, // discord token assignment
  /https:\/\/discord(app)?\.com\/api\/webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]{60,}/, // discord webhook
  /(?<![A-Za-z0-9_])(dckr_pat|dckr_oat)_[A-Za-z0-9_-]{20,}/,                    // docker hub pat
  /(?<![A-Za-z0-9_])circleci[_-]?token["']?[ \t]{0,8}[:=][ \t]{0,8}["'][a-f0-9]{40}["']/i, // circleci
  /(?<![A-Za-z0-9_])CCIPAT_[A-Za-z0-9_]{20,}/,                                  // circleci pat
  /(?<![A-Za-z0-9_])tfp_[A-Za-z0-9_-]{30,}/,                                    // terraform cloud
  /(?<![A-Za-z0-9_])atlasv1\.[A-Za-z0-9_-]{60,}/,                               // terraform / atlas legacy
  /(?<![A-Za-z0-9_])ghr_[A-Za-z0-9]{36,}/,                                      // github refresh (explicit)
  /(?<![A-Za-z0-9_])(nfp|nfu|nfg|nfb)_[A-Za-z0-9]{30,}/,                        // netlify tokens
  /(?<![A-Za-z0-9_])vercel_[A-Za-z0-9]{24,}/,                                   // vercel token
  /(?<![A-Za-z0-9_])sbp_[a-f0-9]{40}(?![a-f0-9])/,                              // supabase service key
  /(?<![A-Za-z0-9_])fly[a-z]*_[A-Za-z0-9_-]{40,}/,                              // fly.io token
  /(?<![A-Za-z0-9_])rnd_[A-Za-z0-9]{30,}/,                                      // render api key
  /(?<![A-Za-z0-9_])railway_[A-Za-z0-9_-]{30,}/,                                // railway token
  /(?<![A-Za-z0-9_])SLACK_[A-Z_]{0,20}TOKEN["']?[ \t]{0,8}[:=][ \t]{0,8}["']xox[abeoprs]-/,  // slack env assignment
  /(?<![A-Za-z0-9_])figd_[A-Za-z0-9_-]{40,}/,                                   // figma pat
  /(?<![A-Za-z0-9_])sl\.[A-Za-z0-9_-]{130,}/,                                   // dropbox access token
  /(?<![A-Za-z0-9_])(ATCTT3|ATBB)[A-Za-z0-9_=-]{20,}/,                          // atlassian / bitbucket tokens
  /(?<![A-Za-z0-9_])okta[A-Za-z0-9_]{0,20}["']?[ \t]{0,8}[:=][ \t]{0,8}["']00[A-Za-z0-9_-]{40}["']/i, // okta api token
  /(?<![A-Za-z0-9_])(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp[0-9]{3})[ \t]+[A-Za-z0-9+/]{100,}/, // ssh public key blob
  /(?<![A-Za-z0-9_])PuTTY-User-Key-File-[0-9]/,                                 // putty private key
  /(?<![A-Za-z0-9_])-----BEGIN OPENSSH PRIVATE[ ]KEY-----/,                     // openssh private key ([ ] keeps this source line from matching itself)
  /(?<![A-Za-z0-9_])(sonar|SONAR)[A-Za-z0-9_]{0,20}["']?[ \t]{0,8}[:=][ \t]{0,8}["'][a-f0-9]{40}["']/, // sonarqube token
  /(?<![A-Za-z0-9_])mfa\.[A-Za-z0-9_-]{80,}/,                                   // hashicorp / misc mfa token
  /(?<![A-Za-z0-9_])pat_[A-Za-z0-9]{32,}/,                                      // generic vendor pat prefix
  /eyJ[A-Za-z0-9_-]{15,2048}\.eyJ[A-Za-z0-9_-]{15,2048}\.[A-Za-z0-9_-]{10,2048}/, // jwt — runs bounded: each "eyJ" restarted an unbounded scan, quadratic on eyJ spam (460 KB: 11 s)
  /^[ \t]*-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----/,                          // pem block at line start
];
// HIGH-END
// Entries are combined into one alternation, which can carry only one flag set — so the /i on the
// case-insensitive entries (Discord, CircleCI, Okta) was silently dropped and `DISCORD_TOKEN` in
// uppercase missed the high-confidence deny path. Their sources are folded to explicit character
// classes instead, so case-insensitivity survives the merge without making every other entry
// case-insensitive (which would cost precision on the fixed-prefix shapes).
function caseInsensitiveSource(re) {
  if (!re.flags.includes("i")) return re.source;
  let out = "", inClass = false;
  for (let i = 0; i < re.source.length; i++) {
    const ch = re.source[i];
    if (ch === "\\") { out += ch + (re.source[i + 1] || ""); i++; continue; }
    if (ch === "[") { inClass = true; out += ch; continue; }
    if (ch === "]") { inClass = false; out += ch; continue; }
    if (!/[A-Za-z]/.test(ch)) { out += ch; continue; }
    if (!inClass) { out += "[" + ch.toLowerCase() + ch.toUpperCase() + "]"; continue; }
    // Inside a class the letters are members, so both cases are added as members. A range keeps
    // its endpoints and gains the opposite-case range beside it: [a-f] must also admit [A-F], or
    // an uppercase hex token misses the detector entirely.
    if (re.source[i + 1] === "-" && /[A-Za-z]/.test(re.source[i + 2] || "")) {
      const to = re.source[i + 2];
      out += ch.toLowerCase() + "-" + to.toLowerCase() + ch.toUpperCase() + "-" + to.toUpperCase();
      i += 2;
      continue;
    }
    out += ch.toLowerCase() + ch.toUpperCase();
  }
  return out;
}
const HIGH_RE = new RegExp(HIGH.map((r) => "(?:" + caseInsensitiveSource(r) + ")").join("|"), "gm");

// A scheme, an optional user, a password and a host. The user part may be empty, as in a
// password-only redis or amqp URL. Filtered by PLACEHOLDER.
// Every open-ended run that precedes a required literal is bounded ({1,15}, {0,40}): with a
// backtracking engine an unbounded run before a literal is O(n²) per line, which turned a
// 500 KB single-token line into a 100 s hang. Bounded runs keep every pattern linear.
// The password run starts at 1, not 6: a single-character password in a URL is still a credential
// and the placeholder filter already drops the documented dummy and localhost forms.
// The run stays bounded for the backtracking reason described above.
const BASIC_AUTH_RE = /(?<![A-Za-z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]{1,15}:\/\/[^/:@\s"']{0,128}:[^/@\s"'$<{]{1,256}@/gm;
// Generic credential assignment with a quoted literal of 10+ chars, or env-style KEY=literal.
// Literal must be 6+ chars: short enough to catch weak real passwords (a short weak password), while the
// well-known dev defaults ("postgres", "admin", "password") are excluded by PLACEHOLDER_RE.
const GENERIC_RE = /(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?key|private[_-]?key|client[_-]?secret)[A-Za-z0-9_]{0,40}["']?[ \t]{0,8}[:=][ \t]{0,8}["'][^"'\s]{6,512}["']|^[ \t]{0,16}(export[ \t]{1,8})?[A-Z0-9_]{0,40}(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY)[A-Z0-9_]{0,40}=[^$<"'\s]{6,512}[ \t]{0,8}$/gim;
// A placeholder word needs a boundary on at least one side. Unanchored, "todo" or "sample" anywhere
// inside a value dropped the hit: a random password carrying the letters t-o-d-o mid-string went
// silent, and so did a provider token whose body happened to contain them — for the generic tier the
// value is author-controlled, which made that a one-word bypass. One side rather than both, because
// a placeholder word as prefix or suffix is an ordinary convention: examplekey1234, the AWS sample
// key ending in EXAMPLE, mykey_placeholder. Only the word buried between alphanumerics is refused.
// `xxx` was the one alternative left unbounded, so unlike every word beside it, it also matched in
// the middle of a value: a real credential that happened to contain the letters x-x-x was dropped,
// and under --strict allowed. It now takes the same one-sided boundary as the rest.
// A value that is nothing but a shell or make variable reference holds no secret - it is a reference
// to one, which is the practice the block message itself recommends. The braced and substitution
// forms were already exempt but the bare sigil-plus-name form was not, so a token assigned from a
// shell variable read as a literal: a project could not commit shell that does the right thing, and
// the guard's own test suite could not be vendored into a repo running it. Unlike the braced forms
// this one is anchored to the whole value, because a bare sigil needs no delimiter to end it -
// unanchored, a real provider prefix followed by a variable would go silent.
const BARE_VAR_VALUE_RE = /^\$[A-Za-z_][A-Za-z0-9_]*$|^\$[0-9@*#?\$!-]$/;
const PLACEHOLDER_RE = /<[^>]*>|\$\{|\$\(|your[_ -]|(?<![A-Za-z0-9])(example|placeholder|changeme|change-me|dummy|redacted|sample|todo|fixme)|(example|placeholder|changeme|change-me|dummy|redacted|sample|todo|fixme)(?![A-Za-z0-9])|\*\*\*|(?<![A-Za-z0-9])xxx|xxx(?![A-Za-z0-9])|insert[_ -]|<<|:(password|passwd|pass|pwd|pw|secret|token|key|xxx+)@|@(localhost|127\.0\.0\.1)([:/]|$)|["'](postgres|password|passw0rd|admin|root|secret|literal|123456|qwerty|letmein)["']|=(postgres|password|admin|root|123456)[ \t]*$|\{[A-Z_]{3,}\}/i;
const PROVIDER_PLACEHOLDER_RE = /<[^>]*>|\$\{|\$\(|your[_ -]|(?<![A-Za-z0-9])(example|placeholder|changeme|change-me|dummy|redacted|sample|todo|fixme)|(example|placeholder|changeme|change-me|dummy|redacted|sample|todo|fixme)(?![A-Za-z0-9])|insert[_ -]|<<|^\*{3,}$|^x{3,}$|^\{[A-Z_]{3,}\}$/i;

// GENERIC_RE matches its keyword anywhere in the identifier, so it also catches the parsing sense
// of "token": a substring to match on. A vendor-name fragment in shared code — an uppercase
// company name assigned to a constant whose name ends in that word — was denied under --strict,
// blocking commits on a line nobody had touched.
//
// A single-character-class value is a word, not a secret. Real credentials, including weak ones,
// mix classes: a letters+digits password has two, a punctuated one has four. An all-uppercase
// company name has one. Requiring 2 of 4 classes drops that whole family without weakening the
// tier — the eval's five generic literals and every weak-password unit case still fire.
//
// Deliberately narrow: it filters only the all-one-class case, and only up to a length no company
// name or identifier reaches. The original bound was 24, which is squarely in password territory:
// an all-lowercase passphrase and an all-digit PIN both sat under it and both were dropped. The
// comment here used to claim the entropy tier caught those instead — it cannot. findEntropyHits
// requires classCount(value) >= 3, so a one-class value is unreachable there by construction, and
// nothing downstream ever looked at it. A one-class value long enough to be a credential is now
// kept for the ask tier rather than silently dropped.
// 12 characters. The real false positives this filter exists for are vendor and status words —
// the longest in the suite is 7. A one-class value longer than this is far more likely a
// passphrase or an all-digit PIN than a word worth exempting.
const SINGLE_CLASS_MAX = 12;
function isSingleClassWord(value) {
  return value.length <= SINGLE_CLASS_MAX && classCount(value) < 2;
}
// Values the entropy tier already recognises as structure rather than secret: dotted and dashed
// identifiers, hex digests, UUIDs, URLs, filenames. The generic tier never consulted that list, so
// a UI-test accessibility identifier — a dotted path assigned to a constant whose name ends in
// "…Field" under a credential keyword — was denied under --strict on a line already shipped on
// develop. One exemption table, applied by both tiers.
// The entropy tier's exempt table describes structure that is normally not a secret — but two of
// its branches describe exactly what an API key looks like: a bare 32/40/64-character hex digest
// and a UUID. Under the entropy tier those are safe, because a value only reaches it with no
// credential keyword attached. The generic tier is the opposite case: GENERIC_RE has already
// matched `apiKey =` or `API_KEY=` beside the value, so a hex digest there is a key, not a digest.
//
// The dotted/dashed branch stays, because that is the false positive the exemption exists for: a
// UI-test accessibility identifier and a reverse-DNS storage key are both segmented names sitting
// under a credential keyword. It is narrowed to segments that read as words — each at least two
// characters, and not the all-hex shape a dashed digest would take — so `a3f9c2e1-…` no longer
// qualifies while `signInCompactViewForm.passwordField` and `com.example.app.token` still do.
// Segments may be a single character: "X-Api-Version" and "X-Auth-Token" are header-name constants
// that live in any networking layer, and a {2,} floor rejected the leading "X" and denied them.
const UUID_RE = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
const GENERIC_SEGMENTED_RE = /^[A-Za-z0-9]+([._-][A-Za-z0-9]+)+$/;
// Hex is judged per segment, not across the whole value: "ab.cd.ef" is three word-like segments
// that happen to fall in a-f, not a digest wearing separators. A digest has one long hex run.
function hasLongHexSegment(value) {
  return value.split(/[._-]/).some((seg) => seg.length >= 16 && /^[0-9a-fA-F]+$/.test(seg));
}
const GENERIC_STRUCTURE_EXEMPT_RE = /^(https?|wss?|file|data):|^[A-Za-z0-9_.-]+\.(swift|kt|java|js|ts|py|json|ya?ml|toml|xml|plist|xcconfig|xcstrings|entitlements|storyboard|xib|strings|md|txt|html|css)$/;
function isStructuredIdentifier(value, genericTier) {
  if (genericTier) {
    if (GENERIC_STRUCTURE_EXEMPT_RE.test(value)) return true;
    // A segmented name qualifies only if its segments are word-like AND the value as a whole does
    // not look random. Rejecting only the all-hex case was not enough: a mixed-class dashed key
    // kept the exemption, so the same secret asked without separators and went silent with them.
    // A real identifier is low-entropy or uses few character classes; a key wearing separators is
    // neither. Separators are dropped before measuring so they cannot pad the class count.
    if (!GENERIC_SEGMENTED_RE.test(value)) return false;
    if (hasLongHexSegment(value)) return false;
    // A UUID is a fixed shape, not a name, and its hex core is only two character classes -- the
    // randomness gate below would exempt it and quietly reopen the false negative this tier exists
    // to catch. Matched explicitly instead.
    if (UUID_RE.test(value)) return false;
    const core = value.replace(/[._-]/g, "");
    return classCount(core) < 3 || shannon(core) <= ENTROPY_MIN;
  }
  return ENTROPY_EXEMPT_RE.test(value);
}
// The quoted or bare value out of a GENERIC_RE match, for the filter above.
function genericMatchValue(matchText) {
  const quoted = matchText.match(/["']([^"'\s]{6,512})["']\s*$/);
  if (quoted) return quoted[1];
  const bare = matchText.match(/=([^$<"'\s]{6,512})[ \t]*$/);
  return bare ? bare[1] : "";
}

// Entropy tier. GENERIC_RE keys off a fixed credential-word list, so a secret parked in a
// plausibly-named constant (`randomKey`, `deviceSalt`, `hmacSeed`) is invisible to it — the
// value has no provider prefix either, so HIGH_RE stays quiet too. This tier widens the
// identifier to any credential-ADJACENT word and then leans on the value: long, and high
// Shannon entropy. Both conditions are needed. Identifier alone over-fires (`cacheKey =
// "userProfile"`), entropy alone over-fires on base64 blobs, UUIDs, hashes and minified code.
const ENTROPY_IDENT_RE = /([A-Za-z0-9_]{0,40}(?:key|token|secret|auth|cred|credential|salt|seed|nonce|signature|cert)[A-Za-z0-9_]{0,40})["']?[ \t]{0,8}[:=][ \t]{0,8}["']([^"'\s]{16,512})["']/gi;
const ENTROPY_MIN = 3.9;      // above English-like CamelCase prose ("userProfileSection" ≈ 3.7)
const ENTROPY_MIN_LEN = 16;   // below this, log2(n) caps entropy too low to separate signal
// Values that are long and random-looking but are not credentials: hex digests, UUIDs, URLs,
// filenames, and dotted/dashed/underscored identifiers.
const ENTROPY_EXEMPT_RE = /^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$|^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$|^(https?|wss?|file|data):|^[A-Za-z0-9_.-]+\.(swift|kt|java|js|ts|py|json|ya?ml|toml|xml|plist|xcconfig|xcstrings|entitlements|storyboard|xib|strings|md|txt|html|css)$|^[A-Za-z0-9]+([._-][A-Za-z0-9]+)+$/;
// Real keys mix character classes densely. Identifier-like names do not: CamelCase is
// letters-only, SCREAMING_SNAKE is letters+underscore. Requiring 3 of 4 classes (lower,
// upper, digit, symbol) separates a mixed lower/upper/digit value from "PreJobBriefContentEntity"
// without relying on entropy alone, which cannot tell them apart at these lengths.
function classCount(s) {
  return [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(s)).length;
}
// Identifiers that name a credential's metadata rather than holding one: a header name, a
// keychain lookup key, an endpoint, an algorithm. Their values are legitimately long and
// mixed-class, so only the identifier distinguishes them.
const ENTROPY_IDENT_EXEMPT_RE = /(header|endpoint|url|uri|path|algorithm|alg|scheme|prefix|suffix|format|pattern|regex|type|kind|name|label|title|hint|prompt|message|error|placeholder|field|column|identifier|id|ref|reference|keypath|storagekey|cachekey|userdefaultskey|accessgroup|service|issuer|audience|realm|provider|strategy|version)$/i;
function shannon(s) {
  const freq = new Map();
  for (const c of s) freq.set(c, (freq.get(c) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}
// A credential-adjacent identifier assigned a long, high-entropy literal.
function findEntropyHits(text, starts) {
  const out = []; const seen = new Set(); const candidates = [];
  ENTROPY_IDENT_RE.lastIndex = 0;
  let m;
  while ((m = ENTROPY_IDENT_RE.exec(text)) !== null) {
    const ident = m[1], value = m[2];
    if (ENTROPY_IDENT_EXEMPT_RE.test(ident)) continue;
    if (value.length < ENTROPY_MIN_LEN) continue;
    if (ENTROPY_EXEMPT_RE.test(value)) continue;
    if (classCount(value) < 3) continue;
    if (shannon(value) <= ENTROPY_MIN) continue;
    if (PLACEHOLDER_RE.test(value)) continue;
    if (BARE_VAR_VALUE_RE.test(value)) continue;
    const li = lineAt(starts, m.index);
    if (candidates.length && candidates[candidates.length - 1].li === li) continue;
    const end = li + 1 < starts.length ? starts[li + 1] - 1 : text.length;
    candidates.push({ li, line: text.slice(starts[li], end) });
  }
  prefetchAllowlist(candidates.map((c) => c.line));
  for (const { li, line } of candidates) {
    if (seen.has(li) || isAllowed(line)) continue;
    seen.add(li);
    out.push({ line: li + 1, text: line });
  }
  return out;
}
// Commands that only READ a path handed to them. A command that names the allowlist and is not on
// this list may be rewriting the control, and is asked: cp, mv, sed -i, install, dd, perl -i, an
// interpreter, a project script, a redirect in any spelling, tee with the path anywhere among its
// operands. Enumerating WRITERS was the previous design, and it knew a redirect only with whitespace
// before the operator, tee's first operand only, and no copying command at all — so
// `echo 'x'>.secret-guard-allow`, `tee out .secret-guard-allow` and `cp rules .secret-guard-allow`
// each widened the exemption without an ask, while the documentation promised the opposite. A
// reader list is short and auditable, and a command it does not know errs toward the ask.
const ALLOWLIST_READERS = new Set((
  "cat less more head tail grep egrep fgrep rg wc diff cmp cut sort uniq md5 md5sum shasum " +
  "sha256sum stat file ls test [ [[ git awk gawk mawk nawk"
).split(" "));
// A reader's NAME is not enough: several of these write when given the right option or subcommand.
// `sort -o out`, `sort --output=out` and `uniq in out` take an output file, and git has `mv`,
// `checkout` and `restore`. Exempting on the executable name alone let
// `sort -o .secret-guard-allow rules` and `git mv rules .secret-guard-allow` rewrite the control
// silently — reported by review, which verified the sort form turning a blocked write into an
// allowed one. The exemption now requires the whole invocation to be read-only.
// `-o` is not here: it is sort's output option (handled below) but grep's and rg's only-matching
// flag, and treating it as an output everywhere asked on `grep -o AKIA .secret-guard-allow`.
const OUTPUT_OPTION_RE = /^(?:--output|--output-file|--write)(?:=|$)/;
// `difftool` is deliberately absent: `-x`/`--extcmd` runs any command, and without it the tool it
// launches is configuration — `git difftool --no-index -y -x cp rules .secret-guard-allow` rewrote
// the control silently. Reported by review.
const GIT_READ_SUBCOMMANDS = new Set((
  "log show diff blame grep cat-file ls-files ls-tree rev-parse rev-list describe status " +
  "shortlog whatchanged annotate"
).split(" "));
// `-c` settings that run nothing on a read: colour, quoting, log and diff formatting, and a pager
// that only pages. Anything else, a program-valued key in particular, ends the read-only exemption.
const INERT_GIT_READ_CONFIG_RE = /^(?:color\.[\w.-]+=[\w-]*|core\.quotepath=\w*|core\.abbrev=\w*|i18n\.[\w.]+=[\w.-]*|log\.(?!showsignature)[\w.]+=[\w.-]*|diff\.(?:renames|context|noprefix|mnemonicprefix|algorithm|indentheuristic|relative|statgraphwidth|colormoved|colormovedws|submodule|ignoresubmodules|wserrorhighlight|dirstat|suppressblankempty|interhunkcontext)=[\w,.-]*|(?:core\.pager|pager\.[\w-]+)=(?:cat|less|more|false|true|)?)$/i;
// A read that runs a diff program the repository or user configured is not a pure read: the program
// is arbitrary and can rewrite the control. `git config diff.external ./x.sh` and then `git diff --
// .secret-guard-allow` ran it with no ask, and so did a textconv or a diff driver's command on `log
// -p`, `show` and `blame`. Reported by review. The diff-family reads count while any such program is
// configured, unless they turn both kinds off; `--ext-diff` and `--textconv` turn them on for any read.
// A pager is not here: git starts one only on a terminal, and the Bash tool has none.
const DIFF_PROGRAM_READS = new Set(["diff", "log", "show", "whatchanged", "blame", "annotate"]);
const DIFF_PROGRAM_CONFIG_RE = "^diff\\.(external|.+\\.(command|textconv))$";
const diffProgramConfigured = new Map();
function gitReadRunsConfiguredProgram(globalWords, sub, operands) {
  if (operands.some((w) => /^(--ext-diff|--textconv)$/.test(w))) return true;
  if (!DIFF_PROGRAM_READS.has(sub)) return false;
  if (operands.includes("--no-ext-diff") && operands.includes("--no-textconv")) return false;
  // The lookup runs where the hook runs; after a `cd` in the line git reads another repository's
  // configuration, so such a read counts. Reported by review.
  if (hookCommandLine && /(?:^|[;&|(`\n]\s*)(?:cd|pushd)(?:\s|$)/.test(hookCommandLine)) return true;
  const key = globalWords.join("\0");
  if (!diffProgramConfigured.has(key)) {
    const listed = gitResult([...globalWords.map(stripQuotes), "config", "--get-regexp", DIFF_PROGRAM_CONFIG_RE]);
    // A lookup that fails for any reason other than "none set" counts as configured.
    diffProgramConfigured.set(key, listed.ok ? listed.stdout.trim() !== "" : !isExpectedGitAbsence(listed));
  }
  return diffProgramConfigured.get(key);
}
// git's global options that take the next word as their value.
// `--attr-source <tree>` too: its value was read as the subcommand, so `git --attr-source HEAD push
// origin main` was never inspected as a push. Reported by review.
const GIT_GLOBAL_VALUE_OPTIONS = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path",
  "--super-prefix", "--config-env", "--list-cmds", "--attr-source"]);
const AWK_NAMES = new Set(["awk", "gawk", "mawk", "nawk"]);
const AWK_EFFECT_RE = /[>|@]|system|close|fflush|getline/;
// A git setting that names a program git runs later, as the key a `git config` in the line writes,
// or "" when there is none. Setting one was not asked about, and every later `git diff` or commit then
// ran it: a diff program set this way rewrote the allowlist on the next read. Reported by review. An
// alias counts only when it runs a shell command (`!…`), and a pager only when it is not one of the
// values a read override already treats as inert (INERT_GIT_READ_CONFIG_RE). An include, or a section
// renamed into place, can bring in any of these, and the environment can set them for the rest of the
// line (GIT_CONFIG_COUNT/KEY/VALUE, GIT_CONFIG_PARAMETERS, a config file through GIT_CONFIG_GLOBAL or
// GIT_CONFIG_SYSTEM), so those count too, as does GIT_EXTERNAL_DIFF. Found while checking the fix.
// The programs git runs later for signing, editing, merging and transport too (gpg.program,
// core.editor, sequence.editor, merge.*.driver, core.sshCommand, credential helpers, a diff or merge
// tool's cmd): setting one asked nothing although a later read-only `git log --show-signature` or a
// commit runs it. Reported by review.
// A subsection matches any character, a line break or U+2028 included: `.` does not, and `git config
// 'filter.a<U+2028>b.clean' …` asked nothing. Reported by review.
const PROGRAM_CONFIG_KEY_RE = /^(?:diff\.external|diff\.[\s\S]+\.(?:command|textconv)|core\.pager|pager\.[\s\S]+|filter\.[\s\S]+\.(?:clean|smudge|process)|core\.hookspath|core\.fsmonitor|alias\.[\s\S]+|include\.path|includeif\.[\s\S]+\.path|gpg\.program|gpg\.[\s\S]+\.program|core\.editor|sequence\.editor|merge\.[\s\S]+\.driver|core\.sshcommand|core\.gitproxy|core\.askpass|credential\.(?:[\s\S]+\.)?helper|(?:diff|merge)tool\.[\s\S]+\.(?:cmd|path)|submodule\.[\s\S]+\.update|remote\.[\s\S]+\.(?:uploadpack|receivepack|vcs)|trailer\.[\s\S]+\.(?:cmd|command)|gpg\.ssh\.defaultkeycommand)$/i;
const GIT_PROGRAM_ENV_RE = /(?:^|[\s;&|(`])(?:export\s+)?(GIT_EXTERNAL_DIFF|GIT_CONFIG_COUNT|GIT_CONFIG_KEY_\d+|GIT_CONFIG_VALUE_\d+|GIT_CONFIG_PARAMETERS|GIT_CONFIG_GLOBAL|GIT_CONFIG_SYSTEM|GIT_CONFIG)=/;
const GIT_CONFIG_VALUE_OPTIONS = new Set(["-f", "--file", "--blob", "--type", "--default", "--comment", "--value"]);
function gitProgramSetting(cmd) {
  const env = GIT_PROGRAM_ENV_RE.exec(cmd);
  if (env) return env[1];
  // The same gate the commit and push model uses before it parses the line for git commands.
  // Quotes and escapes removed for both words: `git c\\onfig gpg.program ./x` and `con''fig` skipped the
  // ask. Reported by review.
  const plain = cmd.replace(/[\\'"]/g, "");
  if (!/config/i.test(plain) || !(/git/i.test(plain) || aliasesGit(cmd))) return "";
  let intents;
  try { intents = gitCommands(cmd); } catch (e) { return ""; }
  for (const intent of intents) {
    if (intent.subcommand !== "config") continue;
    const words = intent.args.map(stripQuotes);
    if (words.some((w) => w === "-e" || w === "--edit")) return "git config --edit";
    if (words.some((w) => w === "--rename-section")) return "git config --rename-section";
    const positionals = [];
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      if (GIT_CONFIG_VALUE_OPTIONS.has(w)) { i++; continue; }
      if (w.startsWith("-")) continue;
      positionals.push(w);
    }
    if (positionals[0] === "rename-section") return "git config rename-section";
    if (positionals[0] === "set") positionals.shift();
    else if (/^(get|list|unset|remove-section|edit)$/.test(positionals[0] || "")) continue;
    const [key, value] = positionals;
    if (key === undefined || value === undefined || words.some((w) => /^(--get|--get-all|--get-regexp|--unset|--unset-all|-l|--list)$/.test(w))) continue;
    if (!PROGRAM_CONFIG_KEY_RE.test(key)) continue;
    if (/^alias\./i.test(key) && !value.startsWith("!")) continue;
    // A submodule's update mode runs a command only as `!cmd`. Reported by review.
    if (/^submodule\..+\.update$/i.test(key) && !value.startsWith("!")) continue;
    if (/^(?:core\.pager|pager\..+)$/i.test(key) && INERT_GIT_READ_CONFIG_RE.test(key.toLowerCase() + "=" + value)) continue;
    return key;
  }
  return "";
}
// Whether a path resolves, through symlinks, to the allowlist: the file itself when it exists, or its
// directory when it does not yet. A dangling symlink is followed to its target: `decoy.txt ->
// .secret-guard-allow` with no allowlist yet failed realpath, and the directory fallback kept the
// name `decoy.txt`, so a Write through it created the allowlist with no ask. Reported by review.
function resolvesToAllowlist(p, depth = 0) {
  if (typeof p !== "string" || !p || depth > 40) return false;
  try { return isAllowlistFile(fs.realpathSync(p)); } catch (e) { /* not there yet */ }
  let dir;
  try { dir = fs.realpathSync(path.dirname(p)); } catch (e) { return false; }
  const full = path.join(dir, path.basename(p));
  if (isAllowlistFile(full)) return true;
  try {
    if (fs.lstatSync(full).isSymbolicLink()) return resolvesToAllowlist(path.resolve(dir, fs.readlinkSync(full)), depth + 1);
  } catch (e) { /* absent */ }
  return false;
}
// Whether a simple command, already known to start with a reader name, only reads.
function isReadOnlyInvocation(words) {
  const name = path.basename(words[0] || "");
  const rest = words.slice(1);
  // An output option makes any of these a writer, in either spelling and at any position.
  if (rest.some((w) => OUTPUT_OPTION_RE.test(w))) return false;
  if (name === "git") {
    // The first non-option word is the subcommand; only the read-only ones stay exempt. An
    // unrecognized subcommand is not exempt, so a new writing subcommand fails closed. A global
    // option's value is not the subcommand: `git -C log checkout HEAD~1 -- .secret-guard-allow` and
    // `git --namespace show restore …` read as `log` and `show` and rewrote the control with no ask.
    // Found while checking every earlier finding again.
    let at = 0;
    while (at < rest.length && rest[at].startsWith("-")) at += GIT_GLOBAL_VALUE_OPTIONS.has(rest[at]) ? 2 : 1;
    // A configuration override can name a program the read runs (`-c diff.external=…`, a
    // textconv, a pager command), which can rewrite the control: `git --config-env=diff.external=W
    // diff --no-index rules .secret-guard-allow` read as a pure read. Reported by review. Only
    // overrides known to run nothing keep the exemption; `--config-env` reads its value at run time.
    for (let k = 0; k < at; k++) {
      const w = rest[k];
      if (w.startsWith("--config-env")) return false;
      if (w === "-c" && !INERT_GIT_READ_CONFIG_RE.test(stripQuotes(rest[k + 1] || ""))) return false;
    }
    const sub = rest[at];
    const operands = rest.slice(at + 1);
    if (gitReadRunsConfiguredProgram(rest.slice(0, at), sub, operands)) return false;
    // `git grep -O<cmd>` / `--open-files-in-pager=<cmd>` runs a program over the matches — in a
    // short-option bundle (`-iOcp`) or any unambiguous long prefix (`--open=`) too.
    if (sub === "grep" && operands.some((w) => /^-[^-]*O/.test(w)
      || (w.startsWith("--") && w.split("=")[0].length >= 4 && "--open-files-in-pager".startsWith(w.split("=")[0])))) return false;
    return !!sub && GIT_READ_SUBCOMMANDS.has(sub);
  }
  // `rg --pre <cmd>` runs a program on every file it searches — the class `git grep -O` belongs to.
  if (name === "rg" && rest.some((w) => /^--pre(?:=|$)/.test(w))) return false;
  if (name === "sort") {
    // `--compress-program=<cmd>` runs a program; `--com` is its shortest unambiguous prefix.
    if (rest.some((w) => /^--com/.test(w))) return false;
    // getopt spellings the exact-match test missed, each verified to rewrite the file: a bundle
    // ending in o (`-uo out`), the value attached (`-oout`), and an unambiguous long-option prefix
    // (`--out=`, `--outp`). Any short bundle containing o, or any `--o` prefix, is an output option.
    if (rest.some((w) => /^-[^-]*o/.test(w) || /^--o/.test(w))) return false;
  }
  // less (and more, which is less on macOS) writes a log file: `-o FILE`/`-O FILE` copy a piped
  // input into it, and `--log-file=FILE`/`--LOG-FILE=FILE` are the long spellings. Dropping `-o`
  // from OUTPUT_OPTION_RE for grep's sake left `printf '.*\n' | less -o .secret-guard-allow`
  // exempt, a rewrite of the control with no ask. Reported by review. As for sort, any short bundle
  // holding o or O (`-So FILE`, `-o.secret-guard-allow`) and any unambiguous prefix of the long names
  // (`--log`, `--LOG-F=`) is an output option; a bundle that only carries an o inside another
  // option's value (`-Pfoo`) asks too, which is the cheap direction. A `+cmd` word runs less
  // commands at start, and `s FILE` saves the input and `!`/`|` run programs, so only the harmless
  // ones stay exempt: a line or percent jump (`+42`, `+G`, `+F`, `+50%`) and a search (`+/text`).
  if (name === "less" || name === "more") {
    if (rest.some((w) => /^-[^-]*[oO]/.test(w))) return false;
    if (rest.some((w) => {
      const opt = w.split("=")[0];
      return w.startsWith("--") && opt.length >= 4
        && ("--log-file".startsWith(opt) || "--LOG-FILE".startsWith(opt));
    })) return false;
    if (rest.some((w) => w.startsWith("+") && !/^\+(?:[0-9]*[GgFfp%]?|[0-9]+%|\/[^\n]*)$/.test(w))) return false;
    // A lesskey file (`-k FILE`, `--lesskey-src=FILE`, `--lesskey-file`, `--lesskey-content`) can set
    // LESSOPEN in its `#env` section, which runs a program on every file less opens:
    // `less --lesskey-src=k .secret-guard-allow` rewrote the control. Found while checking every
    // earlier finding again.
    if (rest.some((w) => /^-[^-]*k/.test(w) || (w.startsWith("--") && w.split("=")[0].length >= 5
      && ["--lesskey-src", "--lesskey-file", "--lesskey-content"].some((o) => o.startsWith(w.split("=")[0]))))) return false;
  }
  // awk reads its operands, but its program can write (`print > f`, `print | "cmd"`), run
  // (`system()`, `"cmd" | getline`) and load (`@load "inplace"`), and gawk's `-i inplace`, `-f`,
  // `-o`, `-d` and `-p` read a program from a file or write one. It is a reader only with no option
  // but `-F`/`-v`, and a program with none of those constructs; a comparison `$1 > 3` asks, which
  // is the cheap direction. Listed so `awk '{print $1}' .secret-guard-allow` is not asked.
  if (AWK_NAMES.has(name)) {
    let program = null;
    for (let i = 0; i < rest.length; i++) {
      const w = rest[i];
      if (w === "--") { program = i + 1 < rest.length ? rest[i + 1] : null; break; }
      if (w === "-F" || w === "-v") { i++; continue; }
      if (/^-[Fv]./.test(w)) continue;
      if (w.startsWith("-")) return false;
      program = w;
      break;
    }
    return program !== null && !AWK_EFFECT_RE.test(program);
  }
  if (name === "uniq") {
    // `uniq [input [output]]` — a second operand is the output file, and `-` is an operand (stdin)
    // rather than an option: `printf '.*' | uniq - .secret-guard-allow` rewrote the control while
    // the operand count read one. Everything after `--` is an operand too.
    // `-f N`, `-s N` and `-w N` take their value as the next word; it is not an operand.
    let operands = 0;
    for (let i = 0; i < rest.length; i++) {
      const w = rest[i];
      if (w === "--") { operands += rest.length - i - 1; break; }
      if (/^-[fsw]$/.test(w)) { i++; continue; }
      if (w === "-" || !w.startsWith("-")) operands++;
    }
    return operands < 2;
  }
  return true;
}
// Assignments that may precede a reader without changing what it does. Any other assignment makes
// the command non-exempt: `exemptRead` used to drop the whole env prefix, so a variable that makes
// the reader RUN something — PAGER, LESSOPEN, GIT_EXTERNAL_DIFF, GIT_PAGER, GIT_CONFIG_*, EDITOR,
// HOME (a different config), RIPGREP_CONFIG_PATH (a config that adds `--pre`) — rode along on an
// exempt read: `LESSOPEN='|cp r .secret-guard-al* %s' less .secret-guard-allow`. Reported by review.
// The list is of variables known to be inert rather than of dangerous ones, since the dangerous
// ones cannot be enumerated across every reader; an unknown one errs toward the ask.
const INERT_ENV_RE = /^(?:LANG|LANGUAGE|LC_[A-Z]+|TZ|TERM|COLUMNS|LINES|NO_COLOR|FORCE_COLOR|CLICOLOR|CLICOLOR_FORCE|POSIXLY_CORRECT)$/;
// Reserved words that may open a simple command without being its command: `if cat …; then`.
const SEGMENT_KEYWORDS = new Set(["{", "!", "if", "then", "elif", "else", "do", "while", "until"]);
// Whether the operands of one simple command (quote-removed, redirections already dropped) only read.
function exemptRead(operands) {
  let k = 0;
  while (k < operands.length && SEGMENT_KEYWORDS.has(operands[k])) k++;
  for (; k < operands.length; k++) {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)\+?=/.exec(operands[k]);
    if (!m) break;
    if (!INERT_ENV_RE.test(m[1])) return false;
  }
  const words = operands.slice(k);
  return words.length > 0 && ALLOWLIST_READERS.has(path.basename(words[0])) && isReadOnlyInvocation(words);
}
const ALLOWLIST_NAME = ".secret-guard-allow";
// A name as a case-insensitive file system compares it with the allowlist's: in any letter case,
// and with `ſ` (U+017F, long s) folded to `s`, as APFS folds it. `.ſecret-guard-allow` is the
// allowlist on macOS, and neither git's icase pathspecs nor toLowerCase fold it, so a Write to it,
// `printf … > .ſecret-guard-allow` and a reset restoring it were allowed with no ask. Reported by
// review. No other character folds to a letter of the name.
function foldAllowlistName(name) {
  return String(name).normalize("NFC").replace(/\u017f/g, "s").toLowerCase();
}
// A quote-removed word containing any of these is command text some other program may run.
const COMMAND_TEXT_RE = /[\s;&|<>()`]/;
// How deep nested command text is modelled. Past it, the text is checked by a rough scan instead.
const MAX_ALLOWLIST_NESTING = 8;
// Every spelling of the allowlist file in a command that is not a known read, as the path would be
// reported. The command is tokenized ONCE per nesting level, into words carrying their simple-command
// index and any redirection they are the target of, plus heredoc bodies; every decision below reads
// those tokens.
//
// - A word the SHELL turns into the control path, which a literal matcher cannot see: the hook runs
//   before the shell does, so it never sees quote removal or expansion. Each round of review found
//   another spelling that rewrote the control with no ask — a glob (`> .secret-guard-*`),
//   part-quoting (`> .secret-guard-"allow"`), an escape (`> \.secret-guard-allow`), brace
//   alternatives (`tee .secret-guard-{allow,other}`), a character class with extra members
//   (`.secret-guard-allo[wx]`) and a variable (`f=allow; > .secret-guard-$f`). Every word is a
//   candidate, matched by `couldNameFile` in time linear in the word.
// - Words are split the way the shell splits them — quotes keep their spaces (`"a b"/.secret-…`) and
//   a `$(...)` group stays inside its word (`.secret-$(echo guard-allow)`). A regex split at every
//   space read the rest of a quoted word with its quoting inverted. Reported by review.
// - Command text NESTED in a word is modelled again, one level down, on its quote-removed value: the
//   string of `sh -c`/`bash -c`/`su -c`, an `eval` argument, a `$(...)` or backquote group, a
//   heredoc body, an assignment's value. Reading quoted text only as literal characters had let
//   `bash -c 'cp r .secret-guard-al*'`, `sh -c "cp r .secret-guard-allo?"`, `eval 'cp r …al*'` and
//   `bash -c 'cp r .secret-guard-$0' allow` through, where the raw-text pattern pass before it asked
//   on the first two. Reported by review. Any quoted word whose value holds a space or a shell
//   operator is treated as command text rather than only the string of a recognized shell, because
//   the program that runs it cannot be enumerated (`ssh`, `xargs sh -c`, `find -exec sh -c`,
//   `python -c "os.system('…')"`, `… | sh`); a literal mention in such a string was already judged by
//   the command INSIDE the string, so this adds asks only where a glob or expansion in quoted text
//   could name the file.
// - Linear: the previous version re-sliced and re-split the text before and after every mention, so
//   `cat` followed by 3,200 copies of the path (65 KB) took 6.0 s. Reported by review. Each level
//   now tokenizes its text once and derives each word's value once; a nested level's text is a
//   disjoint part of its parent's, so the whole scan is bounded by the nesting depth times the size.
function allowlistWriteTargets(command) {
  const out = new Set();
  allowlistScanChangesDirectory = /(^|[\s;&|(`])(cd|pushd|popd)(\s|$|[;&|)])/.test(command);
  scanAllowlistWrites(command, 0, out);
  return [...out];
}
function scanAllowlistWrites(text, depth, out) {
  if (depth > MAX_ALLOWLIST_NESTING) {
    // Too deeply nested to model: any chunk that could name the file once every quote is gone asks.
    for (const chunk of text.split(/[\s;&|<>()`]+/)) {
      const bare = chunk.replace(/["'\\]/g, "");
      if (bare.toLowerCase().includes(ALLOWLIST_NAME) || couldNameFile(bare, ALLOWLIST_NAME)) {
        out.add(ALLOWLIST_NAME + " (nested too deeply to inspect)");
        return;
      }
    }
    return;
  }
  const { words, bodies } = shellTokens(text);
  // A heredoc body is commands when a shell reads it and data otherwise; it is modelled either way,
  // as the whole-command word split used to include it.
  for (const body of bodies) scanAllowlistWrites(body, depth + 1, out);
  let interpreterHeredoc = false;
  for (let i = 0; i < words.length;) {
    let j = i + 1;
    while (j < words.length && words[j].seg === words[i].seg) j++;
    if (scanAllowlistSegment(words.slice(i, j), depth, out)) interpreterHeredoc = true;
    i = j;
  }
  // `python3 - <<'EOF'` runs its body as a program, which may assemble the name as inline code does.
  // Bodies are not tied to their command by the tokenizer, so any body on a level where an
  // interpreter reads a heredoc is checked.
  if (interpreterHeredoc && bodies.some(assemblesAllowlistName)) out.add(ALLOWLIST_NAME + " (named by a program in a heredoc)");
}
// Whether a git command rewrites the working tree's allowlist without naming it: a checkout or
// restore whose pathspec covers it (`git checkout HEAD~1 -- .`, `git restore --source=X :/`), or a
// checkout, switch, hard reset or stash that moves the tree to a revision whose allowlist differs
// (`git reset --hard HEAD~1`). Each restored an older, broader allowlist with no ask. Found while
// checking every earlier finding again. Decided against the repository, comparing what the command
// would bring in with what it replaces: a path checkout or hard reset overwrites the file on disk, so
// the revision is compared with the disk; a branch switch or `reset --merge`/`--keep` carries a local
// edit across, so the revision is compared with HEAD. A revision git cannot resolve is looked up as a
// remote branch, as `git switch` guesses it, and otherwise the command fails and changes nothing. An
// argument the shell expands (`git checkout $B`) cannot be resolved here, so it asks when the
// repository has an allowlist at all. Answers are cached per process: a line of 3,000 `git stash;`
// ran git for each one and took 70 s, past the hook timeout that lets the command run.
const GIT_TREE_WRITERS = new Set(["checkout", "restore", "reset", "switch", "stash", "checkout-index", "read-tree"]);
// Commands that bring another commit's tree in: `git revert HEAD` after a narrowing commit, or a merge
// or rebase onto a branch with a broader allowlist, restored it with no ask. Reported by review. A
// fetch (pull) or a mailbox (am) is not known here, so those ask whenever the repository has an
// allowlist.
const GIT_HISTORY_WRITERS = new Set(["revert", "cherry-pick", "merge", "rebase", "pull", "am"]);
const GIT_HISTORY_VALUE_OPTIONS = new Set(["-m", "--mainline", "--message", "-s", "--strategy", "-X", "--strategy-option",
  "-F", "--file", "--into-name", "--cleanup", "--exec", "--empty", "-C", "--gpg-sign"]);
const GIT_TREE_VALUE_OPTIONS = new Set(["-b", "-B", "--orphan", "-c", "-C", "--create", "--force-create", "--conflict",
  "-U", "--unified", "--inter-hunk-context", "--prefix"]);
const treeWriteAnswers = new Map();
function cachedGit(args, opts) {
  const key = (opts ? "icase\0" : "") + args.join("\0");
  if (!treeWriteAnswers.has(key)) treeWriteAnswers.set(key, runGit(args, opts));
  return treeWriteAnswers.get(key);
}
// The allowlist is looked up as a case-insensitive file system finds it (see foldAllowlistName): a
// tracked `.SECRET-GUARD-ALLOW` or `.ſecret-guard-allow` is the file the hook reads there, and the
// exact pathspec never matched it, so `git reset --hard HEAD~1` restored an older exemption with no
// ask. Reported by review. `ſ` can stand only for the name's one `s`, so the allowlist has two
// spellings up to ASCII case, and git's icase magic matches each exactly: the diff reads those two
// paths and nothing else. Listing the top-level names to fold them instead cost a listing per
// spelling of each revision, and 700 spellings of one commit in a repository of 100,000 files ran
// the hook past its timeout. Found while checking the fix. The pathspec modes the environment may set
// are switched off for the call, since literal mode reads the magic as a name.
const ALLOWLIST_SPELLINGS = [":(top,icase).secret-guard-allow", ":(top,icase).\u017fecret-guard-allow"];
const ALLOWLIST_ANY_CASE = { env: { ...process.env, GIT_LITERAL_PATHSPECS: "0", GIT_GLOB_PATHSPECS: "0", GIT_NOGLOB_PATHSPECS: "0", GIT_ICASE_PATHSPECS: "0" } };
// The value the shell hands git for a word, with `~` and `$HOME` expanded only where the shell
// expands them: a leading unquoted `~` in a word of its own, and `$HOME`/`${HOME}` unquoted or in
// double quotes. `'~/B'`, `"~/B"`, `\~/B` and `--git-dir=~/B` stay literal, as git receives them;
// expanding those resolved a directory git never reads. Found while checking the fix.
function shellHomeValue(value, raw, prefix) {
  const text = raw === undefined ? null : raw.slice(prefix.length);
  if (text === null) return value;
  if (!prefix && (text === "~" || text.startsWith("~/"))) return path.join(os.homedir(), value.slice(1));
  // A tilde followed by quoting (`~"/B"`, `~'/B'`, `~\/B`, `~""`) is expanded by zsh and left literal
  // by bash, and Claude Code runs whichever the user has: either reading may be the directory git
  // uses, so the caller asks. Found while checking the fix.
  if (!prefix && /^~["'\\]/.test(text) && (value === "~" || value.startsWith("~/"))) return null;
  // `~+` (PWD), `~-` (OLDPWD), `~user` and zsh's named directories are expanded by the shell too, to
  // directories not modelled here, so the caller asks. Found while checking the fix.
  if (!prefix && text.startsWith("~") && !(text === "~" || text.startsWith("~/"))) return null;
  if (/^"?\$(?:HOME|\{HOME\})(?=\/|"|$)/.test(text)) return value.replace(/^\$(?:HOME|\{HOME\})/, os.homedir());
  return value;
}
function gitRewritesAllowlist(args, raws = []) {
  let at = 0, cwd = process.cwd(), workTreeWord = null, gitDirWord = null, cwdUnknown = false;
  // An expanded `-C` or `--work-tree` value is not known here; the hook's own directory is the
  // best reading of it (`git -C "$PWD" …`, `D=.; git -C $D …`), where resolving the text found no
  // repository and let `git --work-tree="$PWD" checkout REV` restore an older allowlist silently.
  // Found while checking the fix.
  // The shell expands `~` and `$HOME` before git reads a value, so `--git-dir ~/B/.git` resolved to
  // `./~/B/.git`, found no repository and allowed. Found while checking the fix.
  const known = (v) => !/[$`\u0000]/.test(v);
  let shellDependent = false;
  const value = (k, prefix = "") => {
    const v = shellHomeValue(args[k].slice(prefix.length), raws[k], prefix);
    if (v === null) { shellDependent = true; return args[k].slice(prefix.length); }
    return v;
  };
  while (at < args.length && args[at].startsWith("-")) {
    const w = args[at];
    const next = at + 1 < args.length ? value(at + 1) : null;
    if (w === "-C" && next !== null) {
      if (known(next)) cwd = path.resolve(cwd, next);
      else cwdUnknown = true;
    }
    if (w === "--work-tree" && next !== null) workTreeWord = next;
    if (w.startsWith("--work-tree=")) workTreeWord = value(at, "--work-tree=");
    if (w === "--git-dir" && next !== null) gitDirWord = next;
    if (w.startsWith("--git-dir=")) gitDirWord = value(at, "--git-dir=");
    at += GIT_GLOBAL_VALUE_OPTIONS.has(w) ? 2 : 1;
  }
  const sub = args[at];
  if (!GIT_TREE_WRITERS.has(sub) && !GIT_HISTORY_WRITERS.has(sub)) return false;
  if (shellDependent) return true;
  // `--git-dir` names the repository and leaves the current directory as the work tree, so from a
  // repository without an allowlist `git --git-dir=B/.git reset --hard HEAD~1` wrote B's older
  // allowlist into it with no ask. Both values are relative to the directory after every `-C`, as
  // git reads them (`--work-tree=. -C B` is B), and every git call below carries them. A repository
  // the shell names cannot be read here, so it asks. Reported by review.
  if (gitDirWord !== null && !known(gitDirWord)) return true;
  // Beside a `-C` the shell names, the repository is unknown: a relative `--git-dir` is read from
  // there, and with only `--work-tree` given git finds the repository from there too, so
  // `git -C "$X" --work-tree=/abs/B reset --hard HEAD~1` was judged as the hook's own repository
  // over B's work tree, a pairing git never makes. Found while checking the fix.
  // With `--git-dir` given and `--work-tree` omitted, the work tree is that unknown directory too, so
  // only both selectors spelled absolute leave nothing to the expansion. The check tested `--git-dir`
  // twice, and `git -C "$X" --git-dir=/abs/B/.git reset --hard HEAD~1` was judged against the hook's
  // own directory. Reported by review.
  const absolute = (v) => v !== null && path.isAbsolute(v);
  if (cwdUnknown && (gitDirWord !== null || workTreeWord !== null)
      && !(absolute(gitDirWord) && absolute(workTreeWord))) return true;
  const selectors = ["-C", cwd];
  if (gitDirWord !== null) selectors.push("--git-dir=" + path.resolve(cwd, gitDirWord));
  if (workTreeWord !== null && known(workTreeWord)) {
    selectors.push("--work-tree=" + path.resolve(cwd, workTreeWord));
    cwd = path.resolve(cwd, workTreeWord);
  }
  const top = cachedGit([...selectors, "rev-parse", "--show-toplevel"]);
  if (!top.ok) return false;
  const root = top.stdout.trim();
  // Every later call runs at the top of the work tree with the repository named outright, so the
  // allowlist is read by its plain name: `:(top)` pathspec magic is a file name that matches nothing
  // under GIT_LITERAL_PATHSPECS, and every restore was then allowed. Found while checking the fix.
  const gitDir = cachedGit([...selectors, "rev-parse", "--absolute-git-dir"]);
  if (!gitDir.ok) return false;
  const repo = ["-C", root, "--git-dir=" + gitDir.stdout.trim(), "--work-tree=" + root];
  const file = foldAllowlistName(path.join(root, ALLOWLIST_NAME));
  const onDisk = fs.existsSync(path.join(root, ALLOWLIST_NAME));
  const tracked = () => {
    if (onDisk) return true;
    const listed = cachedGit([...repo, "ls-files", "-z", "--", ...ALLOWLIST_SPELLINGS], ALLOWLIST_ANY_CASE);
    return !listed.ok || listed.stdout.length > 0;
  };
  const rest = args.slice(at + 1);
  // An expanded word: its value is not known here.
  const unknown = (w) => /[$`\u0000]/.test(w);
  if (rest.some(unknown)) return tracked();
  // The revision a word names, or null when git cannot resolve it (a remote branch is guessed).
  const revision = (w) => {
    const name = w === "-" ? "@{-1}" : /^\d+$/.test(w) && sub === "stash" ? "stash@{" + w + "}" : w;
    if (cachedGit([...repo, "rev-parse", "--verify", "-q", name + "^{tree}"]).ok) return name;
    const remote = cachedGit([...repo, "for-each-ref", "--format=%(refname)", "--count=1", "refs/remotes/*/" + name]);
    return remote.ok && remote.stdout.trim() ? remote.stdout.trim() : null;
  };
  // Whether two versions of the allowlist differ: a revision against the disk (`disk`) or against
  // another revision; null is the index. `git diff --quiet` exits 1 when they differ, over the
  // allowlist's two spellings (see ALLOWLIST_SPELLINGS).
  const differs = (from, to) => !cachedGit([...repo, "diff", "--quiet", "--no-ext-diff", "--no-textconv", ...(from ? [from] : []), ...(to ? [to] : []),
    "--", ...ALLOWLIST_SPELLINGS], ALLOWLIST_ANY_CASE).ok;
  const covers = (spec) => {
    let abs;
    const topMagic = /^:(?:\/|\(top\))(.*)$/.exec(spec);
    if (topMagic) abs = path.join(root, topMagic[1]);
    else if (spec.startsWith(":")) return true;          // other pathspec magic: not modelled
    else abs = path.resolve(cwd, spec);
    const low = foldAllowlistName(abs).replace(/[\\/]+$/, "");
    if (/[*?[]/.test(spec)) {
      // git matches a pathspec glob against the whole path, so only the last part is judged.
      const dir = path.dirname(low), base = path.basename(low);
      // A last part of wildcards and classes alone (`*[w]`, `[.]*`) may match it too: the name
      // matcher wants a literal before it counts a word. Found while checking the fix.
      return /[*?[]/.test(dir) || !/[^*?[\]!^]/.test(base.replace(/\[[^\]]*\]/g, "")) || couldNameWord(base, ALLOWLIST_NAME);
    }
    return low === file || file.startsWith(low + path.sep) || low === foldAllowlistName(root);
  };
  if (GIT_HISTORY_WRITERS.has(sub)) {
    if (sub === "pull" || sub === "am") return tracked();
    const revs = [];
    let onto = null, control = null;
    for (let k = 0; k < rest.length; k++) {
      const w = rest[k];
      if (w === "--") break;
      if (/^--(?:continue|abort|skip|quit)$/.test(w)) { control = w; continue; }
      if (w === "--onto") { onto = rest[++k] || ""; continue; }
      if (w.startsWith("--onto=")) { onto = w.slice(7); continue; }
      if (GIT_HISTORY_VALUE_OPTIONS.has(w) || (sub === "rebase" && w === "-x")) { k++; continue; }
      if (w.startsWith("-")) continue;
      revs.push(w);
    }
    // --abort and --skip put back or drop a step's tree; --continue and --quit write none.
    if (control) return control === "--abort" || control === "--skip" ? tracked() : false;
    // A range or a negated revision is not modelled.
    const named = revs.map((r) => (/\.\.|^\^/.test(r) ? null : revision(r)));
    if (named.some((r) => !r) || (onto !== null && !revision(onto))) return tracked();
    if (sub === "merge" || sub === "rebase") {
      const targets = [...named, ...(onto !== null ? [revision(onto)] : [])];
      if (!targets.length) {
        const upstream = revision("@{upstream}");
        if (!upstream) return false;
        targets.push(upstream);
      }
      return targets.some((t) => differs("HEAD", t));
    }
    // revert and cherry-pick apply each commit's own change to the allowlist, if it has one.
    return named.some((c) => {
      const listed = cachedGit([...repo, "diff-tree", "--root", "-m", "--no-commit-id", "--name-only", "-z", "-r", c,
        "--", ...ALLOWLIST_SPELLINGS], ALLOWLIST_ANY_CASE);
      return !listed.ok || listed.stdout.length > 0;
    });
  }
  const dash = rest.indexOf("--");
  const words = [], opts = [];
  let source = null, pathspecFile = false;
  for (let k = 0; k < (dash < 0 ? rest.length : dash); k++) {
    const w = rest[k];
    if (w === "--source" || w === "-s") { source = rest[++k] || ""; continue; }
    if (w.startsWith("--source=")) { source = w.slice(9); continue; }
    // A short bundle whose s ends it takes the next word (`-Ws REV`); one with s inside it takes the
    // rest of the word (`-sREV`, `-WsREV`). Found while checking the fix.
    const bundle = sub === "restore" && /^-([A-Za-z]*?)s(.*)$/.exec(w);
    if (bundle && !w.startsWith("--")) {
      if (bundle[1]) opts.push("-" + bundle[1]);
      source = bundle[2] || rest[++k] || "";
      continue;
    }
    if (/^--pathspec-from-file(?:=|$)/.test(w)) { pathspecFile = true; if (w === "--pathspec-from-file") k++; continue; }
    if (sub === "stash" && (w === "-m" || w === "--message")) { k++; continue; }
    if (GIT_TREE_VALUE_OPTIONS.has(w)) { k++; continue; }
    if (w.startsWith("-") && w !== "-") opts.push(w); else words.push(w);
  }
  const after = dash < 0 ? [] : rest.slice(dash + 1);
  const has = (...names) => opts.some((o) => names.includes(o) || names.some((n) => n.length === 2 && /^-[A-Za-z]+$/.test(o) && o.includes(n[1])));
  const coversAny = (paths) => pathspecFile || paths.some(covers);
  if (!tracked()) {
    // No allowlist on disk: only a revision that brings one in can write it.
    if (sub === "checkout-index" || (sub === "restore" && !rest.some((w) => /^(?:-[A-Za-z]*s|--source)/.test(w)))) return false;
  }
  if (sub === "restore") {
    if (has("--staged", "-S") && !has("--worktree", "-W")) return false;
    if (!coversAny([...words, ...after])) return false;
    const from = source ? revision(source) : has("--staged", "-S") ? "HEAD" : null;
    if (source && !from) return false;
    return from ? differs(from) : differs(null);
  }
  if (sub === "checkout") {
    let rev = null, paths = after;
    if (dash >= 0) rev = words[0] || null;
    else if (words.length && revision(words[0])) { rev = words[0]; paths = words.slice(1); }
    else paths = words;
    if (paths.length || pathspecFile) {
      if (!coversAny(paths)) return false;
      const from = rev ? revision(rev) : null;
      if (rev && !from) return false;
      return from ? differs(from) : differs(null);
    }
    const target = rev ? revision(rev) : null;
    // A forced switch overwrites local edits, so the target is compared with the disk.
    if (has("-f", "--force")) return differs(target || "HEAD");
    return !!target && differs("HEAD", target);
  }
  if (sub === "switch") {
    const target = words.length ? revision(words[words.length - 1]) : null;
    if (has("-f", "--force", "--discard-changes")) return differs(target || "HEAD");
    return !!target && differs("HEAD", target);
  }
  if (sub === "reset") {
    const target = revision(words[0] || "HEAD");
    if (!target) return false;
    if (has("--hard")) return differs(target);
    if (has("--merge", "--keep")) return differs("HEAD", target);
    return false;
  }
  if (sub === "stash") {
    const action = words[0] || "push";
    if (action === "push" || action === "save" || (action.startsWith("-") && action !== "-")) {
      // `stash save` takes a message, not paths.
      const paths = action === "save" ? [] : [...words.slice(action === "push" ? 1 : 0), ...after];
      if (paths.length && !coversAny(paths)) return false;
      return differs("HEAD");
    }
    if (action !== "apply" && action !== "pop" && action !== "branch") return false;
    const ref = revision(words[action === "branch" ? 2 : 1] || "stash@{0}");
    if (!ref) return false;
    // A `-u` stash keeps untracked files in its third parent, a root commit, where an allowlist it
    // stashed lives in any spelling (see ALLOWLIST_SPELLINGS).
    const listed = cachedGit([...repo, "diff-tree", "--root", "--no-commit-id", "--name-only", "-z", "-r", ref + "^3",
      "--", ...ALLOWLIST_SPELLINGS], ALLOWLIST_ANY_CASE);
    const untracked = listed.ok && listed.stdout.length > 0;
    return differs(ref) || (untracked && differs(ref + "^3"));
  }
  if (sub === "checkout-index") return (has("--all", "-a") || coversAny([...words, ...after])) && differs(null);
  const tree = words.length ? revision(words[words.length - 1]) : null;
  return has("-u") && !!tree && differs(tree);
}
function scanAllowlistSegment(group, depth, out) {
  const parts = group.map((w) => wordParts(w.raw));
  // The words the command itself receives: redirection operators and their targets belong to the
  // shell. Counting them let `uniq .secret-guard-allow 2>/dev/null` read as uniq with an output
  // operand and ask. Reported by review. A write redirection whose target names the file is decided
  // on its own below, whatever the command is.
  const operands = [];
  for (let k = 0; k < group.length; k++) if (!group[k].redir) operands.push(parts[k].value);
  // `eval` joins its arguments and runs the result: `eval cp r .secret-guard-al'*'` has no single
  // word that is command text. The joined value covers those words, so they are not modelled twice.
  let evalAt = 0;
  while (evalAt < operands.length && (operands[evalAt] === "command" || operands[evalAt] === "builtin")) evalAt++;
  const evaluated = operands[evalAt] === "eval";
  if (evaluated) scanAllowlistWrites(operands.slice(evalAt + 1).join(" "), depth + 1, out);
  let operandIndex = -1;
  let exempt = null;
  // Programs that expand a pattern themselves or assemble the name at run time, where no shell word
  // spells it: `find -name '.secret-guard-al*' -exec cp rules {} +` (the quoted glob is find's, not
  // the shell's) and `python3 -c "open('.secret-guard-'+'allow','a')"`. Reported by review.
  const at = commandWordIndex(operands);
  const executable = path.basename(operands[at] || "");
  const args = operands.slice(at + 1);
  if (executable === "find" && findRewritesAllowlist(args)) out.add(ALLOWLIST_NAME + " (matched by find)");
  if (executable === "git") {
    const raws = [];
    for (let k = 0; k < group.length; k++) if (!group[k].redir) raws.push(group[k].raw);
    // A `GIT_DIR=`/`GIT_WORK_TREE=` prefix selects the repository as `--git-dir`/`--work-tree` do, and
    // was dropped: `GIT_DIR=/B/.git GIT_WORK_TREE=/B git reset --hard HEAD~1` restored B's allowlist
    // with no ask. They are read as those options. Reported by review.
    const envOptions = [];
    for (let k = 0; k < at; k++) {
      const m = /^(GIT_DIR|GIT_WORK_TREE)=([\s\S]*)$/.exec(operands[k]);
      if (m) envOptions.push((m[1] === "GIT_DIR" ? "--git-dir=" : "--work-tree=") + m[2]);
    }
    if (gitRewritesAllowlist([...envOptions, ...args], [...envOptions, ...raws.slice(at + 1)])) out.add(ALLOWLIST_NAME + " (restored by git)");
  }
  const contentsCopy = directoryCopyWritesAllowlist(executable, operands, at);
  if (contentsCopy) out.add(ALLOWLIST_NAME + " (copied with the contents of '" + contentsCopy + "')");
  const sedScript = operands.some((o) => /^g?sed$/.test(path.basename(o)));
  const interpreter = INLINE_INTERPRETER_RE.test(executable) || AWK_NAMES.has(executable);
  if (interpreter && inlineCode(executable, args, group).some(assemblesAllowlistName)) {
    out.add(ALLOWLIST_NAME + " (named by inline code)");
  }
  for (let k = 0; k < group.length; k++) {
    const w = group[k], p = parts[k];
    if (!w.redir) operandIndex++;
    for (const sub of p.subs) scanAllowlistWrites(sub, depth + 1, out);
    const commandText = COMMAND_TEXT_RE.test(p.value);
    if (commandText && !(evaluated && !w.redir && operandIndex > evalAt)) scanAllowlistWrites(p.value, depth + 1, out);
    // A heredoc delimiter and a here-string are not files.
    if (w.redir === "heredoc" || w.redir === "herestring") continue;
    // A substitution in a WRITE position — a redirect target, an operand of a command that writes
    // the files it is given, or an assignment — is the path being written, whatever the command
    // inside it is. Each mention was judged by its inner command, a reader, and the outer word is
    // pure expansion, so `printf x >> "$(ls .secret-guard-allow)"`, `cp rules $(git ls-files
    // .secret-guard-allow)` and `tee -a $(ls -d .secret-guard-a*)` rewrote the control with no ask.
    // Reported by review. There the substitution counts when its text could name the file or holds a
    // fragment of the name, since `$(printf .secret-guard-%s allow)` assembles it. An assignment is
    // a write position because the variable is the path a later command uses.
    //
    // Any other command's operand is NOT a write position. Counting every non-reader's operand, with
    // "secret" and "allow" anywhere in the substitution as the evidence, asked "writing to …" on the
    // commit message Claude Code writes as `git commit -m "$(cat <<'EOF' … EOF)"` whenever the prose
    // mentioned a client secret and allowing something, and on `gh pr create --body "$(cat …)"`.
    // Reported by review. Such an operand still asks when a word of the substitution would itself
    // expand to the file (`some-tool "$(ls .secret-guard-a*)"`), the evidence a literal operand gives;
    // prose in a heredoc body is never that. echo and printf only print their operands, so
    // `echo "$(cat .secret-guard-allow)"` stays a read either way.
    if (p.subs.length && w.redir !== "read") {
      const assignment = !w.redir && at > operandIndex;
      const writePosition = w.redir === "write" || assignment
        || (!w.redir && operandIndex > at && writesItsOperands(executable, args));
      if (writePosition) {
        if (p.subs.some((sub) => substitutionCouldName(sub, depth, true))) { out.add(w.raw); continue; }
      } else if (!PRINT_ONLY_COMMANDS.has(executable) && p.subs.some((sub) => substitutionCouldName(sub, depth, false))) {
        if (exempt === null) exempt = exemptRead(operands);
        if (!exempt) { out.add(w.raw); continue; }
      }
    }
    // The literal spelling inside a larger word (`open('.secret-guard-allow','w')`) counts as well,
    // unless the word is command text, whose own level judges it by the command it belongs to.
    // So does the name glued to what precedes it where that prefix is not part of the file name:
    // sed's `w`/`W` command (`s/^/x/w.secret-guard-allow`, `1w.secret-guard-allow`, which macOS sed
    // writes) and a host path (`localhost:.secret-guard-allow`, `user@host:…`) were read as naming
    // some other file. Reported by review. Only those two prefixes, so `my.secret-guard-allow` is
    // still another file.
    const glued = !commandText && p.value.toLowerCase().endsWith(ALLOWLIST_NAME)
      && (p.value[p.value.length - ALLOWLIST_NAME.length - 1] === ":"
        || (sedScript && /[wW]$/.test(p.value.slice(0, -ALLOWLIST_NAME.length))));
    if (!glued && !couldNameFile(w.raw, ALLOWLIST_NAME) && (commandText || !literalMention(p.outer))) continue;
    // Named as written when a substitution was cut out of it: the value then holds the `$_`
    // placeholder, and the ask read "writing to '$_/.secret-guard-allow'". Reported by review.
    const shown = p.subs.length ? w.raw : p.value;
    if (w.redir === "write") { out.add(shown); continue; }
    if (!w.redir && !p.subs.length && copySourceIsOnlyRead(executable, operands, at, operandIndex, p.value)) continue;
    if (exempt === null) exempt = exemptRead(operands);
    if (!exempt) out.add(shown);
  }
  return interpreter && group.some((w) => w.redir === "heredoc");
}
// Whether a cp/mv/ditto/install/ln operand that could name the allowlist is only a SOURCE the
// command reads, with nothing written under that name. Every operand of a file-writing command was
// counted as written, so `cp -r template/.* .` and `mv src/.[!.]* dest/` asked "writing to
// 'template/.*'" — a dot-glob of the source directory, which is where dotfiles are copied from.
// Reported by review. The destination operand (the last one, or the -t/--target-directory value) is
// still judged as before, and a source still asks when the command does write the name:
// - a source spelling the name literally, copied INTO a directory, writes <dir>/.secret-guard-allow;
//   mv of it removes the control either way, so a literal mv source always asks;
// - a glob source asks when its directory holds the allowlist (the copy would write it into the
//   destination, the move would remove it), or when that directory is not a plain path.
// The directory is resolved against the hook's cwd, so any line that changes directory keeps the
// old answer, as does an option this parser does not know.
const COPY_COMMANDS = new Set(["cp", "mv", "ditto", "install", "ln", "gcp", "gmv", "ginstall"]);
const COPY_VALUE_OPTIONS = new Set(["-S", "--suffix", "-m", "--mode", "-o", "--owner", "-g", "--group", "-B", "--backup-suffix"]);
let allowlistScanChangesDirectory = false;
// A link is never only a read: `ln`/`link`, and cp making links (`-l`/`--link`, `-s`/
// `--symbolic-link`), give the source a second name, and a write through that name rewrites the
// source. `ln -s .secret-guard-allow notes.txt && echo '.*' >> notes.txt` passed once the literal
// source counted as read. Reported by review. Short bundles (`cp -rl`, `cp -Rs`) count too. Only the
// literal name matters: a link to a glob source names files other than the allowlist.
function makesLinks(executable, operands, at) {
  if (/^g?ln$/.test(executable) || executable === "link") return true;
  if (!/^g?cp$/.test(executable)) return false;
  for (let k = at + 1; k < operands.length; k++) {
    const a = operands[k];
    if (a === "--") break;
    if (a === "--link" || a === "--symbolic-link") return true;
    if (/^-[A-Za-z]+$/.test(a) && /[ls]/.test(a)) return true;
  }
  return false;
}
function copySourceIsOnlyRead(executable, operands, at, operandIndex, value) {
  if (!COPY_COMMANDS.has(executable) || allowlistScanChangesDirectory) return false;
  const positional = [];
  let target = null, targetGiven = false, dashDash = false;
  for (let k = at + 1; k < operands.length; k++) {
    const a = operands[k];
    if (!dashDash && a === "--") { dashDash = true; continue; }
    if (!dashDash && a.startsWith("-") && a.length > 1) {
      if (a === "-t" || a === "--target-directory") {
        if (k === operandIndex - 1 || k + 1 >= operands.length) return false;
        target = operands[++k]; targetGiven = true;
        if (k === operandIndex) return false;
        continue;
      }
      if (a.startsWith("--target-directory=")) { target = a.slice(a.indexOf("=") + 1); targetGiven = true; continue; }
      if (/^-[A-Za-z]*t./.test(a) && !a.startsWith("--")) return false;
      if (COPY_VALUE_OPTIONS.has(a)) { if (k + 1 === operandIndex) return false; k++; }
      continue;
    }
    positional.push(k);
  }
  if (!positional.includes(operandIndex)) return false;
  if (!targetGiven) {
    if (positional.length < 2 || operandIndex === positional[positional.length - 1]) return false;
    target = operands[positional[positional.length - 1]];
  }
  if (path.basename(value).toLowerCase() === ALLOWLIST_NAME) {
    if (executable === "mv" || executable === "gmv" || makesLinks(executable, operands, at)) return false;
    const sources = positional.length - (targetGiven ? 0 : 1);
    if (targetGiven || sources > 1 || target.endsWith("/") || /[$`*?[{]/.test(target)) return false;
    try { if (fs.statSync(path.resolve(target)).isDirectory()) return false; } catch (e) { /* a new file */ }
    return true;
  }
  const slash = value.lastIndexOf("/");
  const directory = slash < 0 ? "." : (value.slice(0, slash) || "/");
  if (/[$`*?[{\\]/.test(directory)) return false;
  try { fs.lstatSync(path.resolve(directory, ALLOWLIST_NAME)); return false; } catch (e) { return true; }
}
// A copy of a directory's CONTENTS writes every file in it, the allowlist included, and no word of
// the command spells the name: `cp -r tpl/. .`, `cp -R tpl/. ./`, `rsync -a tpl/ ./` and `ditto tpl .`
// replaced the root allowlist with a template's `.*` with no ask, while `cp -r tpl/.* .` asked.
// Reported by review. commandWrites already models these forms for the commit inspection: every cp
// given `dir/.`, rsync and BSD cp given `dir/`, and ditto given any directory. Such a source asks
// when the copy would write `.secret-guard-allow` into its destination:
// - the source directory holds one on disk, or the source is not a plain path this can resolve (a
//   variable, a glob, `~`, a remote rsync source, or a line that changes directory first) — and the
//   destination is somewhere an allowlist is read or one step from being read: inside this
//   repository, the root of another work tree, or a path that cannot be resolved;
// - the source does not exist yet (the line creates it) and the destination is where the governing
//   allowlist lives — the repository root — or cannot be resolved.
// `cp -r src/. build/` of a directory holding no allowlist stays silent, as does a backup of the
// repository to a directory outside any work tree. Returns the source word.
const DITTO_VALUE_OPTIONS = new Set(["--arch", "--bom"]);
function directoryCopyWritesAllowlist(executable, operands, at) {
  if (!/^(g?cp|rsync|ditto)$/.test(executable)) return "";
  const rsync = executable === "rsync", ditto = executable === "ditto";
  const positional = [];
  let target = null, dashDash = false;
  for (let k = at + 1; k < operands.length; k++) {
    const a = operands[k];
    if (!dashDash && a === "--") { dashDash = true; continue; }
    if (!dashDash && a.startsWith("-") && a.length > 1) {
      if (rsync) { if (RSYNC_VALUE_OPTIONS.has(a) || /^-[A-Za-z]*[efTMB]$/.test(a)) k++; continue; }
      if (ditto) { if (DITTO_VALUE_OPTIONS.has(a)) k++; continue; }
      if (a === "-t" || a === "--target-directory") { target = operands[++k] || ""; continue; }
      if (a.startsWith("--target-directory=")) { target = a.slice(a.indexOf("=") + 1); continue; }
      if (COPY_VALUE_OPTIONS.has(a)) k++;
      continue;
    }
    positional.push(a);
  }
  if (target === null) target = positional.length > 1 ? positional.pop() : null;
  if (target === null) return "";
  const unresolved = (w) => /[$`*?[{\\~]/.test(w) || (rsync && /^[^/]*:/.test(w));
  const destinationUnknown = unresolved(target) || allowlistScanChangesDirectory;
  const destination = destinationUnknown ? "" : canonicalPath(path.resolve(target));
  const root = destinationUnknown ? "" : canonicalPath(projectRoot());
  const isRoot = () => destinationUnknown || destination === root;
  // Where a copied allowlist can matter: this repository (whose root file governs it, and where a
  // nested copy is one `mv` away from it) or the root of another work tree. A backup outside any
  // repository (`rsync -av ./ /tmp/backup/`) receives a file nothing reads.
  const governed = () => {
    if (isRoot() || destination === root || destination.startsWith(root + path.sep)) return true;
    try { fs.lstatSync(path.join(destination, ".git")); return true; } catch (e) { return false; }
  };
  for (const s of positional) {
    if (!ditto && !/\/\.?$/.test(s)) continue;
    const directory = s.replace(/\/\.?$/, "") || (s.startsWith("/") ? "/" : ".");
    if (unresolved(directory) || allowlistScanChangesDirectory) {
      if (governed()) return s;
      continue;
    }
    let stat = null;
    try { stat = fs.statSync(path.resolve(directory)); } catch (e) { /* not there yet */ }
    if (stat && !stat.isDirectory()) continue;
    if (stat) {
      try { fs.lstatSync(path.resolve(directory, ALLOWLIST_NAME)); } catch (e) { continue; }
      if (governed()) return s;
      continue;
    }
    if (isRoot()) return s;
  }
  return "";
}
// The index of the command word in a simple command's operands: past reserved words, assignments,
// and wrappers that run the next word (`sudo`, `env`, `nohup`, …) with their options.
const RUNS_NEXT_WORD = new Set(["sudo", "command", "exec", "time", "nohup", "env", "builtin", "nice", "doas"]);
function commandWordIndex(operands) {
  let k = 0;
  while (k < operands.length && SEGMENT_KEYWORDS.has(operands[k])) k++;
  for (;;) {
    while (k < operands.length && /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(operands[k])) k++;
    // A wrapper with its own option table (`timeout 5 cp …`, `nice -n 5 cp …`) skips its options'
    // values and its operands, so the duration is not read as the command.
    if (k < operands.length && EXEC_WRAPPERS.has(path.basename(operands[k]))) {
      const start = wrapperCommandStart(operands, k);
      if (start.next <= k) return k;
      k = start.next;
      continue;
    }
    if (k < operands.length && RUNS_NEXT_WORD.has(path.basename(operands[k]))) {
      k++;
      while (k < operands.length && operands[k].startsWith("-")) k++;
      continue;
    }
    return k;
  }
}
// Commands whose operands are printed, never opened or written.
const PRINT_ONLY_COMMANDS = new Set(["echo", "printf", ":", "true", "false"]);
// Whether text holds a piece of the allowlist's name that string concatenation, a format string or
// a variable could complete: `.secret-guard-'+'allow`, `(".secret-guard-" "allow")`,
// `printf .secret-guard-%s allow`. Case-folded, since macOS file names are.
// Program text that could build the allowlist's name: a fragment only the name itself carries.
// "secret" and "allow" both appearing was accepted as well, and that is ordinary application code —
// `python3 -c "…['allowed_secrets']"`, `node -e "…process.env.ALLOW_SECRET_ROTATION"`,
// `awk '/secret/ && /allow/' config.txt`, a `manage.py shell` heredoc touching SECRET_KEY and
// ALLOWED_HOSTS — each of which asked about "writing to .secret-guard-allow". Reported by review.
// The fragments are of the FILE NAME, leading dot included: a bare "secret-guard" is the hook's own
// name, and `python3 -c "print('see secret-guard docs')"` or a node one-liner joining
// 'hooks','secret-guard','secret-guard.js' asked about writing the allowlist. Reported by review.
// ".secret-g" is whole on the left of every split after its ninth character and "guard-allow" on the
// right of every split before it, so splitting the name anywhere still leaves one of them whole
// (`'.secret-guard-'+'allow'`, `'.secret-guard-al'+'low'`, `'.secret-gu'+'ard-allow'`,
// `'.secret-'+'guard-allow'`) — the old "secret-guard" left `'.secret-gu'+'ard-allow'` uncovered.
function assemblesAllowlistName(text) {
  const t = String(text).toLowerCase();
  return t.includes(".secret-g") || t.includes("guard-allow");
}
// A find pattern is matched by find against real file names, so the looser test stays there: a
// glob such as `*secret*allow*` selects the file without spelling any fragment above.
function findPatternNamesAllowlist(text) {
  const t = String(text).toLowerCase();
  return assemblesAllowlistName(t) || (t.includes("secret") && t.includes("allow"));
}
// Commands that create, replace or append to the files named by their operands. A substitution
// among their operands is a path being written (see scanAllowlistSegment). sed writes only with
// -i/--in-place; `dd of=$(…)` is an operand like any other here.
const FILE_WRITING_COMMANDS = new Set([
  "cp", "mv", "tee", "dd", "install", "ln", "link", "rsync", "truncate", "touch", "ditto", "scp",
  "rm", "unlink", "shred", "patch", "split", "csplit",
]);
function writesItsOperands(executable, args) {
  if (FILE_WRITING_COMMANDS.has(executable)) return true;
  if (/^g?sed$/.test(executable)) return args.some((a) => /^-[A-Za-z]*i/.test(a) || /^--in-place(=|$)/.test(a));
  return false;
}
// Whether the command text of a substitution could print the allowlist's name: a word the inner
// shell would expand to it (`ls -d .s*`), at any nesting of substitutions — and, when `loose` (a
// write position), a fragment that string building could complete: `secret-guard` or
// `guard-allow` anywhere in the text, or "secret" and "allow" both among the command's own words
// (`printf .secret-%s-allow guard`). The last is not read from a heredoc body: that is where the
// prose of a commit message or PR description lives, and "allow rotating the client secret" names
// no file. Reported by review.
function substitutionCouldName(text, depth, loose) {
  const t = String(text).toLowerCase();
  if (loose && (t.includes("secret-guard") || t.includes("guard-allow"))) return true;
  if (depth > MAX_ALLOWLIST_NESTING) return false;
  const words = shellTokens(text).words;
  if (loose) {
    const own = words.map((w) => w.raw).join(" ").toLowerCase();
    if (own.includes("secret") && own.includes("allow")) return true;
  }
  for (const w of words) {
    if (couldNameFile(w.raw, ALLOWLIST_NAME)) return true;
    for (const sub of wordParts(w.raw).subs) if (substitutionCouldName(sub, depth + 1, loose)) return true;
  }
  return false;
}
// Interpreters whose inline code is checked for a fragment of the name. awk is judged separately,
// since its program is its first operand rather than an option's value.
const INLINE_INTERPRETER_RE = /^(?:python[0-9.]*|pypy[0-9.]*|node(?:js)?|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|deno|bun|osascript|lua[0-9.]*|tclsh|Rscript|jshell)$/;
// The inline code of an interpreter invocation (quote-removed operands): the value of `-c`, `-e`,
// `-E`, `-r`, `-p`, `--eval`, `--print`, `--command` — alone or ending a short-option bundle
// (`perl -lne`), attached (`-e'…'`, `--eval=…`) — deno's `eval` argument, a here-string, and for awk
// its program and any `-e`/`--source` value. The script file of `python3 x.py` is not code here.
function inlineCode(executable, args, group) {
  const code = [];
  for (const w of group) if (w.redir === "herestring") code.push(wordParts(w.raw).value);
  if (AWK_NAMES.has(executable)) {
    let programSeen = false;
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === "-e" || a === "--source") { if (i + 1 < args.length) code.push(args[++i]); programSeen = true; continue; }
      if (/^--source=/.test(a)) { code.push(a); programSeen = true; continue; }
      if (a === "-F" || a === "-v" || a === "-f") { i++; continue; }
      if (a === "--") { if (!programSeen && i + 1 < args.length) code.push(args[i + 1]); break; }
      if (a.startsWith("-")) continue;
      if (!programSeen) code.push(a);
      break;
    }
    return code;
  }
  if (executable === "deno" && args[0] === "eval") code.push(...args.slice(1));
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (/^-[A-Za-z]*[ceEpr]$/.test(a) || /^--(?:eval|print|command|exec)$/.test(a)) { if (i + 1 < args.length) code.push(args[i + 1]); continue; }
    if (/^-[A-Za-z]*[ceEr]./.test(a) || /^--(?:eval|print|command|exec)=/.test(a)) code.push(a);
  }
  return code;
}
// find's own patterns and actions. A pattern value is find's to expand, so its quoted glob
// characters are live; a find that can change files (`-exec` of anything but a known read, `-delete`,
// `-fprint*`, `-fls`) and has a pattern that could match the name rewrites the control. A find with
// no name pattern at all is not judged: every file it visits is a candidate, and asking on every
// `find . -type f -exec …` is not a trade the rest of this detector makes (a documented residual).
const FIND_PATTERN_OPTIONS = new Set(["-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex", "-lname", "-ilname"]);
const FIND_WRITE_ACTIONS = new Set(["-delete", "-fprint", "-fprint0", "-fprintf", "-fls"]);
const FIND_EXEC_ACTIONS = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
// Programs an -exec may run on every match without changing a file's content: modes, ownership and
// timestamps (find visits existing files only, so touch never creates one). `find . -name '*' -type f
// -exec chmod 644 {} +` asked about writing the allowlist. Reported by review.
const FIND_METADATA_ACTIONS = new Set(["chmod", "chown", "chgrp", "touch"]);
// The patterns are tested only once the find is known to write: a pattern is command text, and a
// `-regex` is run by the regex engine (see findRegexCouldMatch).
function findRewritesAllowlist(args) {
  const patterns = [];
  let writes = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (FIND_PATTERN_OPTIONS.has(a)) {
      if (i + 1 < args.length) patterns.push([a, args[i + 1]]);
      i++;
      continue;
    }
    if (FIND_WRITE_ACTIONS.has(a)) { writes = true; continue; }
    if (FIND_EXEC_ACTIONS.has(a)) {
      let j = i + 1;
      while (j < args.length && args[j] !== ";" && args[j] !== "+") j++;
      const run = args.slice(i + 1, j);
      // The metadata program by its exact spelling: a bare name or a system directory, not any
      // `/tmp/chmod`. Reported by review.
      const metadata = run[0] && FIND_METADATA_ACTIONS.has(path.basename(run[0]))
        && (run[0] === path.basename(run[0]) || /^\/(usr\/)?s?bin\/[^/]+$/.test(run[0]));
      if (!exemptRead(run) && !metadata) writes = true;
      i = j;
    }
  }
  // find matches a -regex against the whole path it prints, start directory included: `find repo
  // -regex 'repo/\.s.cret.g.ard.a.low' -exec cp …` overwrote the allowlist, tested only as `./` and
  // the bare name. Each start operand's allowlist path is probed too. Reported by review.
  const starts = [];
  let k = 0;
  while (k < args.length && (/^-[HLP]$/.test(args[k]) || /^-O\d*$/.test(args[k]) || args[k] === "-D")) k += args[k] === "-D" ? 2 : 1;
  for (; k < args.length && !/^[-(!]/.test(args[k]); k++) starts.push(args[k].replace(/\/+$/, "") || "/");
  return writes && patterns.some(([option, value]) => findPatternCouldMatch(option, value, starts));
}
// A `-regex` from the command is run in its own context under a timeout, with a total across the
// hook run. Run with RegExp on the main thread, `false && find -E . -regex '^(.*){100000}y$' -print;
// git commit` held the hook past its timeout, where it fails open, before the commit's credential
// check ran; the shell skips that find. Reported by review. A pattern that runs out of time, or that
// JavaScript cannot compile, is treated as matching, i.e. the find is asked about.
// Hang guards, far above what an ordinary pattern takes on a busy machine.
const FIND_REGEX_TEST_MS = 1000;
const FIND_REGEX_TOTAL_MS = 3000;
let findRegexSpent = 0, findRegexContext = null, findRegexScript = null;
function findRegexCouldMatch(source, flags, starts) {
  if (findRegexSpent >= FIND_REGEX_TOTAL_MS || hookRegexTimeLeft() <= 0) return true;
  if (!findRegexContext) {
    findRegexContext = vm.createContext({});
    findRegexScript = new vm.Script("(() => { const re = new RegExp(__source, __flags); "
      + "return __probes.some((p) => re.test(p)); })()");
  }
  const probes = ["./" + ALLOWLIST_NAME, ALLOWLIST_NAME, ...(starts || []).map((d) => (d === "/" ? "" : stripQuotes(d)) + "/" + ALLOWLIST_NAME)];
  Object.assign(findRegexContext, { __source: source, __flags: flags, __probes: probes });
  const started = Date.now();
  try {
    const timeout = Math.max(1, Math.min(FIND_REGEX_TEST_MS, FIND_REGEX_TOTAL_MS - findRegexSpent));
    return findRegexScript.runInContext(findRegexContext, { timeout }) === true;
  } catch (e) {
    return true;
  } finally {
    findRegexSpent += Date.now() - started;
  }
}
function findPatternCouldMatch(option, value, starts) {
  const insensitive = option.startsWith("-i");
  const v = insensitive ? value.toLowerCase() : value;
  if (findPatternNamesAllowlist(v)) return true;
  // find matches the whole path.
  // find's own dialects (emacs by default, POSIX via -regextype) are not JavaScript's: a POSIX class
  // (`[[:print:]]*`) or a BRE escape (`\(`, `\{`, `\|`) reads differently there, so such a pattern may
  // match. Reported by review.
  if (/regex$/.test(option) && /\[\[[:.=]|\\[(){}|+?<>`'bBwWsS]/.test(v)) return true;
  if (/regex$/.test(option)) return findRegexCouldMatch("^(?:" + v + ")$", insensitive ? "i" : "", starts);
  // A glob: `*` matches `/` in -path, and the name is compared as a basename either way. A pattern
  // of wildcards only (`*`, `?*`) matches every file, the allowlist included.
  const base = v.slice(v.lastIndexOf("/") + 1);
  return /^[*?]*$/.test(base) && base.length > 0 || couldNameWord(v, ALLOWLIST_NAME);
}
// Whether the literal file name appears in a word as a path of its own, with the boundaries the
// earlier whole-command pattern used.
const MENTION_EDGE_RE = /[\s;|&()<>`'"]/;
function literalMention(text) {
  // In any letter case (see isAllowlistFile).
  const raw = text.toLowerCase();
  for (let i = raw.indexOf(ALLOWLIST_NAME); i >= 0; i = raw.indexOf(ALLOWLIST_NAME, i + ALLOWLIST_NAME.length)) {
    const before = raw[i - 1], after = raw[i + ALLOWLIST_NAME.length];
    if ((i === 0 || before === "/" || before === "=" || MENTION_EDGE_RE.test(before))
      && (after === undefined || MENTION_EDGE_RE.test(after))) return true;
  }
  return false;
}
// One level of shell text as the shell splits it: words with the index of the simple command they
// belong to and the redirection they are the target of ("write", "read", "heredoc", "herestring"),
// plus the bodies of the heredocs it opens. Linear: quotes are skipped to their close, a
// `$(...)`/backquote group is kept inside its word, and each heredoc body is walked once.
// A word of digits or `{name}` directly before `>`/`<` is the file descriptor of that redirection,
// not a word; `>&N`, `<&N` and `>&-` duplicate a descriptor and take no target.
function shellTokens(text) {
  const words = [], bodies = [];
  const n = text.length;
  let seg = 0, start = -1, depth = 0, redir = "", heredocs = [];
  const SEP = /[\s;|&()<>]/;
  const push = (end) => {
    const raw = text.slice(start, end);
    const kind = redir === "heredoc-" ? "heredoc" : redir;
    words.push({ raw, seg, redir: kind });
    if (kind === "heredoc") heredocs.push({ delimiter: wordParts(raw).value, dash: redir === "heredoc-" });
    redir = ""; start = -1;
  };
  // Returns the index of the operator's last character and sets `redir` for the target to come.
  const redirection = (i) => {
    if (text[i] === "<") {
      if (text[i + 1] === "<") {
        if (text[i + 2] === "<") { redir = "herestring"; return i + 2; }
        if (text[i + 2] === "-") { redir = "heredoc-"; return i + 2; }
        redir = "heredoc"; return i + 1;
      }
      if (text[i + 1] === ">") { redir = "write"; return i + 1; }
      if (text[i + 1] === "&") {
        const m = /^(?:\d+-?|-)(?![^\s;|&()<>])/.exec(text.slice(i + 2, i + 16));
        if (m) { redir = ""; return i + 1 + m[0].length; }
        redir = "read"; return i + 1;
      }
      redir = "read"; return i;
    }
    let j = i;
    if (text[j + 1] === ">") j++;
    // `>|`, and zsh's `>!`, `>>!`, `&>!`: clobber spellings, the `|`/`!` part of the operator. The
    // Bash tool runs zsh on macOS, and reading `!` as the target let `cat >! .secret-guard-allow`
    // and `grep x rules &>! .secret-guard-allow` pass as reads of the allowlist. Reported by review.
    if (text[j + 1] === "|" || text[j + 1] === "!") j++;
    else if (text[j + 1] === "&") {
      const m = /^(?:\d+-?|-)(?![^\s;|&()<>])/.exec(text.slice(j + 2, j + 16));
      if (m) { redir = ""; return j + 1 + m[0].length; }
      j++;                                   // `>&file` sends stdout and stderr to a file
    }
    redir = "write"; return j;
  };
  // At an unquoted newline, the bodies of the heredocs opened on the line end at their delimiters.
  // Returns the index of the newline that ends the last delimiter line.
  const readBodies = (i) => {
    let pos = i + 1, last = i;
    for (const h of heredocs) {
      const bodyStart = pos;
      let end = n;
      last = n;
      while (pos < n) {
        let nl = text.indexOf("\n", pos);
        if (nl < 0) nl = n;
        let line = text.slice(pos, nl);
        if (h.dash) line = line.replace(/^\t+/, "");
        if (line === h.delimiter) { end = pos; last = nl; pos = nl + 1; break; }
        pos = nl + 1;
      }
      bodies.push(text.slice(bodyStart, Math.min(end, n)));
      if (last >= n) break;
    }
    heredocs = [];
    return Math.min(last, n);
  };
  for (let i = 0; i < n; i++) {
    const c = text[i];
    // A `(` glued to a word is a zsh glob group or a bash extglob (`.secret-guard-allo(w|x)`,
    // `@(a|b)`), part of the word: split there, `.secret-guard-al(l)ow` rewrote the control with no
    // ask. Found while checking every earlier finding again. `f()` stays a function definition.
    if (c === "(" && start >= 0 && depth === 0 && text[i + 1] !== ")") { depth++; continue; }
    if (start >= 0 && depth === 0 && SEP.test(c)) {
      if ((c === ">" || c === "<") && /^(?:\d+|\{[A-Za-z_][A-Za-z0-9_]*\})$/.test(text.slice(start, i))) start = -1;
      else push(i);
    }
    if (start < 0) {
      if (c === "\n") { seg++; redir = ""; if (heredocs.length) i = readBodies(i); continue; }
      // A zsh glob group starting a word (`(.|x)secret-guard-allow`) is part of it, not a subshell:
      // the group is followed directly by more of the word.
      if (c === "(") {
        let j = i + 1;
        const limit = Math.min(n, i + 256);
        while (j < limit && text[j] !== ")" && text[j] !== "(" && text[j] !== "\n") j++;
        if (j < limit && text[j] === ")" && j + 1 < n && !/[\s;|&()<>]/.test(text[j + 1]) && /\|/.test(text.slice(i, j))) {
          start = i; depth = 1; continue;
        }
      }
      if (c === ";" || c === "|" || c === "(" || c === ")") { seg++; redir = ""; continue; }
      if (c === "&") {
        if (text[i + 1] === ">") { i = redirection(i + 1); continue; }
        seg++; redir = ""; continue;
      }
      // Process substitution: `<(…)`/`>(…)` is one word of the command it appears in, whose text
      // is nested command text (wordParts cuts it out like `$(…)`). Read as a `<` redirection
      // followed by a `(` subshell, it ended the outer command, so `diff <(git show
      // HEAD:.secret-guard-allow) .secret-guard-allow` left the second operand with no command word
      // and asked about writing it. Reported by review.
      if ((c === ">" || c === "<") && text[i + 1] === "(" && !redir) { start = i; depth++; i++; continue; }
      if (c === ">" || c === "<") { i = redirection(i); continue; }
      if (c === " " || c === "\t" || c === "\r" || c === "\f" || c === "\v") continue;
      start = i;
    }
    if (c === "\\") { i++; continue; }
    if (c === "'") { const e = text.indexOf("'", i + 1); i = e < 0 ? n : e; continue; }
    if (c === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      i = j;
      continue;
    }
    if (c === "`") { const e = text.indexOf("`", i + 1); i = e < 0 ? n : e; continue; }
    if (c === "$" && text[i + 1] === "(") { depth++; i++; continue; }
    if (depth > 0) { if (c === "(") depth++; else if (c === ")") depth--; }
  }
  if (start >= 0) push(n);
  return { words, bodies };
}
// A word's value after quote removal, with every `$(...)` and backquote group — bare or inside
// double quotes — cut out as nested command text and replaced by an expansion (`$_`), whose value
// is unknown. ANSI-C `$'…'` strings are decoded. Linear in the word.
function wordParts(raw) {
  let value = "", outer = "", cut = 0;
  const subs = [];
  const n = raw.length;
  // The index just past the `)` closing a group whose `(` is at i, skipping quoted text.
  const groupEnd = (i) => {
    let level = 0;
    for (let j = i; j < n; j++) {
      const c = raw[j];
      if (c === "\\") { j++; continue; }
      if (c === "'") { const e = raw.indexOf("'", j + 1); if (e < 0) return n; j = e; continue; }
      if (c === '"') { j++; while (j < n && raw[j] !== '"') j += raw[j] === "\\" ? 2 : 1; continue; }
      if (c === "(") level++;
      else if (c === ")" && --level === 0) return j + 1;
    }
    return n;
  };
  const tickEnd = (i) => {
    for (let j = i + 1; j < n; j++) { if (raw[j] === "\\") { j++; continue; } if (raw[j] === "`") return j + 1; }
    return n;
  };
  // A `$(`/backquote group at i: cut out, recorded, replaced. Returns the index after it.
  const group = (i) => {
    const tick = raw[i] === "`";
    const e = tick ? tickEnd(i) : groupEnd(i + 1);
    subs.push(raw.slice(i + (tick ? 1 : 2), Math.max(i + (tick ? 1 : 2), e - 1)));
    value += "$_";
    outer += raw.slice(cut, i) + "$_";
    cut = e;
    return e;
  };
  for (let i = 0; i < n;) {
    const c = raw[i];
    if (c === "\\") { if (raw[i + 1] !== "\n") value += raw[i + 1] || ""; i += 2; continue; }
    if (c === "'") {
      let e = raw.indexOf("'", i + 1);
      if (e < 0) e = n;
      value += raw.slice(i + 1, e);
      i = e + 1;
      continue;
    }
    if (c === "$" && raw[i + 1] === "'") {
      let j = i + 2;
      while (j < n && raw[j] !== "'") {
        if (raw[j] !== "\\" || j + 1 >= n) { value += raw[j++]; continue; }
        const e = raw[j + 1];
        let m;
        if ((m = /^x([0-9A-Fa-f]{1,2})/.exec(raw.slice(j + 1, j + 4)))) { value += String.fromCharCode(parseInt(m[1], 16)); j += 1 + m[0].length; continue; }
        if ((m = /^u([0-9A-Fa-f]{1,4})/.exec(raw.slice(j + 1, j + 6)))) { value += String.fromCharCode(parseInt(m[1], 16)); j += 1 + m[0].length; continue; }
        if ((m = /^U([0-9A-Fa-f]{1,8})/.exec(raw.slice(j + 1, j + 10)))) {
          const cp = parseInt(m[1], 16);
          value += cp <= 0x10ffff ? String.fromCodePoint(cp) : "?";
          j += 1 + m[0].length;
          continue;
        }
        if ((m = /^[0-7]{1,3}/.exec(raw.slice(j + 1, j + 4)))) { value += String.fromCharCode(parseInt(m[0], 8) & 0xff); j += 1 + m[0].length; continue; }
        value += { n: "\n", t: "\t", r: "\r", f: "\f", v: "\v", a: "\x07", b: "\b", e: "\x1b", E: "\x1b" }[e] || e;
        j += 2;
      }
      i = j + 1;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      while (j < n && raw[j] !== '"') {
        if (raw[j] === "\\" && j + 1 < n) {
          const e = raw[j + 1];
          if (e === "\n") { j += 2; continue; }
          value += "$`\"\\".includes(e) ? e : "\\" + e;
          j += 2;
          continue;
        }
        if (raw[j] === "`" || (raw[j] === "$" && raw[j + 1] === "(")) { j = group(j); continue; }
        value += raw[j++];
      }
      i = j + 1;
      continue;
    }
    if (c === "`" || (c === "$" && raw[i + 1] === "(")) { i = group(i); continue; }
    // A process substitution opening the word (see shellTokens): its text is nested commands.
    if (i === 0 && (c === "<" || c === ">") && raw[1] === "(") { i = group(i); continue; }
    value += c;
    i++;
  }
  // `outer` is the word as written with the groups cut out, for the literal-mention test: a mention
  // inside `"$(cat .secret-guard-allow)"` belongs to cat, not to the command the word is passed to.
  outer += raw.slice(cut);
  return { value, subs, outer };
}
// Whether a shell word could resolve to a file whose basename is `name`. The word is read once, the
// way the shell reads it, into literal characters and wildcards: quotes and escapes make characters
// literal; `?` and a bracket class are one unknown character; `*`, a brace expansion and any
// parameter, command or arithmetic expansion are an unknown run, since their value is not known
// before the command runs. The result is matched against the name by a small dynamic program, so
// the cost is linear in the word — an earlier version compiled a regular expression at every
// position and took 75 s on a 20 KB word, past the hook timeout, which fails open. Reported by
// review, with three translation errors that are gone by construction: `[]w]` (a class opening with
// `]`), `[[:lower:]]` and `{k..m}`.
//
// Bracket classes and braces are over-approximated (any character, any run): a false ask costs one
// keypress, a missed rewrite of the control costs the control. A word that is ONLY expansion
// (`$SECRET_KEY_BASE`, `"$f"`) carries no literal evidence at all and would match everything, so it
// does not count — a documented residual. One literal character is enough otherwise: the match
// itself rules out `$out.txt`, and requiring three let `.$f` through. Reported by review.
// An option may carry the path attached (`sort -o.secret-guard-allow`), so a word starting with a
// dash may match at any offset; any other word must name the file itself (`my.secret-guard-allow`
// does not).
const GLOB_ANY = 1, GLOB_RUN = 2;
// The characters an ANSI-C `$'…'` escape stands for, beyond the numeric forms.
const ANSI_C_ESCAPES = { n: "\n", t: "\t", r: "\r", a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", v: "\v" };
function couldNameFile(word, name) {
  // The value of a `key=value` word may be the path (`dd of=.secret-guard-al''low`,
  // `f=.secret-guard-al''low; cp rules "$f"`): the literal pass cannot see a quoted spelling there,
  // and only a dash-prefixed word was tried at an offset. Reported by review.
  const assignment = /^[A-Za-z_][A-Za-z0-9_]*=/.exec(word);
  if (assignment && couldNameWord(word.slice(assignment[0].length), name)) return true;
  // A host path (`localhost:.secret-guard-al*`, `user@host:.secret-guard-allo?`) is expanded by the
  // remote side: the part after the last `:` is the path. Reported by review.
  const colon = word.lastIndexOf(":");
  if (colon > 0 && couldNameWord(word.slice(colon + 1), name)) return true;
  return couldNameWord(word, name);
}
// A `${name:-word}` expansion (and `${name-word}`, `:=`/`=`, `:+`/`+`) is the variable's value OR
// its operand, and the operand is a word the shell expands like any other. Reading the whole
// expansion as an unknown run with no literal evidence let `echo '.*' >> "${ALLOW:-.secret-guard-allow}"`
// rewrite the control with no ask, quoted or not. Reported by review. The operand is now read as
// an alternative: the word could name the file if it does with the run in that place, or with the
// operand there. `${x:?msg}` is not an alternative — its operand is an error message.
//
// Alternatives are matched by the same dynamic program, so the cost stays linear: each token,
// including each alternative's, is visited once. The state is the matched prefix of the name plus
// whether a literal character has been consumed on the way, which is the "one literal is enough"
// rule above applied per alternative — so `"${OUT:-log.txt}"` counts only through its operand,
// which does not name the file, and a bare `${OUT}` still counts not at all. A `/` starts the
// basename over, inside an alternative as outside one. Operands nest (`${A:-${B:-x}}`) up to a
// bound; an operand nested deeper is not read, and stands for any run that counts as literal
// evidence, so such a word asks rather than hiding the name below the bound.
const GLOB_SLASH = 3, GLOB_DEEP = 4;
const MAX_OPERAND_NESTING = 16;
function couldNameWord(word, target) {
  const name = target.toLowerCase();
  const L = name.length;
  // The matching close of a `$(`/`${`/backquote group starting at i, skipping quoted text, and not
  // past `to`.
  const skipGroup = (i, open, close, to) => {
    let level = 0;
    for (let j = i; j < to; j++) {
      const c = word[j];
      if (c === "\\") { j++; continue; }
      if (c === "'" && open !== "`") { const e = word.indexOf("'", j + 1); if (e < 0 || e >= to) return to; j = e; continue; }
      if (c === open && open !== close) level++;
      else if (c === close) { if (open === close ? j > i : --level === 0) return j + 1; }
    }
    return to;
  };
  // A `$` expansion at i: the index after it and its tokens, or null when the `$` is literal.
  const dollar = (i, to, depth) => {
    const n = word[i + 1];
    if (n === "(") return { end: skipGroup(i + 1, "(", ")", to), tokens: [GLOB_RUN] };
    if (n === "{") {
      const end = skipGroup(i + 1, "{", "}", to);
      const m = /^\{(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*])(?::?[-=+])/.exec(word.slice(i + 1, Math.min(to, i + 130)));
      if (m && word[end - 1] === "}") {
        if (depth >= MAX_OPERAND_NESTING) return { end, tokens: [GLOB_DEEP] };
        const operand = parse(i + 1 + m[0].length, end - 1, depth + 1);
        return { end, tokens: [{ alts: [[GLOB_RUN], operand] }] };
      }
      return { end, tokens: [GLOB_RUN] };
    }
    const m = /^(?:[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])/.exec(word.slice(i + 1, Math.min(to, i + 65)));
    return m ? { end: i + 1 + m[0].length, tokens: [GLOB_RUN] } : null;
  };
  // The word between `from` and `to`, read the way the shell reads it, as tokens: a literal
  // character, GLOB_ANY, GLOB_RUN, GLOB_SLASH, or `{ alts }`.
  const parse = (from, to, depth) => {
    const tokens = [];
    // Literals are compared in any letter case (see isAllowlistFile).
    const lit = (c) => { tokens.push(c === "/" ? GLOB_SLASH : c.toLowerCase()); };
    const run = () => { tokens.push(GLOB_RUN); };
    for (let i = from; i < to;) {
      const c = word[i];
      if (c === "\\") { if (i + 1 < to) lit(word[i + 1]); i += 2; continue; }
      if (c === "'") {
        let e = word.indexOf("'", i + 1);
        if (e < 0 || e > to) e = to;         // the word was cut at whitespace inside a quoted string
        for (let j = i + 1; j < e; j++) lit(word[j]);
        i = e + 1;
        continue;
      }
      if (c === '"') {
        let j = i + 1;
        while (j < to && word[j] !== '"') {
          if (word[j] === "\\" && j + 1 < to) { lit(word[j + 1]); j += 2; continue; }
          if (word[j] === "`") { j = skipGroup(j, "`", "`", to); run(); continue; }
          if (word[j] === "$") { const d = dollar(j, to, depth); if (d) { j = d.end; tokens.push(...d.tokens); continue; } }
          lit(word[j++]);
        }
        i = j + 1;
        continue;
      }
      if (c === "`") { i = skipGroup(i, "`", "`", to); run(); continue; }
      if (c === "$") {
        if (word[i + 1] === "'") {
          // ANSI-C quoting, decoded: read as an unknown run with no literal, `$'\x2esecret-guard-allow'`
          // and `$'.secret-guard-allo\x77'` rewrote the control with no ask. Found while checking
          // every earlier finding again. `\c` (a control character) stays an unknown run.
          // `\x` and octal escapes are bytes, read as UTF-8 as the shell writes them, and `ſ` is
          // folded (see foldAllowlistName): decoded a byte at a time, `$'.\xc5\xbfecret-guard-allow'`
          // spelled two other characters and wrote the allowlist with no ask. Reported by review.
          let j = i + 2;
          let bytes = [];
          const litF = (ch) => lit(ch === "\u017f" ? "s" : ch);
          const flush = () => { if (bytes.length) { for (const ch of Buffer.from(bytes).toString("utf8")) litF(ch); bytes = []; } };
          while (j < to && word[j] !== "'") {
            const e = word[j + 1];
            const hex = (max) => /^[0-9A-Fa-f]+/.exec(word.slice(j + 2, Math.min(to, j + 2 + max)));
            let m;
            if (word[j] === "\\" && j + 1 < to && e === "x" && (m = hex(2))) { bytes.push(parseInt(m[0], 16)); j += 2 + m[0].length; continue; }
            if (word[j] === "\\" && j + 1 < to && (m = /^[0-7]{1,3}/.exec(word.slice(j + 1, Math.min(to, j + 4))))) { bytes.push(parseInt(m[0], 8) & 0xff); j += 1 + m[0].length; continue; }
            flush();
            if (word[j] !== "\\" || j + 1 >= to) { litF(word[j++]); continue; }
            if ((e === "u" || e === "U") && (m = hex(e === "u" ? 4 : 8))) {
              litF(String.fromCodePoint(Math.min(0x10ffff, parseInt(m[0], 16)))); j += 2 + m[0].length; continue;
            }
            if (e === "c") { run(); j += 3; continue; }
            lit(ANSI_C_ESCAPES[e] || e);
            j += 2;
          }
          flush();
          i = j + 1;
          continue;
        }
        const d = dollar(i, to, depth);
        if (d) { tokens.push(...d.tokens); i = d.end; continue; }
      }
      if (c === "*") { run(); i++; continue; }
      if (c === "?") { tokens.push(GLOB_ANY); i++; continue; }
      if (c === "[") {
        // A class: optional negation, a `]` first is a member, `[:name:]` is one member.
        let j = i + 1;
        if (word[j] === "!" || word[j] === "^") j++;
        if (word[j] === "]") j++;
        // Bounded, so a word of many `[` stays linear; a class longer than the bound is read as one.
        const limit = Math.min(to, i + 256);
        while (j < limit && word[j] !== "]") {
          if (word[j] === "[" && word[j + 1] === ":") { const e = word.indexOf(":]", j + 2); j = e < 0 ? j + 1 : e + 2; continue; }
          j++;
        }
        if (j < limit) { tokens.push(GLOB_ANY); i = j + 1; continue; }
        if (limit < to) { tokens.push(GLOB_ANY); i++; continue; }
        lit(c); i++;
        continue;
      }
      if (c === "{" || c === "(") {
        // A closed brace group with top-level commas is its alternatives, each read as a word, so a
        // group holding the whole name (`tee {.secret-guard-allow,x}`) names it: read as an unknown
        // run with no literal, it rewrote the control with no ask. Found while checking every earlier
        // finding again. Any other closed brace group (`{allow}`, a `{a..z}` sequence) is still an
        // unknown run: the shell leaves `{allow}` literal, but reading it as naming the file is
        // over-approximation, not a guess. A zsh glob group (`.secret-guard-allo(w|x)`,
        // `al(l)ow`) is its `|` alternatives, or none of them, since a trailing `(N)` is a glob
        // qualifier that matches no text. `!(…)` is an unknown run.
        const close = c === "{" ? "}" : ")", sep = c === "{" ? "," : "|";
        let level = 0, j = i;
        const cuts = [];
        const limit = Math.min(to, i + 1024);
        for (; j < limit; j++) {
          if (word[j] === "\\") { j++; continue; }
          // Quoted text holds no separator: `{'}',.secret-guard-allow}` is `}` and the name.
          if (word[j] === "'" || word[j] === '"') { const e = word.indexOf(word[j], j + 1); if (e < 0 || e >= limit) break; j = e; continue; }
          if (word[j] === c) level++;
          else if (word[j] === close && --level === 0) break;
          else if (word[j] === sep && level === 1) cuts.push(j);
        }
        if (j < limit && (c === "(" || cuts.length)) {
          // A bash extglob: `@(…)` and `?(…)` are the alternatives (`?` also none of them), and
          // `*(…)`, `+(…)` and `!(…)` any run. The operator was read as a literal or a wildcard
          // before the group, so it is taken back: `.secret-guard-allo@(w|x)` read as `allo@w`.
          // Found while checking the fix.
          const op = c === "(" && i > 0 ? word[i - 1] : "";
          if ("@?*+!".includes(op) && op && tokens.length) tokens.pop();
          if (depth >= MAX_OPERAND_NESTING || (op && "*+!".includes(op))) { tokens.push(c === "(" ? GLOB_RUN : GLOB_DEEP); i = j + 1; continue; }
          const alts = [];
          let from = i + 1;
          for (const cut of [...cuts, j]) { alts.push(parse(from, cut, depth + 1)); from = cut + 1; }
          if (c === "(") alts.push([]);
          tokens.push({ alts });
          i = j + 1;
          continue;
        }
        if (c === "(") { lit(c); i++; continue; }
        if (j < limit) { run(); i = j + 1; continue; }
        if (limit < to) { run(); i++; continue; }   // too long to resolve: an unknown run
        lit(c); i++;
        continue;
      }
      lit(c); i++;
    }
    return tokens;
  };
  const tokens = parse(0, word.length, 0);
  // An option's attached value (`-o.secret-guard-allow`, less's `+s.secret-guard-allow`) may begin
  // anywhere in the word, so for such a word a fresh match may start before any token: whatever
  // precedes it is the option, not the file name.
  const attached = tokens[0] === "-" || tokens[0] === "+";
  // State: bare[j] / seen[j] — the first j characters of the name are matched by the tokens
  // consumed so far, without / with a literal character among them.
  const step = (list, bare, seen, restart) => {
    for (const t of list) {
      if (restart) { bare = bare.slice(); bare[0] = 1; }
      const nb = new Uint8Array(L + 1), ns = new Uint8Array(L + 1);
      if (t === GLOB_SLASH) {
        nb[0] = 1;
      } else if (t === GLOB_RUN) {
        let ob = 0, os = 0;
        for (let j = 0; j <= L; j++) { ob |= bare[j]; os |= seen[j]; nb[j] = ob; ns[j] = os; }
      } else if (t === GLOB_DEEP) {
        let on = 0;
        for (let j = 0; j <= L; j++) { on |= bare[j] | seen[j]; ns[j] = on; }
      } else if (t === GLOB_ANY) {
        for (let j = 0; j < L; j++) { nb[j + 1] = bare[j]; ns[j + 1] = seen[j]; }
      } else if (typeof t === "object") {
        for (const alt of t.alts) {
          const [ab, as] = step(alt, bare, seen, false);
          for (let j = 0; j <= L; j++) { nb[j] |= ab[j]; ns[j] |= as[j]; }
        }
      } else {
        for (let j = 0; j < L; j++) if ((bare[j] || seen[j]) && name[j] === t) ns[j + 1] = 1;
      }
      bare = nb; seen = ns;
    }
    return [bare, seen];
  };
  const start = new Uint8Array(L + 1);
  start[0] = 1;
  const [, seen] = step(tokens, start, new Uint8Array(L + 1), attached);
  return seen[L] === 1;
}
const SHELL_WRITE_RE = /<<-?\s*['"]?\w+|(^|[^>])>{1,2}\s*[^&\s]|\btee\b/;

// Files whose contents are credentials. Reading leaks them into the transcript; committing publishes them.
const PROTECTED_RE = /\.env$|(^|\/)\.env\.[^/]+$|\.(pem|p8|p12|pfx|key|jks|keystore|mobileprovision|ppk|asc)$|(^|\/)credentials\.json$|(^|\/)id_(rsa|dsa|ecdsa|ed25519)$|(^|\/)\.aws\/credentials$|(^|\/)\.netrc$|(^|\/)\.npmrc$|(^|\/)\.pypirc$|(^|\/)\.docker\/config\.json$|(^|\/)\.git-credentials$|(^|\/)\.kube\/config$|(^|\/)secrets?\.(json|ya?ml|toml)$|(^|\/)settings\.local\.json$|(^|\/)storageState\.json$/;
const EXEMPT_RE = /\.(example|sample|template|dist)$|\.pub$/;

// Commands that take a path without printing its contents: metadata, moves, deletes, and the
// version-control/permission tools that must keep working on credential stores. Everything NOT
// listed here is treated as a potential reader, because a list of reader names can never enumerate
// every binary that can print a file (`sort`, `tr`, `diff`, `xargs`, an interpreter, a project script).
// Inverting the default is what closes that gap; this set is the narrow, auditable exception.
// Third-party secret scanners are deliberately NOT here: `gitleaks detect --source .env` and
// `trufflehog filesystem .env` print the matched credential in their own findings, so exempting them
// handed any credential store to the transcript through the one command class most likely to be
// pointed at one. secret-guard's own entry points stay exempt because they mask every match they
// report; `--scan` covers the same workflow without the leak.
const PATH_SAFE_CMDS = new Set((
  "ls stat file find touch mkdir rmdir rm mv cp ln chmod chown chgrp test [ [[ " +
  "echo printf dirname basename realpath readlink pwd wc du df " +
  "secret-guard.js node-secret-guard"
).split(" ").filter(Boolean));
// git is not on PATH_SAFE_CMDS. It has 170+ subcommands and gains more, and the previous design
// listed the EMITTING ones as exceptions to a wholesale exemption — a list that was widened three
// times (difftool, format-patch, stash show, submodule foreach) and was never
// going to be exhaustive. An exception list guarding a deny-by-default design must be exhaustive to
// be sound. This is the inverse: the subcommands that take a path without emitting file contents —
// metadata, ref and index mutation, transport — are the exemption. Anything else is treated like any
// other unknown command: its arguments are checked for a credential store, and if it is a known
// read-only emitter its output is scanned before it can reach the transcript. A subcommand missing
// from THIS list costs an unnecessary ask at worst; one missing from the old list cost a silent leak.
// The list was built against eval/run.sh's "Bash command shapes" section, which measures it.
const GIT_PATH_SAFE_SUB = new Set((
  "add rm mv status commit push pull fetch clone init branch tag remote config rev-parse rev-list " +
  "symbolic-ref for-each-ref ls-remote ls-files ls-tree describe merge rebase cherry-pick revert " +
  "reset restore checkout switch worktree update-index update-ref hash-object write-tree commit-tree " +
  "mktree read-tree gc prune fsck reflog bisect apply clean count-objects help version var " +
  "check-ignore check-attr check-ref-format shortlog name-rev merge-base sparse-checkout maintenance " +
  "repack pack-refs prune-packed verify-pack index-pack submodule stripspace " +
  "interpret-trailers rerere replace column stage"
).split(" "));
// Read-only subcommands whose stdout is file or history content bound for the transcript. Their
// arguments are checked like any other command's, and they are ALSO run here — read-only, no pager,
// no color — and the output classified like a Read. That is what closes `git stash show -p` and
// `git format-patch --stdout`: they name no path, so an argument walk could never catch them.
// Only read-only subcommands may appear here; a form that writes (--output, -o) is not run.
// archive, send-email and imap-send are deliberately absent from both lists: archive packages the
// tree it is given and the others ship patch files, so their arguments are checked like any unknown
// command's. fast-export prints every blob and is a read-only emitter.
const GIT_EMIT_SUB = new Set(["show", "log", "diff", "cat-file", "grep", "blame", "annotate", "format-patch", "range-diff", "whatchanged", "fast-export"]);
// A subject-only format (`--oneline`, `--stat`, `--name-only`) once skipped the emitter replay, on
// the grounds that it prints no file content and that the push tier already scans commit messages.
// Both halves were wrong together: a subject IS message text, so a credential pasted into a commit
// message was printed into the transcript, and the push tier guards publication rather than reading.
// These formats are replayed like every other emitter now. That costs nothing on ordinary history,
// because the replay classifies deny-tier only: `git log --oneline` over clean subjects still passes.
// Metadata subcommands stay path-safe in their plain form but print commit or tag MESSAGE content
// in their verbose and formatted ones: for-each-ref with a %(contents) format, `branch -v`,
// `tag -n`, and reflog/shortlog/`stash list`, which print subjects by default. A subcommand name
// alone does not establish that it emits nothing — the arguments decide.
const GIT_MESSAGE_FORMAT_RE = /%\((contents|subject|body|trailers|taggerdate|describe)/;
// A form this function reports as printing is REPLAYED by the hook to read its output, so it must
// also be a form that changes nothing. `git branch -v -D topic`, `git branch -vv -m a b` and
// `git reflog drop main` passed the old tests, and the replay deleted or renamed the branch or
// dropped the reflog from inside the hook, before any answer and whatever the verdict on the rest
// of the line. Found while auditing the hook's own Git invocations for side effects. A mutating form
// prints no message text of consequence, so it is simply not replayed.
const GIT_BRANCH_MUTATION_RE = /^(-[A-Za-z]*[dDmMcCufFt]|--(del|mov|cop|set-u|unset|edit|forc|track|no-track|create|recurse|orphan))/;
const GIT_TAG_MUTATION_RE = /^(-[A-Za-z]*[dasumFfe]|--(del|ann|sig|loc|mes|fil|forc|edit|create|trailer|cleanup))/;
const GIT_REFLOG_MUTATION = new Set(["expire", "delete", "exists", "drop", "write"]);
function gitPrintsMessageText(sub, args) {
  const formatted = args.some((a) => GIT_MESSAGE_FORMAT_RE.test(a));
  if (sub === "for-each-ref" || sub === "ls-remote") return formatted;
  if (sub === "reflog") return !args.some((a) => GIT_REFLOG_MUTATION.has(a));
  if (sub === "shortlog") return true;
  if (sub === "stash") return args[0] === "list";
  if (sub === "branch") {
    if (args.some((a) => GIT_BRANCH_MUTATION_RE.test(a))) return false;
    // A name without --list/-a/-r creates a branch unless -v put it in list mode; only the
    // listing forms are replayed.
    // An option's value is not a branch name: `git branch -v --contains HEAD` and `--format
    // '%(contents)'` read HEAD and the format as names to create, and were no longer replayed.
    // --contains, --merged, --points-at and --format put branch in list mode too. Reported by review.
    const listing = args.some((a) => /^(-[A-Za-z]*[lar]|--(list|all|remotes|contains|no-contains|merged|no-merged|points-at|format))(=|$)/.test(a));
    const names = [];
    for (let i = 0; i < args.length; i++) {
      if (/^--(format|contains|no-contains|merged|no-merged|points-at|sort)$/.test(args[i])) { i++; continue; }
      if (!args[i].startsWith("-")) names.push(args[i]);
    }
    if (!listing && names.length) return false;
    return formatted || args.some((a) => /^-v+$/.test(a) || a === "--verbose");
  }
  if (sub === "tag") {
    if (args.some((a) => GIT_TAG_MUTATION_RE.test(a))) return false;
    return formatted || args.some((a) => /^-n\d*$/.test(a) || /^--format/.test(a));
  }
  if (sub === "describe") return formatted;
  return false;
}
function gitEmitsContent(sub, args) {
  if (gitPrintsMessageText(sub, args)) return true;
  if (sub === "format-patch") return args.includes("--stdout");
  if (GIT_EMIT_SUB.has(sub)) return true;
  if ((sub === "stash" || sub === "notes") && args[0] === "show") return true;
  if (gitPrintsConfiguredValue(sub, args)) return true;
  return false;
}
// `git format-patch -1` without --stdout writes .patch files holding historical content. Nothing
// in the command text names them and the guard never sees the files, so it is an export, not an
// emitter.
function gitExportsContent(sub, args) {
  if (GIT_EXPORT_SUB.has(sub)) return true;
  if (sub === "format-patch" && !args.includes("--stdout")) return true;
  return false;
}
// --ext-diff and --textconv make git run a program the repository configures. The inspection run
// below disables them, but the REAL command still has them, so replaying proves nothing about what
// the user's command will print. Deny instead of falling through to an uninspected command.
// --show-signature runs the configured signer to verify. Reported by review.
function gitRunsRepositoryProgram(args) {
  return args.some((a) => /^(--ext-diff|--textconv)$/.test(a) || /^--show-sig/.test(a));
}
// A form that writes its output somewhere else, opens an external tool, or is not plain read-only
// stdout. Not run; its arguments are still checked.
function gitWritesElsewhere(args) {
  // --no-ext-diff/--no-textconv make the command SAFER to replay and are what the inspection run
  // passes itself; treating them as an output destination skipped the replay entirely.
  return args.some((a) => /^(-o|-O|--output(-directory)?(=.*)?|--open-files-in-pager|--ext-diff|--textconv)$/.test(a) || a.startsWith("--output="));
}
// Options that stop an inspection run from executing repository-controlled diff drivers. Which of
// them git accepts is per-subcommand: cat-file, range-diff and whatchanged reject both, and grep
// rejects --no-ext-diff. Passing an unsupported option would make the inspection fail, which now
// fails closed, so the supported set is listed rather than guessed. External diff is additionally
// disabled by `-c diff.external=` at the call site, which every subcommand honours.
const GIT_NO_EXT_DIFF_SUB = new Set(["show", "log", "diff", "blame", "annotate", "format-patch", "fast-export"]);
const GIT_NO_TEXTCONV_SUB = new Set(["show", "log", "diff", "grep", "blame", "annotate", "format-patch", "fast-export"]);
function gitInspectionOptions(sub) {
  const options = [];
  if (GIT_NO_EXT_DIFF_SUB.has(sub)) options.push("--no-ext-diff");
  if (GIT_NO_TEXTCONV_SUB.has(sub)) options.push("--no-textconv");
  return options;
}
// An emitter that takes its work from stdin cannot be replayed: gitResult runs with stdin "ignore",
// so the inspection sees no input, produces no output, and reports clean while the real command —
// which does have the pipe — prints whatever was asked for.
function gitReadsStdin(args) {
  return args.some((a) => /^(--batch|--batch-check|--batch-command|--batch-all-objects|--stdin|--stdin-paths|--pathspec-from-file=-)$/.test(a)
    || /^--batch(-check|-command)?=/.test(a));
}
// True when the command carries a message on the command line, where a literal is published rather
// than merely typed. Deliberately textual: this runs before any Git modeling, on the raw command.
// A message read from standard input (`-F -`, `--file=-`, `-F /dev/stdin`) fed by a here-string or
// heredoc is on the command line too: the here-string or heredoc text IS the message. Reported by
// review alongside the `<<<` pathspec misread.
function gitMessageArgument(command) {
  if (!/(^|[\s;&|(])git(\s|$)/.test(command)) return false;
  // Any prefix of --message git accepts too (`--mes='password = …'`). Reported by review.
  // An unquoted value attached to -m/-t too (`-mpassword=…`). Reported by review.
  if (/\s-(m|t)(\b|\S)|\s--m(?:e(?:s(?:s(?:a(?:g(?:e)?)?)?)?)?)?(?:=|\s|$)/.test(command)) return true;
  return command.includes("<<") && /\s(?:-[A-Za-z]*F|--file)(?:=|\s+)(?:-|\/dev\/stdin)(?=[\s;&|)]|$)/.test(command);
}
// `g='git'; g commit -m x` never contains the word "git" as a command, so both Git tiers were
// skipped. An assignment whose value is git, or an alias definition naming it, means a later
// single-word command may be git after all.
function aliasesGit(command) {
  return gitAliasNames(command).length > 0;
}
// Names bound to git in this command: `g=git`, `alias g='git'`, `g="git -C x"`. Returned so the
// Git tiers can be run against a substituted command — they parse the text themselves and would
// otherwise find no `git` word at all.
// Each name bound to git, with the value it was bound to: `g=git` and `g="git -C other"` both
// count, and the second carries options that decide which repository the command runs in.
function gitAliasNames(command) {
  const names = [];
  for (const m of command.matchAll(/(?:^|[\s;&|(])(?:alias[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=(?:"(git[^"]*)"|'(git[^']*)'|(git(?:\.exe)?))(?=[\s"';&|]|$)/gi)) {
    const value = (m[2] || m[3] || m[4] || "git").trim();
    if (!names.some((n) => n.name === m[1])) names.push({ name: m[1], value });
  }
  return names;
}
// Replace each aliased name used as a command word with `git`, so the commit and push tiers see
// the real subcommand. Only a word in command position is rewritten.
function substituteGitAliases(command) {
  let out = command;
  for (const { name, value } of gitAliasNames(command)) {
    // The WHOLE alias value is substituted, not just the word "git": dropping `-C other-repo` had
    // the commit inspected against the session repository while the real one ran elsewhere.
    out = out.replace(new RegExp("(^|[;&|(]\\s*|\\n\\s*)" + name + "(?=\\s)", "g"), "$1" + value);
  }
  return out;
}
// Classify a buffer of any size: anything past the read cap is scanned in overlapping windows
// rather than skipped, because a large file is published exactly like a small one. Returns the
// first verdict found, or an empty verdict when the whole buffer is clean.
function classifyWindowed(buf) {
  if (buf.length <= MAX_READ_SCAN) return classify(buf.toString("utf8"));
  const step = MAX_READ_SCAN - EMITTER_WINDOW_OVERLAP;
  // Every window, returning at once only on a deny: an ask in an early window hid a token further on.
  // Reported by review.
  let first = null;
  for (let offset = 0; offset < buf.length; offset += step) {
    const r = classify(buf.slice(offset, offset + MAX_READ_SCAN).toString("utf8"));
    if (r.verdict === "deny") return r;
    if (r.verdict && !first) first = r;
  }
  return first || { verdict: "", hit: "" };
}
// The marked lines that existed before this tool call: from the text an Edit replaces, plus the
// file on disk. A file that does not exist yet counts as known-empty, because a Write creating it
// authors every marker in it.
//
// Never returns null. The marker is a PERMISSION, so prior state that cannot be read is an unproven
// permission, not a reason to grant one: an actor who can write a file but not read it could
// otherwise add a credential and its own exemption in one call, which is the bypass this function
// exists to close. An oversized or unreadable file therefore contributes no authorized markers, and
// a genuine false positive on such a file is handled by .secret-guard-allow instead.
function priorMarkers(input, filePath) {
  const prior = new Set();
  const collect = (text) => {
    for (const line of String(text).split("\n")) {
      if (line.includes("secret-guard:ignore")) prior.add(markerKey(line));
    }
  };
  if (typeof input.old_string === "string") collect(input.old_string);
  if (Array.isArray(input.edits)) {
    for (const e of input.edits) if (e && typeof e.old_string === "string") collect(e.old_string);
  }
  try {
    const st = fs.statSync(filePath);
    if (st.isFile() && st.size <= MAX_READ_SCAN) {
      const buf = fs.readFileSync(filePath);
      if (isTextFile(buf)) collect(buf.toString("utf8"));
    } else if (st.isFile()) {
      // Too large to read, so its markers cannot be enumerated. Contributes nothing rather than
      // authorizing everything: the size of a file says nothing about who wrote the marker in it.
    }
    // A path that is not a regular file - a fifo, device or socket - holds no lines, so it
    // contributes no markers, exactly like one that does not exist.
  } catch (e) {
    // ENOENT is prior state, not missing information: a file that does not exist yet carries no
    // markers, so every marker in the text being written is being authored now. Any other error —
    // a permission denial, an I/O failure — leaves the prior state unknown, which is likewise not
    // evidence that a marker was authorized earlier.
  }
  return prior;
}
// A file whose content the deny tier rejects, or "" when it is clean, missing or too large. Used
// for a commit message file, which no other tier reads.
function classifyFileContent(filePath) {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return null;
    // A message larger than the read cap is published in full by the commit, so returning null —
    // which the caller reads as clean — meant a token in an oversized message file passed. It is
    // scanned in overlapping windows, the same treatment an emitter's output gets.
    if (st.size > MAX_READ_SCAN) {
      const fd = fs.openSync(filePath, "r");
      try {
        const step = MAX_READ_SCAN - EMITTER_WINDOW_OVERLAP;
        const buffer = Buffer.alloc(MAX_READ_SCAN);
        for (let offset = 0; offset < st.size; offset += step) {
          const read = fs.readSync(fd, buffer, 0, MAX_READ_SCAN, offset);
          if (!read) break;
          const chunk = buffer.slice(0, read);
          if (!isTextFile(chunk)) return null;
          const windowed = classify(chunk.toString("utf8"));
          if (windowed.verdict) return windowed;
        }
      } finally { fs.closeSync(fd); }
      return null;
    }
    const buf = fs.readFileSync(filePath);
    if (!isTextFile(buf)) return null;
    const r = classify(buf.toString("utf8"));
    // The full verdict, not just the deny tier: a generic literal in a commit message is the same
    // literal that denies under --strict when it is written to a source file, and discarding the
    // ask tier here left the message path outside the policy the rest of the guard applies.
    return r.verdict ? r : null;
  } catch (e) { return null; }
}
// Subcommands that serialize repository content somewhere this hook cannot follow: a bundle or
// archive file, or an outbound mail. `git bundle create out.bundle --all` writes every commit,
// including a credential, into a file the protected-read walk sees no path for. They are denied
// rather than modeled — a scan of the produced artifact is out of scope for a pre-execution check,
// and the commit/push tiers do not see a bundle either.
const GIT_EXPORT_SUB = new Set(["bundle", "archive", "send-email", "imap-send", "fast-export", "daemon", "instaweb"]);
// Subcommands that execute a caller-supplied program over repository content. filter-branch runs
// its filters as shell, am and mailinfo consume patch data that becomes a commit without passing
// the prospective-commit simulation, and fast-import reads a command stream that can emit blobs.
// The command text alone does not say what they will read or write, so they deny rather than being
// modeled — the shell body of a filter is not reachable through the argument walk.
const GIT_RUNS_CODE_SUB = new Set(["filter-branch", "fast-import", "am", "mailinfo", "mailsplit"]);
// Transports that upload refs and their objects without going through `push`. checkPushedSources
// models push alone, and their remote/ref arguments hold no protected path, so a secret could be
// published with nothing inspected. They are denied rather than modeled: each speaks its own
// protocol and resolving what it would send is a different problem from resolving a refspec.
const GIT_TRANSPORT_SUB = new Set(["send-pack", "http-push", "upload-pack", "receive-pack", "upload-archive"]);
// Subcommands that print configured values. A remote URL routinely embeds a PAT or basic-auth
// password, so `git config --get remote.origin.url` and `git remote -v` put a credential on the
// transcript with no path in the command text. Only the reading forms are replayed; a mutating
// `git config key value` or `git remote add` prints nothing and stays path-safe.
const GIT_CONFIG_READ_RE = /^(--get|--get-all|--get-regexp|--get-urlmatch|-l|--list)$/;
function gitPrintsConfiguredValue(sub, args) {
  if (sub === "config") {
    if (args.some((a) => GIT_CONFIG_READ_RE.test(a))) return true;
    // `git config <key>` with no value is a getter too, and it is the spelling people actually use.
    // Only a second non-option argument makes it a write, so one bare key means output. `--unset`,
    // `--add` and the section operations take arguments but print nothing.
    if (args.some((a) => /^--(unset|unset-all|add|replace-all|remove-section|rename-section|edit|e)$/.test(a))) return false;
    const operands = args.filter((a) => !a.startsWith("-"));
    return operands.length === 1;
  }
  if (sub === "remote") {
    // `git remote -v add|remove|set-url …` changed the config from inside the hook's replay.
    // Reported alongside the branch and reflog forms above.
    const action = args.find((a) => !a.startsWith("-"));
    if (action && !/^(show|get-url)$/.test(action)) return false;
    return args.length === 0 || args.some((a) => a === "-v" || a === "--verbose" || a === "get-url" || a === "show");
  }
  return false;
}
// Subcommands that print a stored credential by design.
const GIT_CREDENTIAL_SUB = new Set(["credential", "credential-store", "credential-cache", "credential-osxkeychain", "credential-manager", "credential-libsecret"]);
// Interpreters run the code handed to them inline; a path inside that code is a read the argument
// walk cannot see, because the whole program is one quoted word. Its string literals are checked for
// a credential store. A script FILE the interpreter is told to run is not opened here — what it
// reads is not in the command text at all, and stays a stated limitation.
const INTERPRETERS = new Set(["python", "python3", "python2", "node", "ruby", "perl", "php", "deno", "bun", "osascript"]);
function inlineCodeReads(executable, words) {
  const flags = new Set(["-c", "-e", "-r", "--eval"]);
  if (executable === "node" || executable === "deno" || executable === "bun") flags.add("-p");
  const out = [];
  for (let i = 1; i < words.length - 1; i++) {
    if (!flags.has(words[i])) continue;
    const code = stripQuotes(words[i + 1]);
    for (const m of code.matchAll(/["'`]([^"'`\s]{2,256})["'`]/g)) out.push(m[1]);
  }
  return out;
}
const GH_FILE_OPTIONS = new Set(["-F", "--body-file", "--notes-file", "--file", "--input", "--template"]);
function ghFileReads(words) {
  const reads = [];
  for (let i = 1; i < words.length; i++) {
    const word = words[i];
    const eq = word.indexOf("=");
    let option = null, value;
    if (GH_FILE_OPTIONS.has(word)) { option = word; value = words[i + 1]; }
    else if (eq > 0 && GH_FILE_OPTIONS.has(word.slice(0, eq))) { option = word.slice(0, eq); value = word.slice(eq + 1); }
    if (option === null || value === undefined) continue;
    const at = value.indexOf("@");
    reads.push({ option, path: at >= 0 ? value.slice(at + 1) : value });
  }
  return reads;
}
const WRAPPERS = new Set(["sudo", "command", "exec", "time", "nohup", "xargs"]);
// Wrappers that exec the command after their options (and, for some, a fixed number of operands of
// their own). Only sudo/command/exec/time/nohup/xargs were known, so `timeout 60 git commit -m x`,
// `nice git commit`, `nice -n 10 git push`, `caffeinate -i git push` and `script -q /dev/null git
// push` were read as commands named timeout, nice, caffeinate and script, and the commit and push
// behind them were never inspected — the plain spelling denied with a token staged or on the branch,
// the wrapped one was allowed. Reported by review.
//
// Each wrapper has its OWN table of options that take a value: a table shared between wrappers made
// push-guard read `sudo -n git push` as `-n` taking `git` for its value, because `nice -n` does.
// - values:   options whose value is the next word (`timeout -s KILL`, `nice -n 10`, `flock -w 5`);
// - operands: positional words the wrapper consumes before the command (timeout's duration,
//             chrt's priority, taskset's mask, script's and flock's file);
// - body:     options whose value is a shell command line the wrapper runs (`script -c`, `flock -c`),
//             modelled as `sh -c <value>`;
// - metadata: options under which the wrapper runs no command at all (`command -v`, `ionice -p`,
//             `chrt -p`, `taskset -p`, `doas -C`);
// - chdir:    options whose value is the directory the command runs in (`sudo -D`).
// An option spelling not listed here is taken as a flag. When that misreads the command word, the
// embedded-git fallback in gitCommands still finds a `git` word further on and models it.
const EXEC_WRAPPERS = new Map(Object.entries({
  sudo: { values: ["-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-C", "--close-from",
    "-T", "--command-timeout", "-r", "--role", "-t", "--type", "-D", "--chdir", "-U", "--other-user"],
  chdir: ["-D", "--chdir"] },
  doas: { values: ["-u", "-C"], metadata: ["-C"] },
  command: { metadata: ["-v", "-V"] },
  exec: { values: ["-a"] },
  time: { values: ["-f", "--format", "-o", "--output"] },
  nohup: {},
  timeout: { values: ["-s", "--signal", "-k", "--kill-after"], operands: 1 },
  gtimeout: { values: ["-s", "--signal", "-k", "--kill-after"], operands: 1 },
  nice: { values: ["-n", "--adjustment"] },
  gnice: { values: ["-n", "--adjustment"] },
  ionice: { values: ["-c", "--class", "-n", "--classdata"], metadata: ["-p", "--pid", "-P", "--pgid", "-u", "--uid"] },
  stdbuf: { values: ["-i", "--input", "-o", "--output", "-e", "--error"] },
  gstdbuf: { values: ["-i", "--input", "-o", "--output", "-e", "--error"] },
  caffeinate: { values: ["-t", "-w"] },
  chrt: { values: ["-T", "--sched-runtime", "-P", "--sched-period", "-D", "--sched-deadline"],
    metadata: ["-p", "--pid", "-m", "--max"], operands: 1 },
  taskset: { metadata: ["-p", "--pid"], operands: 1 },
  script: { values: ["-F", "-t", "-E", "--echo", "-I", "--log-in", "-O", "--log-out", "-B", "--log-io",
    "-T", "--log-timing", "-m", "--logging-format"], body: ["-c", "--command"], operands: 1 },
  arch: { values: ["-e", "-d", "-arch"] },
  flock: { values: ["-w", "--wait", "--timeout", "-E", "--conflict-exit-code"], body: ["-c", "--command"], operands: 1 },
  unbuffer: {},
  setsid: {},
}));
// Where the command a wrapper runs starts: `words[at]` is the wrapper. Returns the index of the
// command word, the shell text a body option carries, whether an option turns the wrapper into a
// query that runs nothing, and any directory an option sets. Linear in the words it skips.
function wrapperCommandStart(words, at) {
  const spec = EXEC_WRAPPERS.get(commandBase(words[at]));
  const out = { next: at + 1, metadata: false, body: null, chdirs: [] };
  if (!spec) return out;
  let k = at + 1;
  while (k < words.length && words[k].startsWith("-") && words[k].length > 1) {
    const option = words[k++];
    if (option === "--") break;
    const eq = option.startsWith("--") ? option.indexOf("=") : -1;
    const name = eq > 0 ? option.slice(0, eq) : option;
    if (spec.metadata && spec.metadata.includes(name)) out.metadata = true;
    if (spec.body && spec.body.includes(name)) {
      if (eq > 0) out.body = option.slice(eq + 1);
      else out.body = k < words.length ? words[k++] : "";
      continue;
    }
    if (eq < 0 && spec.values && spec.values.includes(option) && k < words.length) {
      if (spec.chdir && spec.chdir.includes(option)) out.chdirs.push(words[k]);
      k++;
    } else if (eq > 0 && spec.chdir && spec.chdir.includes(name)) {
      out.chdirs.push(option.slice(eq + 1));
    }
  }
  for (let n = 0; n < (spec.operands || 0) && k < words.length; n++) k++;
  // `flock [options] FILE -c 'cmd'`: flock's command option comes after its file.
  if (spec.body && k < words.length && spec.body.includes(words[k])) {
    out.body = k + 1 < words.length ? words[k + 1] : "";
    k += 2;
  }
  out.next = k;
  return out;
}
const SHELL_CMDS = new Set(["sh", "bash", "dash", "zsh", "ksh"]);
const SHELL_CONTROL_PREFIXES = new Set([
  "!", "{", "(", "if", "then", "elif", "else", "while", "until", "do", "fi", "done", "esac", ";;", "}",
]);
// xargs options that consume the following word. Anything else that starts with "-" is a flag.
const XARGS_VALUE_OPTIONS = new Set(["-I", "-L", "-n", "-P", "-s", "-E", "-d", "-a", "-J", "-R", "-S",
  "--max-args", "--max-lines", "--max-procs", "--max-chars", "--eof", "--delimiter", "--arg-file",
  "--replace", "--process-slot-var"]);
// A command name that is a variable or a substitution cannot be resolved before the command runs.
// `G=git; $G commit` hid the whole git surface behind one assignment. Only a whole-word reference
// is refused — `$HOME/bin/tool` still passes, as it did before, because the path after expansion is
// not one this guard can model either way.
const VARIABLE_COMMAND_RE = /^["']?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?["']?$|^["']?(\$\(|`)/;
const FUNCTION_TOKEN_RE = /^[A-Za-z_][A-Za-z0-9_-]*\(\)\{?$|^\(\)\{?$/;
const MAX_SHELL_DEPTH = 32;
const MAX_SHELL_NODES = 256;
const MAX_ALIAS_DEPTH = 16;
const MAX_READ_SCAN = 512 * 1024;
const MAX_MODELLED_COMMAND = 64 * 1024;
// Enough to span any single credential shape that could straddle two emitter windows.
const EMITTER_WINDOW_OVERLAP = 8 * 1024;
const MAX_GIT_OUTPUT = 64 * 1024 * 1024;

// The message never mentions the bypass switch: the reader is often the model.
const HOW_TO_FIX = "Keep credentials in env vars or .claude/settings.local.json (gitignored). False positive? Add a regex to .secret-guard-allow or append 'secret-guard:ignore' to the line.";

// ── Helpers ───────────────────────────────────────────────────────────────────
// Where a repository is — its toplevel, the prefix, the git directory, a --git-path — is asked many
// times per run for the same global args (repositoryKey twice per index mutation, the created-path
// and pathspec helpers, resolvedRoot for every allowlist lookup), a process spawn each. Reported by
// review. Those answers cannot change while the hook runs: it never changes directory and never
// writes the repository. Only such location queries run without options are remembered.
const LOCATION_QUERY_RE = /^(--show-toplevel|--show-prefix|--absolute-git-dir|--path-format=absolute|--git-path)$/;
const locationAnswers = new Map();
function gitResult(args, opts) {
  const at = opts ? -1 : args.lastIndexOf("rev-parse");
  if (at >= 0 && at + 1 < args.length) {
    const tail = args.slice(at + 1);
    const pathArg = tail[tail.length - 2] === "--git-path" ? 1 : 0;
    if (tail.slice(0, tail.length - pathArg).every((a) => LOCATION_QUERY_RE.test(a)) && tail[tail.length - 1] !== "--git-path") {
      const key = args.join("\0");
      if (!locationAnswers.has(key)) locationAnswers.set(key, runGit(args, opts));
      return locationAnswers.get(key);
    }
  }
  return runGit(args, opts);
}
function runGit(args, opts) {
  // No git call of the hook's verifies a signature: `log.showSignature=true` in the configuration ran
  // the configured gpg.program in the hook's own log and show calls, before any verdict. Reported by
  // review.
  // A command's own `-c log.showSignature=true` came later and won; it is removed first. Reported by
  // review.
  const kept = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "-c" && /^["']?log\.showsignature/i.test(args[i + 1] || "")) { i++; continue; }
    kept.push(args[i]);
  }
  args = ["-c", "log.showSignature=false", ...kept];
  try {
    return {
      ok: true,
      status: 0,
      stdout: execFileSync("git", args, {
        encoding: "utf8",
        // stdin is closed unless the caller hands git its input: with "ignore", `input` is
        // silently dropped and git reads an empty stream.
        stdio: [opts && opts.input !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
        ...opts,
        maxBuffer: MAX_GIT_OUTPUT,
      }),
      stderr: "",
    };
  } catch (e) {
    return {
      ok: false,
      status: Number.isInteger(e.status) ? e.status : 1,
      errorCode: typeof e.code === "string" ? e.code : "",
      signal: typeof e.signal === "string" ? e.signal : "",
      stdout: e.stdout !== undefined && e.stdout !== null ? String(e.stdout) : "",
      stderr: e.stderr !== undefined && e.stderr !== null
        ? String(e.stderr)
        : String(e.message || "git command failed"),
    };
  }
}
function git(args, opts) {
  const result = gitResult(args, opts);
  return result.ok ? result.stdout : "";
}
// Resolved once per process. `loadAllowlist` asks for it on every line `isAllowed` checks, and a
// spawn per line made a 13 KB JSON heredoc with a few hundred key-like lines take 4.6 s — a 40 KB one
// 14 s, toward the hook timeout, where the guard fails open. Found while fixing a review finding.
let projectRootCache = null;
function projectRoot() {
  if (projectRootCache !== null) return projectRootCache;
  const top = git(["rev-parse", "--show-toplevel"]).trim();
  projectRootCache = top || process.env.CLAUDE_PROJECT_DIR || process.cwd();
  return projectRootCache;
}
// One cache entry per repository root. A single global list meant the session repository's
// allowlist governed a commit inspected in another repository: a narrow entry here suppressed a
// real finding there, and the target's own allowlist was never read. Every Git tier already knows
// the root it is inspecting — it resolves one to key the index simulation — so it names it here too.
const allowlists = new Map(); // root -> { entries, rejected, why } (why: the reason it was ignored)
let allowlistRoot = "";       // the repository currently being inspected, "" for the session's own
let allowlistRejected = [];
// The allowlist is a list of regexes and a credential is a valid regex that matches itself, so an
// entry can suppress the very line it sits on. The CLI already scans this file with matching turned
// off; hook mode did not, so writing or reading a secret in the allowlist file stayed invisible
// whenever some existing entry happened to match it.
// In any letter case: macOS and Windows file systems ignore case, so a Write to
// `.SECRET-GUARD-ALLOW` rewrote the control with no ask. Found while checking every earlier finding
// again. On a case-sensitive system that name is another file, and asking about it is the cheap
// direction.
function isAllowlistFile(p) {
  return !!p && foldAllowlistName(path.basename(stripQuotes(p))) === ALLOWLIST_NAME;
}
// An allowlist entry is a per-line exemption: it names a line its author looked at. The test for an
// over-broad one is behavioural and asks the only question that matters — does this entry suppress
// credential lines it has nothing to do with? An entry that matches a long run of FILLER — text
// carrying no key name, no provider prefix and no value — is not describing a line, it is switching
// detection off for anything long enough to hide a credential in. The pattern is never parsed, so no
// spelling of "any character" can hide: `.`, `[\\d\\D]`, `[\\w\\W]`, `[^\\r]`, `[\\S\\s]` and `[^]` are alike.
//
// Three earlier attempts decided this from syntax and each missed a spelling or a bound: a list of
// wildcard atoms, the share of a character set an atom matched, and a required literal. The
// behavioural version then had four holes of its own, each found by review with a concrete entry:
//
// - The ladder had a top, so `.{40000,}` sat above it and exempted any line that long. The ladder
//   now ends at the longest line an entry is ALLOWED to exempt — `isAllowed` refuses longer lines
//   outright — so a bound above the top has nothing left to exempt.
// - The rungs were sparse, so `^.{40}$` matched none and then exempted every 40-character line,
//   which is exactly a GitHub token on a line of its own. The ladder is dense through 1024 (see
//   below for why 256 was not enough) and probes every length the entry spells; an exact length
//   above 1024 that the entry does not spell remains possible and is a documented residual.
// - The filler was always mixed-case, so `[A-Z0-9]{16,}` matched none of it and exempted an AWS
//   key. Single-case and hex units are probed too, and a run of every printable character on its
//   own (ALLOWLIST_CHAR_UNITS), digits included: `\\d{4,}` was once kept usable on the grounds that
//   it cannot match a mixed-case token, but an entry matches the LINE, and it exempted a token line
//   ending `// rotated 2024`. Found while fixing the `[B-Z]{16,}` report below.
// - Long probes were tried at offset 0 only, so `(?<=a).{65,}` was never tried where it matches.
//   Every probe is now unstickied, which is affordable because of the last point.
// - The time budget was checked between probes, and one probe alone could run for minutes: a
//   regular expression call is synchronous and no `finally` can interrupt it. Probes run inside a
//   `vm` context whose `timeout` interrupts the regex engine itself; an entry that hits it is
//   rejected, since an exemption that cannot be cheaply shown to describe a line does not get to
//   suppress findings.
const ALLOWLIST_MAX_LINE = 65536;
// Dense through 1024. The ladder was dense through 256 and then doubled, so an entry bounded
// between two rungs matched none of them: `^.{300,400}$` was accepted and then exempted every line
// of that length, which is where a JWT on a line of its own falls — `--scan` exited 0 on a
// 320-character line holding a GitHub token. Reported by review. Above 1024 the ladder still
// doubles, and every integer the entry itself spells, and every product of two of them, is probed
// as well, so an exact or narrow bound (`^.{5000}$`, `^(?:.{100}){50}$`) is tried where it matches.
const ALLOWLIST_DENSE_LENGTH = 1024;
const ALLOWLIST_PROBE_LENGTHS = (() => {
  const out = [];
  for (let n = 0; n <= ALLOWLIST_DENSE_LENGTH; n++) out.push(n);
  for (let n = 2 * ALLOWLIST_DENSE_LENGTH; n <= ALLOWLIST_MAX_LINE; n *= 2) out.push(n);
  return out;
})();
// Every number the entry spells, its neighbours, and every product of two of them above the dense
// range; and, above the dense range, what the entry's QUANTIFIER bounds combine to (see
// `quantifierLengths` below). An earlier version sorted these and kept the first 64, so an entry could pad itself with
// small numbers the dense ladder already covers and push its real bound out of the set:
// `^(?:16|17|…|90)?.{5000}$` passed and then exempted a 5000-character line holding a token.
// Reported by review. Nothing is truncated now; an entry spelling more distinct numbers than
// ALLOWLIST_MAX_NUMBERS is rejected outright instead (null), since a line description does not need
// dozens of numbers and the probe set must stay bounded.
const ALLOWLIST_MAX_NUMBERS = 24;
// The entry with every backreference (`\1`, `\k<name>`) replaced by `(?:<the group's body>)`, for
// working out lengths only (the probes still run the entry itself), or null when the expansion
// passes ALLOWLIST_MAX_EXPANDED characters. A backreference repeats the group's MATCH, so the length
// it reaches is the group's length again, which the length walk never added: `^(.{600})\1$` was
// accepted and exempted a 1,200-character repeated line holding a token. Reported by review.
// Rejecting a reference to a quantified group instead was bypassed — `[]` hid the rest of the entry,
// a literal `\k<` skipped over the groups, a 600-dot group has no quantifier — and rejected ordinary
// entries (`^([a-f0-9]{8})-\1$`, `^<(\w+)>x</\1>$`). Found while checking the fix. Expanded, a long
// repeat is probed at the length it reaches and rejected like any broad entry; a short one stays.
// JS semantics throughout: a class closes at its first unescaped `]` (`[]`, `[^]`); `\k` is a
// reference only when the entry has named groups; `\N` above the group count is an octal escape; a
// reference to a group not yet closed at that point (forward, or inside itself) matches empty; a
// duplicate name refers to every group of that name.
const ALLOWLIST_MAX_EXPANDED = 65536;
// A group name as JS reads it, with its Unicode escapes (four hex digits, or braced) decoded, so a
// group named with an escape is the same group a plain `\k<a>` names.
function decodeGroupName(raw) {
  return raw.replace(/\x5cu\{([0-9A-Fa-f]+)\}|\x5cu([0-9A-Fa-f]{4})/g, (m, braced, four) => {
    const code = parseInt(braced || four, 16);
    return code <= 0x10ffff ? String.fromCodePoint(code) : m;
  });
}
function expandBackreferences(source, mandatory = false) {
  if (!/\\[1-9k]/.test(source)) return source;
  const classEnd = (i) => {
    let j = i + 1;
    if (source[j] === "^") j++;
    for (; j < source.length && source[j] !== "]"; j++) if (source[j] === "\\") j++;
    return j;
  };
  const groups = [], open = [];
  let named = false;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === "\\") { i++; continue; }
    if (c === "[") { i = classEnd(i); continue; }
    if (c === "(") {
      let group = { start: i, bodyStart: i + 1, end: -1, name: null };
      if (source[i + 1] === "?") {
        // Any name, not only ASCII identifiers: `(?<ñ>)` and a name spelled with a Unicode escape
        // are named groups, and missing one shifted every later group's number, so
        // `^(?<ñ>)(.{2001})\2\2$` read `\2` as an octal escape and was never expanded. Found while
        // checking the fix.
        const m = /^\(\?<(?![=!])([^>]+)>/.exec(source.slice(i, i + 260));
        if (m) { group.name = decodeGroupName(m[1]); group.bodyStart = i + m[0].length; named = true; } else group = null;
      }
      if (group) groups.push(group);
      open.push(group);
      continue;
    }
    if (c === ")") { const g = open.pop(); if (g) g.end = i; }
  }
  const memo = new Map();
  let produced = 0;
  const TOO_BIG = {};
  const expand = (from, to) => {
    let out = "";
    for (let i = from; i < to; i++) {
      const c = source[i];
      if (c === "[") { const j = Math.min(classEnd(i), to - 1); out += source.slice(i, j + 1); i = j; continue; }
      if (c !== "\\") { out += c; continue; }
      const next = source[i + 1];
      let targets = null, len = 2;
      if (next >= "1" && next <= "9") {
        const digits = /^\d+/.exec(source.slice(i + 1, i + 12))[0];
        if (Number(digits) <= groups.length) { targets = [groups[Number(digits) - 1]]; len = 1 + digits.length; }
      } else if (next === "k" && named) {
        const m = /^k<([^>]+)>/.exec(source.slice(i + 1, i + 262));
        if (m) { const name = decodeGroupName(m[1]); targets = groups.filter((g) => g.name === name); len = 1 + m[0].length; }
      }
      if (!targets) { out += source.slice(i, i + len); i += len - 1; continue; }
      const bodies = targets.map((g) => {
        // Not closed before the reference (forward, or the reference is inside it): matches empty.
        if (g.end < 0 || g.end > i) return "";
        if (!memo.has(g)) memo.set(g, expand(g.bodyStart, g.end));
        return memo.get(g);
      });
      // Optional: a reference to a group that did not take part in the match (another branch, a
      // negative lookahead) matches empty, and treating it as the body missed
      // `^(?:(aaaa.{600})|(bbbb.{700}))\1\2$` at 1208. Found while checking the fix.
      // For the long-run rule the reference is its group's text (`[B-Z]([c-z])\1{5000,}` is 5002
      // characters or more), since the rule needs the shortest line a match takes.
      const piece = "(?:" + bodies.join("|") + (mandatory ? ")" : "|)");
      produced += piece.length;
      if (produced > ALLOWLIST_MAX_EXPANDED) throw TOO_BIG;
      out += piece;
      i += len - 1;
    }
    return out;
  };
  try {
    const out = expand(0, source.length);
    return out.length > ALLOWLIST_MAX_EXPANDED ? null : out;
  } catch (e) {
    if (e === TOO_BIG) return null;
    throw e;
  }
}
// The lengths an entry is probed at: those its own numbers and bounds spell and combine to, and,
// when it repeats a group by reference, the ends of every run of lengths the entry with each
// reference written out can match. A reference repeats its group, it never multiplies the group's
// bounds by each other: deriving everything from the expanded text squared `([0-9a-f]{40}) \1` into
// 1600 and rejected ordinary id pairs. Found while checking the fix. Probing only the shortest and
// longest whole match missed a repeat in a middle branch (`^fixA$|^(aaaa.{1300})\1$|^fixB[a-z]{4000}$`
// reaches 2608 between 4 and 4004), so each run of reachable lengths is probed at both ends.
// Found while checking the fix. An entry with a reference whose lengths cannot be worked out is
// rejected rather than probed without them.
function allowlistEntryLengths(source) {
  const expanded = expandBackreferences(source);
  if (expanded === null) return "backreference";
  const own = entrySpelledLengths(source);
  if (typeof own === "string") return own;
  // Every entry, not only one with a reference: the spelled bounds are combined only two or three
  // at a time, so `^(?:(?:(?:.{6}){6}){6}){6}$` (1296) fell between the dense range and the next
  // rung, and so did the same nest with a sum or padding at any level (`…{6}){6}(?:.{6}){6}$` at
  // 1332, `^(?:(?:(?:.{5}.{1}){6}){6}){6}$` at 1296). The runs follow the entry's own structure, so
  // nesting multiplies and a sequence adds, exactly. Reported by review.
  const runs = matchLengthRuns(expanded);
  if (runs === null) return expanded === source ? "unreadable" : "backreference";
  const out = new Set(own);
  const probeAround = (n) => {
    for (const d of [-1, 0, 1, 2]) if (n + d > ALLOWLIST_DENSE_LENGTH && n + d <= ALLOWLIST_MAX_LINE) out.add(n + d);
  };
  for (const [lo, hi] of runs.concat(...runs.lookarounds)) {
    if (hi <= ALLOWLIST_DENSE_LENGTH) continue;
    probeAround(lo);
    if (hi <= ALLOWLIST_MAX_LINE) probeAround(hi);
  }
  if (out.size > own.length + ALLOWLIST_MAX_COMBINED) return "lengths";
  return [...out];
}
// The lengths a pattern with no backreferences left can match, as sorted, disjoint [lo, hi] runs
// (a superset: merging runs past RUN_CAP only adds lengths), or null when it cannot be read.
// Sequences add (every pair of runs), an alternation unites, a quantifier repeats by doubling
// (`{n,m}` is n copies plus up to m−n optional ones; `*`, `+` and `{n,}` reach past the longest
// line); assertions and lookarounds match nothing. JS rules: a class closes at its first unescaped
// `]`; `\xHH`, `\uHHHH`, `\cX` and an octal escape are one character each (counting their text
// made `^(\x61\x61\x61\x61.{600})\1$` look 8 characters longer than the 1208 it matches — found
// while checking the fix); `(?i:…)`-style modifier groups are groups; a `{` that is not a
// well-formed quantifier is a literal. Nesting past RUN_DEPTH is refused, so a deep entry is
// rejected instead of overflowing the stack.
const RUN_CAP = 64;
const RUN_WORK = 20000;
const RUN_STEPS = 600000;
const RUN_DEPTH = 400;
const RUN_TOP = ALLOWLIST_MAX_LINE + 1;
function matchLengthRuns(source) {
  // Whether merging runs hid a length above the dense range: only a run's ends are probed, so a
  // length that became interior (`(.{611})\1` reaches 1222 inside another branch's 1212–1232) is
  // never tried. Reported by review.
  let hidden = false;
  const hides = (n) => { if (n > ALLOWLIST_DENSE_LENGTH && n < RUN_TOP) hidden = true; };
  const norm = (list) => {
    list.sort((a, b) => a[0] - b[0]);
    const out = [];
    for (const [lo, hi] of list) {
      const last = out[out.length - 1];
      if (last && lo <= last[1] + 1) {
        // Touching runs hide their meeting point too: a branch at one exact length between two others
        // that end one below and start one above it merged with no flag. Found while checking the fix.
        if (lo > last[0]) { hides(lo); if (lo === last[1] + 1) hides(last[1]); }
        if (hi < last[1]) hides(hi);
        else if (hi > last[1] && lo <= last[1]) hides(last[1]);
        last[1] = Math.max(last[1], hi);
      } else out.push([lo, hi]);
    }
    while (out.length > RUN_CAP) {
      let best = 0;
      for (let k = 1; k < out.length - 1; k++) if (out[k + 1][0] - out[k][1] < out[best + 1][0] - out[best][1]) best = k;
      hides(out[best][1]);
      hides(out[best + 1][0]);
      out[best][1] = out[best + 1][1];
      out.splice(best + 1, 1);
    }
    return out;
  };
  const add = (a, b) => {
    // Bounded work: runs that multiply out (an alternation repeated, then referenced a hundred
    // times) took about 65 ms per entry in the main process, and sixty of them left every later
    // entry "not validated". Found while checking the fix. Past the cap the entry is rejected.
    // Only additions of several runs to several runs are charged: an addition with one side a
    // single run is linear, and charging every literal atom rejected a 21,000-character quoted
    // fixture line with a quote backreference, which main accepted. Found while checking the fix.
    if (a.length > 1 && b.length > 1) work += a.length * b.length;
    if (work > RUN_WORK) throw new Error("work");
    // And every addition's linear cost: uncharged, a 64-run prefix before 30,000 plain atoms added
    // each atom to 64 runs, and 200 such entries left every later entry "not validated". Found
    // while checking the fix. Ordinary entries stay far below: a 60,000-atom literal line with a
    // quote reference costs about 120,000.
    steps += a.length + b.length;
    if (steps > RUN_STEPS) throw new Error("steps");
    const out = [];
    for (const x of a) for (const y of b) out.push([Math.min(x[0] + y[0], RUN_TOP), Math.min(x[1] + y[1], RUN_TOP)]);
    return norm(out);
  };
  const power = (s, k) => {
    let result = [[0, 0]], base = s;
    while (k > 0) {
      if (k & 1) result = add(result, base);
      k = Math.floor(k / 2);
      if (k) base = add(base, base);
      if (result.length && result[0][0] >= RUN_TOP) break;
    }
    return result;
  };
  const repeat = (s, low, high) => {
    const head = power(s, Math.min(low, RUN_TOP));
    if (high === Infinity) {
      const shortest = s.find((r) => r[1] > 0);
      if (!shortest) return head;
      return norm(head.concat(add(head, [[Math.max(1, shortest[0]), RUN_TOP]])));
    }
    const optional = norm(s.concat([[0, 0]]));
    return add(head, power(optional, Math.min(high - low, RUN_TOP)));
  };
  let i = 0, depth = 0, work = 0, steps = 0;
  const n = source.length;
  const QUANT_RE = /\{(\d+)(?:(,)(\d*))?\}/y;
  // A lookaround matches no characters where it stands, but its body still fixes the line's length
  // (`^(?=(?:(?:(?:.{6}){6}){6}){6}$).*` matches only 1296 characters), so each body's own runs are
  // kept apart and probed as well. Merged into the main runs, a `.*` body would swallow their ends.
  // Found while checking the fix.
  const lookarounds = [];
  // What stands before the current atom in every enclosing sequence, so a lookaround body can be
  // placed where it sits: `^.{11}(?=NEST$)..` is 1307 characters, the prefix plus the body, while the
  // entry's whole length plus the body overshoots by the two characters the lookahead covers.
  // Found while checking the fix.
  const prefixes = [];
  // Each positive lookaround's shortest body and the shortest text before it: the line must hold
  // that body too (`[B-Z](?=[c-z]{5000})` matches only lines of 5001 characters or more).
  const positives = [];
  // Every lookaround body's runs, negative ones included.
  const reaches = [];
  const alternation = () => {
    let all = [];
    for (;;) {
      all = all.concat(sequence());
      if (source[i] !== "|") return norm(all);
      i++;
    }
  };
  const sequence = () => {
    let acc = [[0, 0]];
    while (i < n && source[i] !== "|" && source[i] !== ")") {
      prefixes.push(acc);
      const atom = term();
      prefixes.pop();
      const q = quantifier();
      acc = add(acc, q ? repeat(atom, q[0], q[1]) : atom);
    }
    return acc;
  };
  const ONE = [[1, 1]], NONE = [[0, 0]];
  const term = () => {
    const c = source[i];
    if (c === "^" || c === "$") { i++; return NONE; }
    if (c === "\\") {
      const next = source[i + 1];
      if (next === "b" || next === "B") { i += 2; return NONE; }
      if (next === "x" && /^[0-9A-Fa-f]{2}$/.test(source.slice(i + 2, i + 4))) { i += 4; return ONE; }
      if (next === "u" && /^[0-9A-Fa-f]{4}$/.test(source.slice(i + 2, i + 6))) { i += 6; return ONE; }
      if (next === "c") {
        if (/^[A-Za-z]$/.test(source[i + 2] || "")) { i += 3; return ONE; }
        i += 1; // a lone `\c` is a literal backslash; the `c` is read as the next atom
        return ONE;
      }
      if (next >= "0" && next <= "7") {
        const m = /^[0-3][0-7]{0,2}|^[4-7][0-7]?/.exec(source.slice(i + 1, i + 4));
        i += 1 + m[0].length;
        return ONE;
      }
      i += 2;
      return ONE;
    }
    if (c === "[") {
      let j = i + 1;
      if (source[j] === "^") j++;
      for (; j < n && source[j] !== "]"; j++) if (source[j] === "\\") j++;
      i = j + 1;
      return ONE;
    }
    if (c === "(") {
      if (++depth > RUN_DEPTH) throw new Error("depth");
      let zero = false, look = "";
      if (source[i + 1] === "?") {
        const m = /^\(\?(?::|=|!|<=|<!|<(?![=!])[^>]+>|[ims]*-?[ims]*:)/.exec(source.slice(i, i + 260));
        if (!m) throw new Error("group");
        zero = /^\(\?(?:=|!|<=|<!)$/.test(m[0]);
        look = m[0];
        i += m[0].length;
      } else {
        i++;
      }
      const inner = alternation();
      if (source[i] !== ")") throw new Error("paren");
      i++;
      depth--;
      if (zero) {
        let before = [[0, 0]];
        for (const runsBefore of prefixes) before = add(before, runsBefore);
        lookarounds.push(inner, add(before, inner));
        if (inner.length) reaches.push(inner);
        if (look === "(?=" || look === "(?<=") positives.push({ behind: look === "(?<=", before: before[0][0], body: inner.length ? inner[0][0] : 0 });
        return NONE;
      }
      return inner;
    }
    i++;
    return ONE;
  };
  const quantifier = () => {
    let q = null;
    const c = source[i];
    if (c === "*") { q = [0, Infinity]; i++; }
    else if (c === "+") { q = [1, Infinity]; i++; }
    else if (c === "?") { q = [0, 1]; i++; }
    else if (c === "{") {
      // Read from the whole source: a 24-character window missed a bound padded with zeros
      // (`{0000000000000000000006}` is `{6}` to the regex engine), which then counted as 27 literal
      // characters and moved every length past the one the entry matches. Found while checking the fix.
      QUANT_RE.lastIndex = i;
      const m = QUANT_RE.exec(source);
      if (!m) return null;
      const low = Number(m[1]);
      q = [low, m[2] ? (m[3] ? Number(m[3]) : Infinity) : low];
      i += m[0].length;
    } else {
      return null;
    }
    if (source[i] === "?") i++;
    return q;
  };
  try {
    const runs = alternation();
    if (i !== n) return null;
    // A body is placed after whatever precedes it (`^NEST(?=NEST$)` is 2592 characters, the prefix
    // plus the body), so each body is also probed added to the entry's own lengths: that covers any
    // prefix before a lookahead and any suffix after a lookbehind, at the cost of a few extra probes.
    // Found while checking the fix.
    runs.lookarounds = [];
    for (const body of lookarounds) runs.lookarounds.push(body, add(runs, body));
    runs.positives = positives;
    runs.reaches = reaches;
    runs.hidden = hidden;
    return runs;
  } catch (e) {
    return null;
  }
}
// The lengths an entry's own numbers and bounds spell and combine to (see below).
function entrySpelledLengths(source) {
  const ints =[...new Set((source.match(/\d+/g) || []).map(Number).filter((n) => n > 0 && n <= ALLOWLIST_MAX_LINE))];
  if (ints.length > ALLOWLIST_MAX_NUMBERS) return "numbers";
  const out = new Set();
  for (const a of ints) {
    for (const d of [-1, 0, 1, 2]) if (a + d >= ALLOWLIST_SUPPRESSING_LEN && a + d <= ALLOWLIST_MAX_LINE) out.add(a + d);
    for (const b of ints) if (a * b > ALLOWLIST_DENSE_LENGTH && a * b <= ALLOWLIST_MAX_LINE) out.add(a * b);
  }
  const combined = quantifierLengths(source);
  if (combined === null) return "lengths";
  if (typeof combined === "string") return combined;
  for (const n of combined) out.add(n);
  return [...out];
}
// The lengths above the dense range that an entry's quantifier bounds combine to. Spelled integers
// and pairwise products were the only long lengths probed, so a bound reached by ADDING quantifiers
// was never tried: `^.{700}.{700}$`, `^.{1000}.{500}$`, `^.{600}.{600}.{600}$` and
// `^(?:(?:.{5}){20}){15}$` were accepted and then exempted every line of 1400, 1500, 1800 and 1500
// characters holding a token. Reported by review.
//
// Only a quantifier's bounds (`{n}`, `{n,}`, `{n,m}`) make a match long without literal text; a
// digit elsewhere in an entry is a literal the line must contain, which is a description. The
// combinations are the ones regex structure produces — a sequence adds, a repetition multiplies —
// taken without parsing: every subset sum of the bounds (each quantifier contributing nothing, its
// lower or its upper bound, so repeated bounds add up: 600+600+600), every product of two or three,
// a product plus a sum, two products added, and a sum repeated (`(?:.{700}.{100}){2}`). Each gets
// the ±1..2 neighbours a single spelled integer gets. Nothing is truncated — truncating the probe
// set was exploited before (see above) — so an entry whose bounds combine to more than
// ALLOWLIST_MAX_COMBINED lengths is rejected instead (null), with its own reason. An ordinary entry
// combines to none: a UUID's `{8}…{12}` stays below 1024 however it is added or multiplied.
const ALLOWLIST_MAX_COMBINED = 128;
// The subset sums below cost the number of quantifiers times the reachable length, in the main
// process, outside the probe's `vm` timeout: with 256 allowed, 400 entries like
// `^fixtureNx(?:a{1}b{2}){128}$` spent 5.4 s here with no budget rejection at all. Reported by
// review. A line description needs a handful of bounds (a UUID has five), so an entry with more than
// this many is rejected with the "numbers" reason, and the walk only covers lengths already
// reachable; the time it takes is charged to the entry's pool (see `isOverBroadEntry`).
const ALLOWLIST_MAX_QUANTIFIERS = 32;
// How many characters the atoms OUTSIDE any `{n}` bound can add to a match: each escape, class,
// wildcard or literal counts one, group and alternation syntax nothing. An upper bound, not a
// width — an atom under `*` or `?` may match nothing, and `\x41` counts four — which is what the
// padding walk below needs: it tries every padding up to this, never only this.
function fixedAtomCount(source) {
  // A bound goes with the atom it repeats; a repeated group keeps its `)` so the group's own atoms
  // (`(?:.{100}x){50}` — the x) are still counted as padding inside it. Inside the class, an escape
  // and a plain character are disjoint (`[^\]\\]` excludes the backslash): with both accepting a
  // backslash, a class of backslashes with no bound after it backtracked exponentially here, in
  // the main process where no vm timeout reaches, and the hook hung to its own timeout, where it
  // fails open. Reported by CodeQL.
  const stripped = source.replace(/(\\.|\[(?:\\.|[^\]\\])*\]|\)|.)\{\d+(?:,\d*)?\}/g, (m, atom) => (atom === ")" ? ")" : ""));
  let count = 0;
  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (ch === "\\") { i++; count++; continue; }
    if (ch === "[") {
      // A JS class closes at the first unescaped `]`, so `[]` and `[^]` are complete: skipping a
      // leading `]` (the POSIX rule) ran on past the rest of the entry. Found while checking the fix.
      let j = i + 1;
      if (stripped[j] === "^") j++;
      for (; j < stripped.length && stripped[j] !== "]"; j++) if (stripped[j] === "\\") j++;
      i = j; count++; continue;
    }
    if (ch === "(") {
      if (stripped[i + 1] === "?") {
        i += 2;
        if (stripped[i] === "<" && stripped[i + 1] !== "=" && stripped[i + 1] !== "!") i = stripped.indexOf(">", i);
        else if (stripped[i] === "<") i++;
      }
      continue;
    }
    if (")|^$*+?".includes(ch)) continue;
    count++;
  }
  return count;
}
function quantifierLengths(source) {
  const MAX = ALLOWLIST_MAX_LINE, DENSE = ALLOWLIST_DENSE_LENGTH;
  const quants = [];
  for (const m of source.matchAll(/\{(\d+)(?:,(\d*))?\}/g)) {
    const values = [Number(m[1])];
    if (m[2]) values.push(Number(m[2]));
    const usable = values.filter((v) => v > 0 && v <= MAX);
    if (usable.length) quants.push(usable);
    if (quants.length > ALLOWLIST_MAX_QUANTIFIERS) return "numbers";
  }
  if (!quants.length) return [];
  const found = new Set();
  const add = (n) => { if (n > DENSE && n <= MAX) found.add(n); return found.size <= ALLOWLIST_MAX_COMBINED; };
  // Subset sums, a bitset over every length a line may have. `hi` is the longest length reached so
  // far, so an entry of small bounds walks a few hundred cells rather than the whole line length.
  //
  // The atoms beside the bounds are part of the sum: a spelled length was probed with its ±1..2
  // neighbours only, so `^.{5000}...$` was accepted and exempted a token on a 5,003-character line,
  // and `^(?:..){2500}$` reached 5000 with no bound spelling it. Reported by review. They walk as
  // ONE padding term of 1..N characters, so every bound-plus-padding is reached, and the "sum
  // repeated" product below reaches a padded group (`(?:.{100}x){50}` = 101 × 50). Padding stays
  // out of the product terms: as a factor it multiplied an ordinary long fixture entry
  // (`^\s*"data": "[A-Za-z0-9+/=]{1000,}",?$`) into more lengths than the cap allows.
  const reach = new Uint8Array(MAX + 1);
  reach[0] = 1;
  let hi = 0;
  const padding = fixedAtomCount(source);
  for (const values of quants) {
    let top = hi;
    for (let j = hi; j >= 0; j--) {
      if (!reach[j]) continue;
      for (const v of values) if (j + v <= MAX) { reach[j + v] = 1; if (j + v > top) top = j + v; }
    }
    hi = top;
  }
  if (padding) {
    // reach'[t] = reach[t] or reach[t - v] for some v in 1..padding, as a running window count.
    const top = Math.min(MAX, hi + padding);
    const prev = reach.slice(0, top + 1);
    let inWindow = 0;
    for (let t = 1; t <= top; t++) {
      inWindow += prev[t - 1];
      if (t - padding - 1 >= 0) inWindow -= prev[t - padding - 1];
      if (inWindow > 0) reach[t] = 1;
    }
    hi = top;
  }
  const sums = [];
  for (let j = 1; j <= hi; j++) if (reach[j]) { sums.push(j); if (!add(j)) return null; }
  // Products of two or three bounds, each bound used as often as it occurs.
  const counts = new Map();
  for (const values of quants) for (const v of new Set(values)) counts.set(v, (counts.get(v) || 0) + 1);
  const distinct = [...counts.keys()];
  const products = new Set();
  for (let a = 0; a < distinct.length; a++) {
    for (let b = a; b < distinct.length; b++) {
      const x = distinct[a], y = distinct[b];
      if (a === b && counts.get(x) < 2) continue;
      if (x * y > MAX) continue;
      products.add(x * y);
      for (let c = b; c < distinct.length; c++) {
        const z = distinct[c];
        const need = (w) => (x === w) + (y === w) + (z === w);
        if (need(z) > counts.get(z) || need(y) > counts.get(y) || need(x) > counts.get(x)) continue;
        if (x * y * z <= MAX) products.add(x * y * z);
      }
    }
  }
  for (const p of products) if (!add(p)) return null;
  // The cross terms. Both lists are bounded here: every entry above the dense range is already in
  // `found`, which is capped, and at most DENSE+1 lie below it.
  const productList = [...products];
  for (const p of productList) {
    for (const s of sums) { if (p + s > MAX) break; if (!add(p + s)) return null; }
    for (const q of productList) if (p + q <= MAX && !add(p + q)) return null;
  }
  for (const s of sums) {
    for (const v of distinct) if (s * v <= MAX && !add(s * v)) return null;
  }
  const out = new Set();
  for (const n of found) for (const d of [-1, 0, 1, 2]) if (n + d <= MAX) out.add(n + d);
  return [...out];
}
// A credential sits in the filler as runs of these units. The unit list was mixed-case, single-case,
// hex-like and a handful of separators, but not every punctuation character a line holds around a
// token: with no `'` and no `(` in any probe, `'[^']{20,}'` and `\(.{20,}` were accepted, and each
// then exempted `const k = fn('<token>');` — every single-quoted token in JS or Python. Reported by
// review. Units now carry every printable ASCII punctuation character. Those are probed on a
// sparse ladder: they establish which characters an entry admits, while the dense lengths that
// find a narrow bound are walked by the base units, which is what keeps a probe inside its budget.
const ALLOWLIST_FILLER_UNITS = ["aA0", "A0", "a0", "A", "a", " ", "-", "a 0"];
// The tab is one of them: `\t[^\t]{20,}` and `^\t.{20,}` met no tab in any probe and were accepted.
const ALLOWLIST_PUNCT_CHARS = "!\"#$%&'()*+,./:;<=>?@[\\]^_`{|}~\t";
const ALLOWLIST_PUNCT_UNITS = ALLOWLIST_PUNCT_CHARS.split("").map((p) => "a" + p + "0").concat(["\t"]);
// Every printable ASCII character is also a unit on its own. A run of one character is what a
// single character class admits, and the units above cover only the classes that contain a, A, 0,
// a space or a hyphen: `[B-Z]{16,}` met no run it matched, was accepted, and exempted a token of
// B's. Reported by review. With a run of every character in the probe, an entry that admits a long
// run of any one character is rejected, whichever characters its class names. They are also
// spelled-length units (EXTRA_UNITS below): an anchored exact bound is probed only at the lengths
// the entry spells, and with the a/A/0/punctuation units alone there `^[0-9B-Z]{36}$` was accepted
// while `^[A-Z]{36}$` was rejected — the same gap one step further in. Reported by review.
const ALLOWLIST_CHAR_UNITS = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i))
  .filter((c) => !ALLOWLIST_FILLER_UNITS.includes(c));
// Both of these stop at 1024: the long rungs are walked by the base units, and a long wrapped or
// punctuated filler for every unit was nine million characters a probe had to scan, which pushed a
// cold probe of an ordinary entry toward its budget. The integers an entry spells are probed in
// these shapes too, so `'[^']{2000,}'` is still tried at 2000.
const ALLOWLIST_SPARSE_LENGTHS = [16, 20, 24, 32, 40, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024];
// A run is also probed WRAPPED the way a credential appears in a line — quoted, bracketed, passed to
// a call, assigned — because an entry can require the wrapper itself (`'[^']{20,}'` needs a quote
// on each side of a run with none inside, which no repeated unit provides). The run lengths are
// credential-sized; the wrappers are the common shapes around a value.
const ALLOWLIST_WRAPPERS = [
  ["'", "'"], ['"', '"'], ["`", "`"], ["(", ")"], ["[", "]"], ["{", "}"], ["<", ">"],
  ["k = '", "';"], ['k = "', '";'], ["k('", "');"], ['k("', '");'], ["k=", ""], ["k: ", ""], ["/", "/"],
  // The unspaced assignment and JSON forms: with none of them, `="[^"]{30,}"` was accepted and then
  // exempted every `TOKEN="…"` line in a shell script or .env file. Reported by review.
  ['k="', '"'], ["k='", "'"], ['k:"', '"'], ['"k":"', '"'], ['"k": "', '"'], ["k: '", "'"], ['k => "', '"'],
];
const ALLOWLIST_WRAPPED_UNITS = ["aA0", "A0", "a0", "a", "A"];
// Real credential lines, as a second probe. The filler probes are runs of a few repeated units,
// and a list of units or wrappers can always be sidestepped by one more spelling: `[B-Z][2-9]`,
// `[b-z][B-Z]`, `_[^aA0_]{36}` and `^\w+ = "[^"]{20,}"$` matched no filler, were accepted, and
// exempted real tokens, which mix upper case, lower case and digits and sit in many syntaxes. Found
// while checking every earlier finding again. So an entry is also tried on lines shaped like real
// ones: tokens of mixed alphabets at credential lengths, alone, after a prefix, and in the
// assignment, literal and markup forms code and configuration use, under a key no real entry
// names. An entry matching one describes credential lines in general, not a line its author looked
// at. Entries naming a provider prefix (`AKIA.{16}`) or a key match none of these and stay usable.
// Every body mixes letters and digits: a letters-only body rejected entries for bundle identifiers
// and word-valued settings (`^\s*<string>[a-z.]+</string>$`), which are not credentials. Found while
// checking the fix. Like the fillers, this is a partial check: no finite list of lines proves an
// entry narrow, which is why writing the allowlist always asks.
// Built from a seeded generator rather than written out, so the source holds no token-shaped
// literal for a scanner to report: mixed case with digits (with and without a, A and 0, and without
// the letters Z, Q and the digits 7, 9), upper case with digits, lower case with digits, and one
// with separators.
const ALLOWLIST_SAMPLE_BODIES = (() => {
  const UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", LO = "abcdefghijklmnopqrstuvwxyz", DG = "0123456789";
  const drop = (set, chars) => set.split("").filter((c) => !chars.includes(c)).join("");
  const body = (alphabet, seed) => {
    let x = seed, out = "";
    for (let i = 0; i < 40; i++) { x = (x * 1103515245 + 12345) & 0x7fffffff; out += alphabet[x % alphabet.length]; }
    return out;
  };
  const mixed = drop(UP + LO + DG, "aA0");
  return [
    body(mixed, 11), body(drop(mixed, "ZzQq79"), 23), body(drop(UP + DG, "A0"), 37), body(drop(UP + DG, "AZQ079"), 41),
    body(drop(LO + DG, "a0"), 53), body(UP + LO + DG, 67), body(mixed + "_-", 79),
  ];
})();
// Two more families, each tried with two of the bodies, which keeps the probe short. A value under
// a common credential key name, since `token.{20,}` or `secret.{20,}` names no line its author looked
// at but every line holding such a key; and a value inside every bracket and quote pair, since
// `\['.{20,}` exempted every `m['<token>']`, `\{'.{20,}` every `{'<token>'}`. Reported by review.
// An entry that names its own fixed value prefix after a key matches none of them.
const ALLOWLIST_SAMPLE_KEYS = ["token", "Token", "TOKEN", "accessToken", "access_token", "refresh_token",
  "sessionToken", "idToken", "github_token", "GITHUB_TOKEN", "auth_token", "my_token", "secret", "Secret", "SECRET",
  "client_secret", "clientSecret", "password", "Password", "PASSWORD", "DB_PASSWORD", "passwd", "pwd", "key", "Key",
  "KEY", "api_key", "apiKey", "ApiKey", "API_KEY", "api-key", "private_key", "auth", "Authorization",
  "authorization", "bearer", "Bearer", "jwt", "JWT", "credentials", "auth_key"];
// Digit runs a key is extended by (see ALLOWLIST_SAMPLE_EXTRA), seeded rather than ascending, at
// 4, 20, 30 and 81 digits, and the separators they are tried with.
const ALLOWLIST_SAMPLE_KEY_DIGITS = (() => {
  let x = 424242, all = "";
  for (let i = 0; i < 81; i++) { x = (x * 1103515245 + 12345) & 0x7fffffff; all += String(x % 10); }
  return [4, 20, 30, 81].map((n) => all.slice(0, n));
})();
const ALLOWLIST_SAMPLE_SUFFIXED_TEMPLATES = ["%K = \"%T\"", "%K = '%T'", "%K: %T", "\"%K\": \"%T\",", "%K => '%T'",
  "%K := \"%T\"", "  %K = \"%T\"", "%K=%T", "%K: \"%T\""];
const ALLOWLIST_SAMPLE_KEY_TEMPLATES = ["%K = \"%T\"", "%K = \"%T\",", "%K: \"%T\"", "\"%K\": \"%T\",", "%K=%T", "%K: %T",
  "%K %T", "%K = '%T'", "%K: '%T'", "%K := \"%T\"", "'%K' => '%T',", "\"%K\" => \"%T\",", ":%K => \"%T\"",
  "%K: Bearer %T"];
const ALLOWLIST_SAMPLE_PAIRS = [["[", "]"], ["{", "}"], ["(", ")"], ["<", ">"], ["${", "}"], ["%{", "}"], ["{{", "}}"],
  ["|", "|"], ["/", "/"], ["$(", ")"], ["@{", "}"], ["#{", "}"], ["[[", "]]"]];
const ALLOWLIST_SAMPLE_QUOTES = ["'", "\"", "`"];
// At two token lengths: a lower bound above the one tried (`token.{43,}` against a 36-character
// value) matched no sample and exempted real 40- and 64-character tokens. Found while checking the fix.
const ALLOWLIST_SAMPLE_EXTRA = (() => {
  const out = [];
  const long = (ALLOWLIST_SAMPLE_BODIES[0] + ALLOWLIST_SAMPLE_BODIES[1]).slice(0, 64);
  for (const body of [long.slice(0, 40), long]) {
    for (const k of ALLOWLIST_SAMPLE_KEYS) {
      for (const t of ALLOWLIST_SAMPLE_KEY_TEMPLATES) out.push(t.split("%K").join(k).split("%T").join(body));
    }
    // A key a digit run extends, with its value after it: `^token[0-9]{20,}` read the digits as a
    // provider value prefix and exempted `token1234… = "<token>"`, and every respelling of it (the
    // key or class in a group, a lookahead, a `-` joiner, a pinned count before `\b`, another
    // separator or key) was accepted too. Reported by review. Tried as lines, so an entry is judged by
    // what it matches, not how it is spelled: every sample key, at several digit counts, in the
    // common separators. The digits are seeded, not ascending, so a fixed fake value (`123456`) is
    // not matched; a key ending in `key` takes no `-` joiner and no all-caps key does, so Mailgun
    // `key-[0-9a-f]{32}` and ticket ids (`\b[A-Z]{2,5}-\d+\b`) stay usable.
    // Once, with the 40-character value; an unquoted value is also tried in lower case (`: [a-z]`).
    for (const k of body === long ? [] : ALLOWLIST_SAMPLE_KEYS.concat(["apikey"])) {
      for (const join of ["", "_", "-"]) {
        if (join === "-" && (k === k.toUpperCase() || /key$/i.test(k))) continue;
        for (const digits of ALLOWLIST_SAMPLE_KEY_DIGITS) {
          const key = k + join + digits;
          for (const t of ALLOWLIST_SAMPLE_SUFFIXED_TEMPLATES) out.push(t.split("%K").join(key).split("%T").join(body));
          out.push(key + ": " + body.toLowerCase());
        }
      }
    }
    for (const [open, close] of ALLOWLIST_SAMPLE_PAIRS) {
      for (const q of ALLOWLIST_SAMPLE_QUOTES) {
        for (const pad of ["", " ", "\t"]) out.push("m" + open + pad + q + body + q + pad + close, open + pad + q + body + q + pad + close);
      }
      out.push(open + body + close, "x = " + open + body + close);
    }
  }
  return out;
})();
const ALLOWLIST_SAMPLE_LENGTHS = [16, 20, 24, 32, 36, 40];
const ALLOWLIST_SAMPLE_TEMPLATES = [
  "T", "  T", "x_T", "x-T", "x_T\"", "x_T'", "xk.T", "@T", "T,",
  "qzxv = \"T\"", "qzxv = \"T\";", "qzxv = 'T'", "qzxv = 'T';", "qzxv=\"T\"", "qzxv='T'", "qzxv=T", "QZXV=T",
  "qzxv  = \"T\"", "qzxv\t= \"T\"", "qzxv = \"T\",", "qzxv = \"T\" # note", "qzxv = [\"T\"]", "qzxv = r\"T\"",
  "qzxv := \"T\"", "qzxv := `T`", "qzxv: \"T\"", "qzxv: 'T'", "qzxv: T", "qzxv : \"T\"", "qzxv: \"T\",", "qzxv: 'T',",
  "\"qzxv\": \"T\"", "\"qzxv\": \"T\",", "\"qzxv\":\"T\"", "- \"T\"", "- T",
  "val qzxv = \"T\"", "let qzxv = \"T\"", "var qzxv = \"T\"", "const qzxv = \"T\";", "qzxv: str = \"T\"",
  "'qzxv' => 'T',", "\"qzxv\" => \"T\",", ":qzxv => \"T\"", "export QZXV=\"T\"", "export QZXV=T",
  "qzxv(\"T\")", "qzxv('T');", "<qzxv>T</qzxv>", "<string>T</string>", "qzxv = @\"T\";", "qzxv = \"\"\"T\"\"\"",
];
// The edges of a value in a line that the wrappers above did not have, each of which let an entry
// through that then exempted real tokens. Reported by review, with an indented Swift line holding
// a runtime-assembled 36-character token going from blocked to allowed under `^\s+\S.{20,}`:
// - indentation, then the run: `^\s+\S.{20,}`, `^\t.{20,}`, `^[ \t]+[^ \t].{19,}`;
// - the same punctuation character on both sides, for every punctuation character, since a field
//   separator encloses a value with no second kind of character: `,[^,]{20,},` (CSV), `\t[^\t]{20,}`
//   and `|[^|]{20,}|` (tables);
// - the pairs a markup, query or config line puts around a value: `>[^<]{20,}<` is every plist
//   `<string>KEY</string>`, `=[^&]{20,}&` every query parameter, `:[^,]{20,},` every JSON field.
// These are probed on a shorter ladder than the wrappers above (16-256 dense for the mixed unit,
// sparse for the single-case ones), which keeps an ordinary entry's probe inside its budget; the
// integers an entry spells are tried in these shapes too, so a longer exact bound is still found.
const ALLOWLIST_EDGE_WRAPPERS = [
  ["    ", ""], ["  ", ""], ["\t", ""], ["\t\t", ""], [" \t", ""], ["    \"", "\""], ["\t\"", "\""], ["    '", "'"],
  [">", "<"], ["=", ";"], ["=", ","], ["=", "&"], ["=", " "], [":", ","], [": ", ","], [":", " "], ["(", ","], [",", ")"],
  [" ", " "], ["\t", "\t"],
].concat(ALLOWLIST_PUNCT_CHARS.split("").map((p) => [p, p]))
  .filter(([pre, post], i, all) => !ALLOWLIST_WRAPPERS.some(([a, b]) => a === pre && b === post)
    && all.findIndex(([a, b]) => a === pre && b === post) === i);
const ALLOWLIST_EDGE_LENGTHS = (() => {
  const out = [];
  for (let n = 16; n <= 256; n++) out.push(n);
  return out;
})();
const ALLOWLIST_EDGE_SPARSE_LENGTHS = [16, 20, 24, 32, 40, 48, 64, 96, 128, 192, 256];
const ALLOWLIST_WRAPPED_LENGTHS = (() => {
  const out = [];
  for (let n = 16; n <= 256; n++) out.push(n);
  out.push(384, 512, 768, 1024);
  return out;
})();
// Below this length a match is not enough room to hide a credential, so a short match is ignored
// and the ladder keeps climbing. An earlier version treated a short match as the answer for that
// filler unit — one 64-character follow-up, then `break` — so an alternation whose first branch
// matched something short stopped the search before the long rungs ran: `^$|.{100,}` was accepted
// and then suppressed every line over 100 characters, while `--scan` exited 0 where main exited 1.
// Reported by review. Continuing costs nothing: the rungs are cheap and the verdict only ever
// needs one long match.
const ALLOWLIST_SUPPRESSING_LEN = 16;
// Generous against the probe's real cost: a timeout REJECTS the entry, so a budget near that cost
// dropped legitimate rules on a slower runtime. It was 100 ms, and the regex engine before Node 24
// probes a long or look-behind entry several times slower — `(?<=integrity=")sha512-[A-Za-z0-9+/]{86}==`
// took 37 ms on Node 26 and 146 ms on Node 22 — so Node 16 to 22 rejected such entries as too slow.
// Reported by review. It only has to stop a catastrophic backtracker, which runs for minutes; the
// total below still bounds a file of them. An entry that hits it is reported as too slow to
// validate, with the usual fix: anchor it (`\b\w+@example\.com` is accepted in 25 ms where
// `\w+@example\.com` times out). It is 3 s: time only stops a pathological entry and never rations
// ordinary ones, which take 2–7 ms even at a load average of 38, so a busy machine cannot turn an
// ordinary entry into a rejected one. The user's design decision, after the totals below did exactly
// that.
const ALLOWLIST_PROBE_BUDGET_MS = 3000;
// A total across every entry probed in one process. Per-entry budgets alone let 600 slow entries,
// written in one heredoc, run the probe past the hook timeout — where the guard fails open — and every
// later hook call with them. Reported by review. Entries left when it is spent are rejected unprobed.
// It was 1.5 s, and an ordinary entry costs about a millisecond warm, so a legitimate allowlist of
// 1,200 cheap entries (`\bdummy123\b`, `EXAMPLE_KEY_45`, `fixtures/7/.*\.json`) ran out of it on a
// fast machine — `--scan` reported ~300 of them as not validated, in an order- and speed-dependent
// way, and they stopped exempting, which turned into false denies. Reported by review. 5 s fits
// about 3,000 cheap entries on a runner several times slower than a developer laptop. The trade-off
// is the worst case: a file of slow entries costs up to 5 s (plus one entry's 1 s) on each hook
// call that has to load the allowlist, far under the 60 s hook timeout; past it the rest are
// rejected unprobed, as before. The allowlist is only loaded when a line would otherwise be reported.
// A wall-clock total still depended on the machine: at a load average of 38, 2,000 ordinary entries
// were 1,300 short when 5 s ran out, and the rest stopped exempting. Found while checking the review
// fixes. What bounds a hostile file now is a count: after ALLOWLIST_MAX_SLOW_ENTRIES entries have hit
// the per-entry timeout, the rest are rejected unprobed. The total stays only as a backstop for
// entries just under that timeout, at 20 s, which 2,000 ordinary entries stay well under at that load.
const ALLOWLIST_TOTAL_BUDGET_MS = 20000;
const ALLOWLIST_MAX_SLOW_ENTRIES = 3;
// The allowlist file's entries and the entries a tool call PROPOSES are probed from separate pools.
// One shared pool let a heredoc of slow entries, parsed only for the "would be rejected" note, spend
// the budget before the real file was loaded, so its entries were rejected as unvalidated and the
// findings they exempt denied a commit — a false deny. Reported by review. The proposed text gets a
// smaller pool: past it its entries are only reported as unvalidated in the note. It holds two
// entries' budgets, so one slow entry does not leave the next unvalidated: at 500 ms, one slow entry
// probed for its full budget spent the whole pool. Found while checking the budget above. It is a
// backstop too, bounded like the file's by the slow-entry count. It holds two entries' timeouts, so
// one slow entry is reported as slow rather than leaving the pool spent.
const ALLOWLIST_PROPOSED_BUDGET_MS = 2 * ALLOWLIST_PROBE_BUDGET_MS;
const allowlistFilePool = { spent: 0, limit: ALLOWLIST_TOTAL_BUDGET_MS, slow: 0, operators: 0, operatorLimit: 0 };
const allowlistProposedPool = { spent: 0, limit: ALLOWLIST_PROPOSED_BUDGET_MS, slow: 0, operators: 0, operatorLimit: 0 };
const allowlistPoolDone = (pool) => pool.spent >= pool.limit || pool.slow >= ALLOWLIST_MAX_SLOW_ENTRIES
  || hookRegexTimeLeft() <= 0;
let allowlistProbeContext = null;
let allowlistProbeCall = null;
let allowlistLegacyCall = null;
let allowlistLineProbeCall = null;
// The probes an entry meets before it may exempt a line longer than ALLOWLIST_LONG_LINE, at that
// line's own length (see allowlistEntryFitsLongLine): every unit repeated, every printable
// character and tab before and after a run of each base unit, and every printable pair beside one.
const ALLOWLIST_LINE_PROBE_SOURCE =
  "let PAIRS = \"\";\n" +
  "for (let a = 32; a < 127; a++) for (let b = 32; b < 127; b++) PAIRS += String.fromCharCode(a, b);\n" +
  // Tab and a few non-ASCII characters as well: ` .{5000,}` and `[^\x00-\x7f].{5000,}` met none of
  // the printable ones. Reported by review.
  "const CONTEXT_CHARS = [\"\\t\", \"\\u00a0\", \"\\u00e9\", \"\\u0100\", \"\\u4e00\", \"\\uffff\"];\n" +
  "for (let a = 32; a < 127; a++) CONTEXT_CHARS.push(String.fromCharCode(a));\n" +
  // Each pair again after a space, over tab as well: in PAIRS every pair follows another printable
  // character, so a boundary or a tab before one (`\\b[B-Z][b-z]`, `\\t[B-Z]`) never met it.
  "let SPACED = \"\";\n" +
  "for (const a of CONTEXT_CHARS) for (const b of CONTEXT_CHARS) SPACED += \" \" + a + b;\n" +
  "function probeAt(source, flags, length) {\n" +
  "  const re = new RegExp(source, flags);\n" +
  "  const exact = (unit, n) => fill(unit, n).slice(0, n);\n" +
  "  for (const unit of BASE_UNITS.concat(EXTRA_UNITS)) if (re.test(exact(unit, length))) return true;\n" +
  "  for (const unit of BASE_UNITS) {\n" +
  "    const run = exact(unit, length);\n" +
  "    if (re.test(PAIRS + run) || re.test(run + PAIRS) || re.test(SPACED + run) || re.test(run + SPACED)) return true;\n" +
  "  }\n" +
  // A context character beside a run of each base unit, and of letters and digits the base units all
  // pair with `a`, `A`, `0`, a space or `-`: `[B-Z][b-z]{5000,}` and `=[1-9]{5000,}` met none of them.
  // Reported by review.
  "  for (const unit of BASE_UNITS.concat([\"b\", \"B\", \"1\", \"b1\", \"B1\", \"bB1\", \"\\t\"])) {\n" +
  "    const body = exact(unit, length - 1);\n" +
  "    for (const c of CONTEXT_CHARS) if (re.test(c + body) || re.test(body + c)) return true;\n" +
  "  }\n" +
  "  for (const [pre, post] of EXTRA_WRAPPERS) if (re.test(pre + exact(\"aA0\", Math.max(0, length - pre.length - post.length)) + post)) return true;\n" +
  "  return false;\n" +
  "}\n";
// Every filler is a FAMILY member: `pre + unit.repeat(n) + post`, one family per wrapper and unit,
// with n running over the lengths probed. Matching each of the ~48,000 fillers separately scans
// about eleven million characters, and an entry with no literal for the engine to search for pays
// for all of them: the usual pbxproj entry `[A-F0-9]{24} /\* .* \*/` took ~100 ms warm and was
// REJECTED as too slow, and a UUID entry took ~50 ms. Reported by review. (A joined-newline
// shortcut before this helped only entries with three literal characters in a row, and neither of
// those has them.) A family is now decided by two tests that are together exactly equivalent to
// testing every member, for an entry with no lookaround:
// - the entry against the family's LONGEST member. A match in a member that does not span the
//   whole run — it starts after the run's first character, or ends before its last — is found at
//   the same place in the longest member: the run is periodic and every member's run is a whole
//   number of units, so a match aligned to the run's start (or to its end, shifted by whole units)
//   reads the same characters and has the same character on each side, which is all `^`, `$`,
//   `\b` and `\B` look at. Only a lookaround reads further, so an entry with one is probed filler
//   by filler as before.
// - `^[\s\S]{0,HEAD}(?:entry)[\s\S]{0,TAIL}$` against every member, anchored at the start, which
//   finds the matches that DO span the whole run: they start inside the prefix and end inside the
//   suffix, and HEAD/TAIL are the longest prefix and suffix. Whatever this finds is a real match of
//   the entry in a real filler, so it can only be right when it says the entry is broad.
// The 381 longest members are ~730,000 characters and the anchored test tries a handful of starts
// per member (29,000 of them), so, warm and for an entry not seen before, the pbxproj entry is
// probed in about 16 ms and the UUID one in about 7; an entry with a literal costs about 1 ms.
function ensureAllowlistProbeContext() {
  if (!allowlistProbeContext) {
    allowlistProbeContext = vm.createContext({});
    vm.runInContext(
      "const SUPPRESSING = " + ALLOWLIST_SUPPRESSING_LEN + ";\n" +
      // Built once per process: string construction was a third of each probe's cost.
      "const FILLERS = [];\n" +
      "const FAMILIES = new Map();\n" +
      "const fill = (unit, length) => unit.repeat(Math.ceil(length / unit.length));\n" +
      // Each filler is recorded in its family as well. Only fillers long enough to suppress take
      // part, as before; duplicate run lengths (a three-character unit rounds 16, 17 and 18 up to
      // the same six units) are kept once.
      "const family = (pre, unit, post, lengths) => {\n" +
      "  const key = JSON.stringify([pre, unit, post]);\n" +
      "  if (!FAMILIES.has(key)) FAMILIES.set(key, new Map());\n" +
      "  const members = FAMILIES.get(key);\n" +
      "  for (const length of lengths) {\n" +
      "    const filler = pre + fill(unit, length) + post;\n" +
      "    FILLERS.push(filler);\n" +
      "    if (filler.length >= SUPPRESSING) members.set(filler.length, filler);\n" +
      "  }\n" +
      "};\n" +
      "for (const unit of " + JSON.stringify(ALLOWLIST_FILLER_UNITS) + ")\n" +
      "  family(\"\", unit, \"\", " + JSON.stringify(ALLOWLIST_PROBE_LENGTHS) + ");\n" +
      "for (const unit of " + JSON.stringify(ALLOWLIST_PUNCT_UNITS.concat(ALLOWLIST_CHAR_UNITS)) + ")\n" +
      "  family(\"\", unit, \"\", " + JSON.stringify(ALLOWLIST_SPARSE_LENGTHS) + ");\n" +
      "for (const [pre, post] of " + JSON.stringify(ALLOWLIST_WRAPPERS) + ")\n" +
      "  for (const unit of " + JSON.stringify(ALLOWLIST_WRAPPED_UNITS) + ")\n" +
      "    family(pre, unit, post, " + JSON.stringify(ALLOWLIST_WRAPPED_LENGTHS) + ");\n" +
      "for (const [pre, post] of " + JSON.stringify(ALLOWLIST_EDGE_WRAPPERS) + ") {\n" +
      "  family(pre, \"aA0\", post, " + JSON.stringify(ALLOWLIST_EDGE_LENGTHS) + ");\n" +
      "  for (const unit of " + JSON.stringify(ALLOWLIST_WRAPPED_UNITS.slice(1)) + ")\n" +
      "    family(pre, unit, post, " + JSON.stringify(ALLOWLIST_EDGE_SPARSE_LENGTHS) + ");\n" +
      "}\n" +
      // Each template is tried with every body at one credential length and both indentations, and
      // the bare body at every sample length, which is a few hundred short lines per entry.
      "const SAMPLES = [];\n" +
      "for (const body of " + JSON.stringify(ALLOWLIST_SAMPLE_BODIES) + ") {\n" +
      "  for (const t of " + JSON.stringify(ALLOWLIST_SAMPLE_TEMPLATES) + ") {\n" +
      "    SAMPLES.push(t.replace(\"T\", body.slice(0, 36)));\n" +
      "    if (t.indexOf(\" \") > 0) SAMPLES.push(\"    \" + t.replace(\"T\", body.slice(0, 36)));\n" +
      "  }\n" +
      "  for (const n of " + JSON.stringify(ALLOWLIST_SAMPLE_LENGTHS) + ") SAMPLES.push(body.slice(0, n), \"x_\" + body.slice(0, n), \"x_\" + body.slice(0, n) + \"\\\"\");\n" +
      "}\n" +
      "SAMPLES.push(..." + JSON.stringify(ALLOWLIST_SAMPLE_EXTRA) + ");\n" +
      "const BASE_UNITS = " + JSON.stringify(ALLOWLIST_FILLER_UNITS) + ";\n" +
      "const EXTRA_UNITS = " + JSON.stringify(ALLOWLIST_PUNCT_UNITS.concat(ALLOWLIST_CHAR_UNITS)) + ";\n" +
      "const EXTRA_WRAPPERS = " + JSON.stringify(ALLOWLIST_WRAPPERS.concat(ALLOWLIST_EDGE_WRAPPERS)) + ";\n" +
      "const LONG_FILLERS = FILLERS.filter((f) => f.length >= SUPPRESSING);\n" +
      "let HEAD = 0, TAIL = 0;\n" +
      "for (const key of FAMILIES.keys()) {\n" +
      "  const [pre, , post] = JSON.parse(key);\n" +
      "  HEAD = Math.max(HEAD, pre.length); TAIL = Math.max(TAIL, post.length);\n" +
      "}\n" +
      "const LONGEST = [], MEMBERS = [];\n" +
      "for (const members of FAMILIES.values()) {\n" +
      "  if (!members.size) continue;\n" +
      "  const sorted = [...members.keys()].sort((a, b) => a - b);\n" +
      "  LONGEST.push(members.get(sorted[sorted.length - 1]));\n" +
      "  for (const length of sorted) MEMBERS.push(members.get(length));\n" +
      "}\n" +
      "function probe(source, flags, extra, lookaround) {\n" +
      "  const re = new RegExp(source, flags);\n" +
      "  for (const line of SAMPLES) if (re.test(line)) return true;\n" +
      // A lookaround reads past the match, which the family argument above does not cover.
      "  if (lookaround) {\n" +
      "    for (const filler of LONG_FILLERS) if (re.test(filler)) return true;\n" +
      "  } else {\n" +
      "    for (const filler of LONGEST) if (re.test(filler)) return true;\n" +
      "    const whole = new RegExp(\"^[\\\\s\\\\S]{0,\" + HEAD + \"}(?:\" + source + \")[\\\\s\\\\S]{0,\" + TAIL + \"}$\", flags);\n" +
      "    for (const filler of MEMBERS) if (whole.test(filler)) return true;\n" +
      "  }\n" +
      // Exact lengths here: these are the lengths an entry spells or combines to, and a
      // three-character unit rounded up to a multiple of three never met an exact bound that is
      // not one — `'[^']{700}[^']{700}'` saw 1401 characters between the quotes, never 1400.
      "  const exact = (unit, length) => fill(unit, length).slice(0, length);\n" +
      "  for (const length of extra) {\n" +
      "    for (const unit of BASE_UNITS) if (re.test(fill(unit, length)) || re.test(exact(unit, length))) return true;\n" +
      // The wrappers at every length the entry spells: skipped above 4096 with the units, a wrapped
      // exact length (`^"[^"]{5000}"$`) was accepted and exempted a 5,002-character token line.
      // Reported by review. The per-character units, the costly part, still stop there.
      "    for (const [pre, post] of EXTRA_WRAPPERS) if (re.test(pre + exact(\"aA0\", length) + post)) return true;\n" +
      "    if (length > 4096) continue;\n" +
      "    for (const unit of EXTRA_UNITS) if (re.test(exact(unit, length))) return true;\n" +
      "  }\n" +
      "  return false;\n" +
      "}",
      allowlistProbeContext
    );
    allowlistProbeCall = new vm.Script("probe(__source, __flags, __extra, __lookaround)");
    allowlistLegacyCall = new vm.Script("(() => { const re = new RegExp(__source, __flags); return re.test(\"\") || re.test(\"x\"); })()");
    vm.runInContext(ALLOWLIST_LINE_PROBE_SOURCE, allowlistProbeContext);
    allowlistLineProbeCall = new vm.Script("probeAt(__source, __flags, __length)");
  }
}
function isOverBroadEntry(re, pool = allowlistFilePool) {
  ensureAllowlistProbeContext();
  allowlistProbeContext.__source = re.source;
  allowlistProbeContext.__flags = re.flags.replace(/[gy]/g, "");
  // Any `(?=`, `(?!`, `(?<` — a named group included, which is harmless to probe the slow way.
  allowlistProbeContext.__lookaround = /\(\?[=!<]/.test(re.source);
  // Main's test, kept as it was: an entry matching the empty string or a one-character line matches
  // every line. It ran on the main thread before these timed probes, so `^(x*){100000}y$` returned
  // at once for the empty line and hung on "x": the hook ran past its timeout, which fails open.
  // Reported by review. It runs under the same timeout now, and inside the budget pool, capped at
  // what the pool has left: bounded per entry alone, 150 such entries still took 16 s in --scan and
  // 250 in a Write of the allowlist ran past the hook's timeout. Reported by review.
  if (allowlistPoolDone(pool)) return "budget";
  const legacyStarted = Date.now();
  try {
    const timeout = Math.max(1, Math.min(ALLOWLIST_PROBE_BUDGET_MS, pool.limit - pool.spent, hookRegexTimeLeft()));
    if (allowlistLegacyCall.runInContext(allowlistProbeContext, { timeout }) === true) return true;
  } catch (e) {
    if (pool.spent + (Date.now() - legacyStarted) >= pool.limit) return "budget";
    pool.slow++;
    return "slow";
  } finally {
    pool.spent += Date.now() - legacyStarted;
  }
  if (allowlistPoolDone(pool)) return "budget";
  // Working out the lengths to probe is part of validating the entry, so its time is charged to the
  // same pool as the probe: it used to run uncounted, and 400 entries of many quantifiers spent
  // 5.4 s here while the pool stayed empty. Reported by review.
  const measured = Date.now();
  let extra;
  try { extra = allowlistEntryLengths(re.source); } finally { pool.spent += Date.now() - measured; }
  if (typeof extra === "string") return extra;
  if (allowlistPoolDone(pool)) return "budget";
  // Runs of non-ASCII characters too: the probes are ASCII, so `[α-ω]{20,}` was accepted and exempted a
  // credential line that also held twenty Greek letters. The characters the entry names (escapes
  // decoded) and a fixed sample from other scripts are probed as runs at the sparse lengths and the
  // entry's own. Reported by review.
  const runs = nonAsciiRunMatches(re, ALLOWLIST_SPARSE_LENGTHS.concat(Array.isArray(extra)
    ? extra.filter((n) => n >= ALLOWLIST_SUPPRESSING_LEN && n <= 4096) : []), pool);
  if (runs !== false) return runs;
  allowlistProbeContext.__extra = extra;
  // Capped at what the pool has left, as the test above is: an uncapped probe ran its whole budget
  // past the pool's end. Stopped by that cap, the entry is unvalidated, not too slow.
  const timeout = Math.max(1, Math.min(ALLOWLIST_PROBE_BUDGET_MS, pool.limit - pool.spent, hookRegexTimeLeft()));
  try {
    const started = Date.now();
    try {
      return allowlistProbeCall.runInContext(allowlistProbeContext, { timeout }) === true;
    } finally {
      pool.spent += Date.now() - started;
    }
  } catch (e) {
    // Timed out or threw: cannot be shown to describe a line, so it exempts nothing.
    if (timeout < ALLOWLIST_PROBE_BUDGET_MS && pool.spent >= pool.limit) return "budget";
    pool.slow++;
    return "slow";
  }
}
const NON_ASCII_SAMPLE_UNITS = ["\u00e9", "\u00df", "\u03b1", "\u0416", "\u4e2d", "\u3042", "\u{1F600}"];
let nonAsciiContext = null, nonAsciiScript = null;
// true when the entry matches a run of one non-ASCII character at one of the lengths, "budget"/"slow"
// when that cannot be decided in time, false otherwise.
function nonAsciiRunMatches(re, lengths, pool) {
  const units = new Set(NON_ASCII_SAMPLE_UNITS);
  for (const ch of re.source) if (ch.codePointAt(0) > 0x7f) units.add(ch);
  re.source.replace(/\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})/g, (m, a, b, c) => {
    const cp = parseInt(a || b || c, 16);
    if (cp > 0x7f && cp <= 0x10ffff) units.add(String.fromCodePoint(cp));
    return m;
  });
  if (!nonAsciiContext) {
    nonAsciiContext = vm.createContext({});
    nonAsciiScript = new vm.Script("(() => { const re = new RegExp(__source, __flags); "
      + "for (const u of __units) for (const n of __lengths) if (re.test(u.repeat(n))) return true; return false; })()");
  }
  Object.assign(nonAsciiContext, { __source: re.source, __flags: re.flags.replace(/[gy]/g, ""), __units: [...units], __lengths: [...new Set(lengths)] });
  const timeout = Math.max(1, Math.min(ALLOWLIST_PROBE_BUDGET_MS, pool.limit - pool.spent, hookRegexTimeLeft()));
  const started = Date.now();
  try {
    return nonAsciiScript.runInContext(nonAsciiContext, { timeout }) === true;
  } catch (e) {
    if (timeout < ALLOWLIST_PROBE_BUDGET_MS && pool.spent + (Date.now() - started) >= pool.limit) return "budget";
    pool.slow++;
    return "slow";
  } finally {
    pool.spent += Date.now() - started;
  }
}
// Whether an allowlist entry can match a long run of mixed letters and digits while the only words it
// requires are a credential's name and code syntax: such an entry exempts every value under that
// name, not a line its author looked at. `token.{20,}`, `NPM_TOKEN.{80,}`, `let token = "[^"]{20,}`
// and `private let token = "[^"]+` each exempted real tokens, and the credential-shaped sample lines
// could not keep up: any finite list of keys, syntaxes and lengths is sidestepped by one more.
// Reported by review. This reads the entry itself, so it holds for any length and key spelling.
//
// Words are judged by their parts (`NPM_TOKEN` is npm + token, `apiKey` is api + key), so `key` names
// `apiKey` but not `keyboard`, and `test` names `test_` but not `LATEST`. A part that names the line
// (test, example, fixture, a page cursor, a version, a hash) is context and keeps the entry, as does a
// word the rule does not know, a class that cannot hold a token (digits only, letters only), an entry
// with no credential word at all, which the probes judge instead, and a template reference. A run
// counts only after the credential word, where the value sits. Words in an alternation, an
// optional group or a lookaround are not required, so they are not context.
const CREDENTIAL_PARTS = new Set(["token", "tokens", "secret", "secrets", "key", "keys", "apikey", "pass", "passwd",
  "password", "passwords", "passphrase", "pwd", "auth", "bearer", "jwt", "cred", "creds", "credential", "credentials",
  "api", "session", "cookie", "signature", "authorization", "authorize", "sig", "pat", "dsn", "connection", "conn", "private"]);
// A part that marks a fixture, anywhere in the word.
const CONTEXT_PARTS = new Set(["test", "tests", "example", "examples", "dummy", "fake", "sample", "samples", "mock",
  "placeholder", "fixture", "fixtures", "demo", "stub", "author", "infoplist"]);
// A part that makes the key a non-secret only right before `token`, `key` or `signature`
// (`recaptcha_site_key`, `cacheKey`, `idempotency_key`, `content_signature`), not elsewhere
// (`SITE_PASSWORD`). Qualifiers that also name real secrets (storage, primary, redis, search,
// routing, map) are not here: `AZURE_STORAGE_KEY` and `PAGERDUTY_ROUTING_KEY` are secrets. Found
// while checking the fix.
const LEADING_CONTEXT_PARTS = new Set(["site", "anon", "cache", "partition", "translation", "idempotency", "etag",
  "object", "sort", "foreign", "row", "lookup", "index", "locale", "i18n", "query", "content", "build", "evaluated"]);
// The same, before `token` only: a page cursor or a device's push token (`next_page_token`,
// `apns_token`, `device_token`), where `DEVICE_KEY` is a secret; not `registration`, since a
// runner's `REGISTRATION_TOKEN` is a secret too.
const LEADING_TOKEN_CONTEXT_PARTS = new Set(["page", "next", "cursor", "continuation", "sync", "push", "apns", "fcm",
  "device"]);
// A part that makes the word a non-secret only as its last part (`PASSWORD_HASH`, `cookie_name`,
// `apiVersion`), not before a credential (`HASH_KEY`). Found while checking the fix.
const TRAILING_CONTEXT_PARTS = new Set(["hash", "name", "version", "id", "ids", "uuid", "guid"]);
const SYNTAX_WORDS = new Set(["let", "var", "val", "const", "static", "export", "set", "get", "string", "str", "final",
  "readonly", "def", "self", "this", "local", "my", "our", "env", "new", "private", "public", "internal", "fileprivate",
  "protected", "the", "and", "config", "configuration", "settings", "process", "headers", "header", "os", "environ",
  "getenv", "curl", "case", "window", "global", "request", "req", "options", "opts", "params", "props", "data", "app",
  "system", "getproperty", "arg", "lazy", "override", "module", "exports", "object", "storage"]);
const BROAD_RUN_LENGTH = 16;
const credentialWordParts = (w) => w.replace(/([a-z0-9])([A-Z])/g, "$1 $2")
  .split(/[\s_-]+/).filter(Boolean).map((p) => p.toLowerCase());
const mixedAtoms = new Map();
// "credential", "context" or "neutral" (syntax, a one-character name) for one required word.
const judgeCredentialWord = (w) => {
  if (SYNTAX_WORDS.has(w.toLowerCase())) return "neutral";
  const parts = credentialWordParts(w);
  // Syntax joined by dots (`os.environ`, `app.config`, `System.getenv`) is still syntax. Found while
  // checking the fix: joining dotted names made `app.config['SECRET_KEY'] = '.{20,}'` pass.
  if (!parts.length || parts.every((p) => p.length <= 1 || SYNTAX_WORDS.has(p))) return "neutral";
  if (parts.some((p) => CONTEXT_PARTS.has(p))) return "context";
  // An identifier (`api_request_id`, `credentialId`), except a session's and an access key's, which
  // detectors report as credentials (`session_id`, `aws_access_key_id`).
  const last = parts[parts.length - 1];
  const secretId = /^ids?$/.test(last) && (parts[parts.length - 2] === "session"
    || (parts[parts.length - 2] === "key" && parts[parts.length - 3] === "access"));
  if (TRAILING_CONTEXT_PARTS.has(last) && !secretId) return "context";
  for (let k = 0; k + 1 < parts.length; k++) {
    if (LEADING_CONTEXT_PARTS.has(parts[k]) && /^(?:token|tokens|key|keys|signature)$/.test(parts[k + 1])) return "context";
    if (LEADING_TOKEN_CONTEXT_PARTS.has(parts[k]) && /^tokens?$/.test(parts[k + 1])) return "context";
  }
  // A public or publishable key, however it is prefixed (`NEXT_PUBLIC_API_KEY`), is published by
  // design; `PUBLIC_API_SECRET` is not.
  if (/^(?:token|tokens|key|keys)$/.test(last) && parts.slice(0, -1).some((q) => q === "public" || q === "publishable")) return "context";
  return parts.some((p) => CREDENTIAL_PARTS.has(p)) ? "credential" : "context";
};
const isCredentialWord = (w) => judgeCredentialWord(w) === "credential";
function namesOnlyACredentialKey(source) {
  let i = 0;
  const n = source.length;
  // Whether one character-matching atom admits upper case, lower case and digits alike; cached per
  // atom, since a large allowlist repeats them.
  const mixed = (atom) => {
    if (mixedAtoms.has(atom)) return mixedAtoms.get(atom);
    let answer = true;
    for (const flags of ["u", ""]) {
      // Numerals with letters of either case: hex (`[a-f0-9]`) and upper-case keys (`[A-Z0-9]`) are
      // real providers' alphabets, so `DD_API_KEY=[a-f0-9]{32}` exempted every Datadog key.
      // Found while checking the fix. Numerals alone or letters alone are not a token's alphabet.
      try {
        const re = new RegExp("^(?:" + atom + ")$", flags);
        answer = re.test("7") && ["a", "f", "A", "F", "q", "Q", "z", "Z"].some((c) => re.test(c));
        break;
      } catch (e) { /* next */ }
    }
    if (mixedAtoms.size < 4096) mixedAtoms.set(atom, answer);
    return answer;
  };
  // The quantifier at `at`, as { min, max, len }; an open bound is Infinity, and none is { 1, 1, 0 }.
  const quantifier = (at) => {
    const c = source[at];
    let min = 1, max = 1, len = 0;
    if (c === "*") { min = 0; max = Infinity; len = 1; }
    else if (c === "+") { min = 1; max = Infinity; len = 1; }
    else if (c === "?") { min = 0; max = 1; len = 1; }
    else if (c === "{") {
      const re = /\{(\d+)(,(\d*))?\}/y;
      re.lastIndex = at;
      const m = re.exec(source);
      if (m) { min = +m[1]; max = m[2] ? (m[3] === "" ? Infinity : +m[3]) : +m[1]; len = m[0].length; }
    }
    if (len && (source[at + len] === "?" || source[at + len] === "+")) len++;
    return { min, max, len };
  };
  // A sequence up to `)` or `|` at this level, as its alternatives: { words, broad, run }. `run` is the
  // longest a run of mixed atoms can be, by the atoms' upper bounds; an optional atom that is not
  // mixed does not end one, since it may be absent.
  const sequence = () => {
    const alternatives = [];
    // `broad` only for a run after a credential word, where a value sits: in `\w+Key = "[A-Za-z]+"`
    // the run is the key's own name. Found while checking the fix.
    let words = [], word = "", run = 0, longest = 0, broad = false, credentialSeen = false;
    const endWord = () => { if (word) { words.push(word); if (isCredentialWord(word)) { credentialSeen = true; run = 0; } } word = ""; };
    // A credential word glued to a class that holds no separator is a value prefix (Mailgun
    // `key-[0-9a-f]{32}`, Airtable `pat[A-Za-z0-9]{14}`), which names the line. `token.{20,}` is not:
    // `.` holds the separator that follows a key. Found while checking the fix.
    const prefixWord = (atom) => {
      if (!word || !isCredentialWord(word)) return false;
      let holdsSeparator = true;
      try { const re = new RegExp("^(?:" + atom + ")$"); holdsSeparator = [" ", "=", ":", "\"", "'"].some((c) => re.test(c)); } catch (e) { /* keep */ }
      if (holdsSeparator) return false;
      words.push("fixture-prefix");
      word = "";
      return true;
    };
    const close = () => { endWord(); alternatives.push({ words, broad, run: longest, credential: credentialSeen }); };
    const add = (isMixed, q) => {
      if (isMixed) { run += q.max; longest = Math.max(longest, run); if (run >= BROAD_RUN_LENGTH && credentialSeen) broad = true; }
      else if (q.min > 0) run = 0;
    };
    while (i < n) {
      const c = source[i];
      if (c === ")") break;
      if (c === "|") { close(); words = []; word = ""; run = 0; longest = 0; broad = false; credentialSeen = false; i++; continue; }
      if (c === "^" || c === "$") { endWord(); i++; continue; }
      if (c === "(") {
        // A name continues across a group between its fragments: `SLACK_(?:BOT|APP)_TOKEN`.
        const fragment = /[_-]$/.test(word) ? word : "";
        if (!fragment) endWord(); else word = "";
        let look = false;
        i++;
        if (source[i] === "?") {
          if (source[i + 1] === ":") i += 2;
          else if (source[i + 1] === "=" || source[i + 1] === "!") { look = true; i += 2; }
          else if (source[i + 1] === "<" && (source[i + 2] === "=" || source[i + 2] === "!")) { look = true; i += 3; }
          else if (source[i + 1] === "<") { const e = source.indexOf(">", i); i = e < 0 ? n : e + 1; }
          else i++;
        }
        const inner = sequence();
        if (source[i] === ")") i++;
        const q = quantifier(i);
        i += q.len;
        if (look) continue;          // matches no text of its own
        if (inner.some((a) => a.broad)) broad = true;
        const innerRun = inner.reduce((m, a) => Math.max(m, a.run), 0);
        if (innerRun > 0) add(true, { min: q.min, max: innerRun * q.max });
        else if (q.min > 0) run = 0;
        // Its words are required only with one alternative that is not optional; an alternation
        // whose every branch is a credential name (`(?:NPM_TOKEN|NPM_AUTH_TOKEN)`) counts as one.
        if (inner.length === 1 && q.min >= 1) {
          words.push(...inner[0].words);
          if (inner[0].credential) { credentialSeen = true; if (!inner[0].broad) run = 0; }
        } else if (q.min >= 1 && inner.some((a) => a.words.length && a.words.some(isCredentialWord)
          && a.words.every((w) => judgeCredentialWord(w) !== "context"))) {
          // Any branch that is a credential's name makes the alternation one: the entry matches
          // through that branch (`(?:STRIPE_SECRET_KEY|STRIPE_PUBLISHABLE_KEY)`).
          words.push("credential-alternation");
          credentialSeen = true;
          run = 0;
        }
        if (fragment) word = fragment + "x_";
        continue;
      }
      let atom = null, literal = null;
      if (c === "\\") {
        const e = source[i + 1];
        if (e === undefined) { i++; continue; }
        if (/[dDwWsSvhHpPuxc0-9kbB]/.test(e)) {
          let len = 2;
          // A missing close consumes the rest, so a line of many unclosed `\p{` stays linear.
          const upTo = (ch) => { const e2 = source.indexOf(ch, i); return e2 < 0 ? n - i : e2 - i + 1; };
          if ((e === "p" || e === "P") && source[i + 2] === "{") len = upTo("}");
          else if (e === "x") len = 4;
          else if (e === "u") len = source[i + 2] === "{" ? upTo("}") : 6;
          else if (e === "c") len = 3;
          else if (e === "k" && source[i + 2] === "<") len = upTo(">");
          len = Math.max(2, len);
          atom = source.slice(i, i + len);
          i += len;
          if (/^\\[bB]$/.test(atom)) { endWord(); continue; }
        } else { literal = /[tnrfv]/.test(e) ? " " : e; i += 2; }
      } else if (c === "[") {
        let j = i + 1;
        if (source[j] === "^") j++;
        if (source[j] === "]") j++;
        while (j < n && source[j] !== "]") j += source[j] === "\\" ? 2 : 1;
        atom = source.slice(i, j + 1);
        i = j + 1;
      } else if (c === "." && word && source[i + 1] !== undefined && /[A-Za-z0-9_]/.test(source[i + 1])) {
        // An unescaped dot between name parts (`spring.datasource.password`) joins them, as `\.` does.
        word += "_"; i++; continue;
      } else if (c === ".") { atom = "[\\s\\S]"; i++; }
      else { literal = c; i++; }
      const q = quantifier(i);
      i += q.len;
      if (literal !== null) {
        // An optional or repeated literal is not a required word character. A dot inside a name
        // joins it (`spring.datasource.password`, `NPM\.TOKEN`). Found while checking the fix.
        if (/[A-Za-z0-9_-]/.test(literal) && q.len === 0) word += literal;
        else if (literal === "." && q.len === 0 && word) word += "_";
        else endWord();
        add(false, q);
        continue;
      }
      if (!prefixWord(atom)) endWord();
      add(mixed(atom), q);
    }
    close();
    return alternatives;
  };
  let top;
  try { top = sequence(); } catch (e) { return false; }
  // A template reference (`{{ .Values.x }}`, `${VAR}`, `%{x}`) names a variable, not a value.
  if (/\\\{\\\{|\\\$\\\{|%\\\{|\$\{|\{\{/.test(source)) return false;
  return top.some((a) => {
    if (!a.broad) return false;
    let credential = false;
    for (const w of a.words) {
      // plist's `<key>` element holds a key's name rather than a value.
      if (w.toLowerCase() === "key" && /<\/?key>/i.test(source)) continue;
      if (w === "credential-alternation") { credential = true; continue; }
      if (w === "fixture-prefix") return false;
      const verdict = judgeCredentialWord(w);
      if (verdict === "context") return false;           // a word that names the line, or one the rule does not know
      if (verdict === "credential") credential = true;
    }
    return credential;
  });
}
// Split allowlist text into usable entries and rejected ones. Separate from loadAllowlist so the
// hook can judge text a tool call is PROPOSING, without reading or caching what is on disk, and so
// the "would be rejected" note a write reports cannot drift from what is dropped when the file is
// actually read.
// An entry with matches that are all longer than ALLOWLIST_LONG_LINE (a run of lengths starting past
// it) must name its line with literal text it consumes.
// The long-line probes surround a run with one or two characters of every kind, but a context of a
// few particular characters is not enumerable: `(?<=zq)[A-Za-z0-9]{5000,}` and `[B-Z][c-z]{5000,}`
// were accepted and exempted a long line holding a provider token. Reported by review. Literals in
// a lookaround, a class, an optional part or one branch of an alternation do not count, since the
// match does not have to consume them; a real long fixture entry names its field
// (`^fixture_blob_7_[A-Za-z0-9+/]{8000,}`).
const ALLOWLIST_LONG_CONTEXT = 8;
function longRunWithoutContext(source) {
  const expanded = expandBackreferences(source, true);
  const runs = expanded === null ? null : matchLengthRuns(expanded);
  if (!runs || !runs.length) return false;
  // Only where a match must be long: `^token[0-9]+$` can reach any length but names a short line,
  // while every match of `[B-Z][c-z]{5000,}` is longer than the long-line threshold. A positive
  // lookaround's body counts toward the shortest line: after the text before a lookahead, and
  // beside what the match consumes for a lookbehind (`(?<=zq)[A-Za-z0-9]{4096,}` needs 4098), and
  // never less than the body itself, which a lookbehind inside a lookahead sets on its own
  // (`[B-Z](?=[c-z]{2000}(?<=[A-Za-z]{5000}))`). Found while checking the fix.
  const shortest = runs[0][0];
  let line = shortest, bodies = 0;
  for (const look of runs.positives || []) {
    line = Math.max(line, look.body, look.behind ? shortest - look.before + look.body : look.before + look.body);
    bodies += look.body;
  }
  // Lookarounds that each stay short can reach left and right of the match and add up
  // (`(?<=[c-z]{2100})[B-Z](?=[c-z]{2100})` needs 4201), so their bodies are also added to the
  // entry's own length. That over-counts overlapping ones, which only asks for literals more often.
  // Found while checking the fix.
  line = Math.max(line, Math.min(shortest + bodies, ALLOWLIST_MAX_LINE + 1));
  // A lookaround can also make the line long through negation or by ruling a branch out, which no
  // shortest-length reading follows (`[B-Z](?!(?![c-z]{5000}))`, `[B-Z](?=0|[c-z]{5000})(?!0)`,
  // `[B-Z](?!0)(?:0|[c-z]{4000})(?=[c-z]{1000})`). So an entry whose lookarounds can reach past the
  // threshold, together with what it consumes, needs the literals too. Found while checking the fix.
  // Every run counts at its longest, unbounded ones included: reading only bounded runs was spelled
  // around each time it was narrowed (an optional part ruled out by a lookaround,
  // `[B-Z](?:[c-z]{5000})?(?<=[c-z])[^]*`; a negated body padded unbounded, `(?![^]{0,4096}$0*)`).
  // So any lookaround beside a possible long match needs the literals, and a short entry with a
  // lookaround and a `+` (`(?<=sha256-)[A-Za-z0-9+/]+=`) must name its line with 8 of them. A
  // negated body ending in `$` rules out one more character than it spans, hence the +1. Found while
  // checking the fix.
  const CAPPED = ALLOWLIST_MAX_LINE + 1;
  const looks = runs.reaches || [];
  const longest = runs[runs.length - 1][1];
  const lookReach = looks.reduce((sum, body) => Math.min(sum + body[body.length - 1][1] + 1, CAPPED), 0);
  const lookLong = looks.length > 0 && Math.min(longest + lookReach, CAPPED) > ALLOWLIST_LONG_LINE;
  // Different branches or a backreference can hide one exact length inside another branch's run,
  // where no probe lands (`^(?:(.{611})|[\x00]{3}.{1209,1229})\1$` exempted a 1222-character token
  // line). Such an entry must name its line too. A single branch's own run holds every length it
  // spans alike, so `\b(?:ABC|XYZ)-\d+\b`, with nothing hidden above the dense range, is unaffected.
  // Reported by review.
  const branchy = /(?:^|[^\\])\|/.test(source) || /\\[1-9]|\\k</.test(source);
  // The optional reading of a reference (a group that did not take part matches empty) is the one
  // where branches overlap, so it is read too.
  let hiddenLong = branchy && runs.hidden === true;
  if (branchy && !hiddenLong && expanded !== source) {
    const optional = expandBackreferences(source);
    const optionalRuns = optional === null ? null : matchLengthRuns(optional);
    hiddenLong = !optionalRuns || optionalRuns.hidden === true;
  }
  if (!runs.some(([lo]) => lo > ALLOWLIST_LONG_LINE) && line <= ALLOWLIST_LONG_LINE && !lookLong && !hiddenLong) return false;
  const literals = requiredLiteralCount(source);
  if (literals !== null && literals >= ALLOWLIST_LONG_CONTEXT) return false;
  // Named for the trigger, so an author of a short entry is not told it only matches long lines.
  const long = runs.some(([lo]) => lo > ALLOWLIST_LONG_LINE) || line > ALLOWLIST_LONG_LINE;
  return long ? "context" : lookLong ? "lookcontext" : "branchcontext";
}
// The fewest literal characters any match of the pattern consumes, or null when it cannot be read.
function requiredLiteralCount(source) {
  const CAP = 1 << 20;
  let i = 0, depth = 0;
  const n = source.length;
  const QUANT_RE = /\{(\d+)(?:,\d*)?\}/y;
  // Only fixed literal text counts: not inside an alternation of two or more branches, a repeat, an
  // optional part, a lookaround or a class. Counting a branch or a repeat was spelled around each time
  // it was narrowed (`(?:c|d){5000,}`, `(?:cd|dc){2600,}`, `(?:c{2}|d{2}){2600,}` — each a class
  // written out). Found while checking the fix.
  // Unless every branch names its line on its own (`^(?:fixture_blob=[a-z]{5000}|fixture_blob=[0-9]{5000})$`):
  // then the alternation counts its smallest branch.
  const alternation = () => {
    let best = Infinity, branches = 0;
    for (;;) {
      best = Math.min(best, sequence());
      branches++;
      if (source[i] !== "|") return branches === 1 || best >= ALLOWLIST_LONG_CONTEXT ? best : 0;
      i++;
    }
  };
  const sequence = () => {
    let total = 0;
    while (i < n && source[i] !== "|" && source[i] !== ")") {
      const atom = term();
      const low = quantifierLow();
      total = Math.min(CAP, total + (low === null ? atom : 0));
    }
    return total;
  };
  const term = () => {
    const c = source[i];
    if (c === "^" || c === "$" || c === ".") { i++; return 0; }
    if (c === "\\") {
      const next = source[i + 1];
      if (next === undefined) throw new Error("escape");
      if (/[bBdDwWsS]/.test(next)) { i += 2; return 0; }
      if (next === "p" || next === "P") { i += 2; if (source[i] === "{") { const e = source.indexOf("}", i); i = e < 0 ? n : e + 1; } return 0; }
      if (next === "k") { const e = source.indexOf(">", i); i = e < 0 ? i + 2 : e + 1; return 0; }
      if (next >= "1" && next <= "9") { i += 2; while (source[i] >= "0" && source[i] <= "9") i++; return 0; }
      if (next === "x") { i += /^[0-9A-Fa-f]{2}$/.test(source.slice(i + 2, i + 4)) ? 4 : 2; return 1; }
      if (next === "u") { i += /^[0-9A-Fa-f]{4}$/.test(source.slice(i + 2, i + 6)) ? 6 : 2; return 1; }
      if (next === "c") { i += /^[A-Za-z]$/.test(source[i + 2] || "") ? 3 : 1; return 1; }
      // An octal escape is one character: `\072` counted 3 and let `\072\043\072` pass for 9.
      // Found while checking the fix.
      if (next === "0") { i += 1 + /^0[0-7]{0,2}/.exec(source.slice(i + 1, i + 4))[0].length; return 1; }
      i += 2;
      return 1;
    }
    if (c === "[") {
      let j = i + 1;
      if (source[j] === "^") j++;
      for (; j < n && source[j] !== "]"; j++) if (source[j] === "\\") j++;
      i = j + 1;
      return 0;
    }
    if (c === "(") {
      if (++depth > 400) throw new Error("depth");
      let zero = false;
      if (source[i + 1] === "?") {
        const m = /^\(\?(?::|=|!|<=|<!|<(?![=!])[^>]+>|[ims]*-?[ims]*:)/.exec(source.slice(i, i + 260));
        if (!m) throw new Error("group");
        zero = /^\(\?(?:=|!|<=|<!)$/.test(m[0]);
        i += m[0].length;
      } else {
        i++;
      }
      const inner = alternation();
      if (source[i] !== ")") throw new Error("paren");
      i++;
      depth--;
      return zero ? 0 : inner;
    }
    i++;
    return 1;
  };
  const quantifierLow = () => {
    const c = source[i];
    let low = null;
    if (c === "*" || c === "?") { low = 0; i++; }
    else if (c === "+") { low = 1; i++; }
    else if (c === "{") {
      QUANT_RE.lastIndex = i;
      const m = QUANT_RE.exec(source);
      if (!m) return null;
      low = Number(m[1]);
      i += m[0].length;
    } else {
      return null;
    }
    if (source[i] === "?") i++;
    return low;
  };
  try {
    const count = alternation();
    return i === n ? count : null;
  } catch (e) {
    return null;
  }
}
// An entry with more regex operators than this is rejected unread. Working out an entry's lengths
// is quadratic in its alternatives, and runs on the main thread: `b|` repeated 200,000 times held the
// hook for 18 s, and one line of 450,000 `|` for 115 s — past its timeout, which fails open, so every
// later token went through — once each entry's probe had a second to compile it. Reported by review.
// Operators, not characters: a literal fixture line of 21,000 characters with a quote backreference
// is an ordinary entry main accepted, and literal text costs the analysis next to nothing. 4096
// alternatives are worked out in about 30 ms. An escaped operator (`\{`, `\|`) is a literal and is not
// counted: a minified JSON fixture line escapes hundreds of them.
const ALLOWLIST_MAX_OPERATORS = 4096;
// The operators of every allowlist one hook run reads are capped too: each accepted entry is compiled
// and kept, and on Node 16 and 18 a file of 250 entries of 2,728 operators each (`zq1[a-z]?…`, 1 MiB)
// ran the regex compiler out of memory — a crash, which fails open. Reported by review. Counted per
// process, not per file: four repositories' allowlists under a per-file cap crashed the same way in
// one `git -C a commit && git -C b commit …`. Found while checking the fix. Node 16 and 18 crash from
// about 450,000; the proposed text gets a smaller share. Entries past it are not validated.
const ALLOWLIST_MAX_FILE_OPERATORS = 200000;
const ALLOWLIST_MAX_PROPOSED_OPERATORS = 50000;
allowlistFilePool.operatorLimit = ALLOWLIST_MAX_FILE_OPERATORS;
allowlistProposedPool.operatorLimit = ALLOWLIST_MAX_PROPOSED_OPERATORS;
const REGEX_OPERATOR_RE = /[|()[\]{}?*+]/g;
function parseAllowlistText(raw, pool = allowlistFilePool) {
  const entries = [], rejected = [];
  const lines = String(raw).split("\n");
  for (let n = 0; n < lines.length; n++) {
    const t = lines[n].trim();
    if (!t || t.startsWith("#")) continue;
    // Before it is compiled or analysed (see ALLOWLIST_MAX_OPERATORS, ALLOWLIST_MAX_FILE_OPERATORS).
    const operators = (t.replace(/\\[\s\S]/g, "").match(REGEX_OPERATOR_RE) || []).length;
    if (operators > ALLOWLIST_MAX_OPERATORS) { rejected.push({ line: n + 1, text: t, reason: "operators" }); continue; }
    if (pool.operators + operators > pool.operatorLimit) { rejected.push({ line: n + 1, text: t, reason: "fileoperators" }); continue; }
    pool.operators += operators;
    try {
      const re = new RegExp(t);
      // Main's test (an entry matching the empty string or a one-character line matches every line)
      // runs first inside isOverBroadEntry, under its timeout. The filler probe has no "x" and no
      // empty line, so `^x$|[B-Z]{16,}` and `[C-Z]{16,}|^$`, both rejected by main, passed it and took
      // effect. Reported by review. Whatever main rejected stays rejected.
      const probed = isOverBroadEntry(re, pool);
      // An entry every probe accepts is also read for naming nothing but a credential's name (see
      // namesOnlyACredentialKey); a rejection keeps the probe's own reason.
      let verdict = probed === false && namesOnlyACredentialKey(t) ? true : probed;
      if (verdict === false) verdict = longRunWithoutContext(t);
      if (verdict) { rejected.push({ line: n + 1, text: t, reason: verdict === true ? "broad" : verdict }); continue; }
      entries.push(re);
    } catch (e) { /* skip bad regex */ }
  }
  return { entries, rejected };
}
// A rejected entry as it may be shown in a message. An entry is arbitrary text, and one written as
// `<token>|.*` is both over-broad and a credential: `--scan` masked the token in its own finding and
// then printed it whole on the rejection line, i.e. into CI logs, and the hook's ask reasons did the
// same. Reported by review. The entry is masked like every other reported line.
// The reason is named, since the fixes differ: a broad entry needs narrowing, a slow one anchoring,
// and one spelling too many numbers splitting. A single "would match unrelated lines" for all three
// sent the author after the wrong problem. Reported by review.
const REJECTION_REASONS = {
  broad: "would match unrelated lines",
  operators: "has more than " + ALLOWLIST_MAX_OPERATORS + " regex operators (split it into several entries)",
  fileoperators: "was not validated: the allowlist entries read before it use " + ALLOWLIST_MAX_FILE_OPERATORS + " regex operators, the most one run may (simplify or remove entries)",
  slow: "is too slow to validate (anchor it with \\b, ^ or a literal prefix)",
  numbers: "spells more than " + ALLOWLIST_MAX_NUMBERS + " distinct numbers or " + ALLOWLIST_MAX_QUANTIFIERS
    + " quantifier bounds (split it into several entries)",
  lengths: "combines its quantifier bounds into more than " + ALLOWLIST_MAX_COMBINED + " lengths to validate (split it into several entries)",
  budget: "was not validated: earlier entries used the whole validation budget (anchor or remove slow entries)",
  backreference: "repeats a group by backreference in a way whose lengths cannot be worked out (too large, too deeply nested, or unreadable; spell the repeat out)",
  unreadable: "has lengths that cannot be worked out (too many repeats of alternations, too deeply nested, or unreadable; split it into several entries)",
  branchcontext: "has an alternation or backreference whose lengths above 1024 cannot all be probed, but spells fewer than " + ALLOWLIST_LONG_CONTEXT
    + " literal characters outside repeats, alternations and lookarounds (add a literal prefix naming the line)",
  lookcontext: "has a lookaround and can match more than 4096 characters but spells fewer than " + ALLOWLIST_LONG_CONTEXT
    + " literal characters outside repeats, alternations and lookarounds (add a literal prefix naming the line)",
  context: "only matches lines longer than 4096 characters but spells fewer than " + ALLOWLIST_LONG_CONTEXT
    + " literal characters of its own (name the line it exempts, e.g. a literal prefix)",
};
function describeRejected(e, withLine = true) {
  return (withLine ? "line " + e.line + " " : "") + "entry '" + mask(e.text) + "' " + REJECTION_REASONS[e.reason];
}
// The "would be rejected" note an allowlist write's ask carries. It listed every rejected entry,
// about 150 bytes each, so a write of 1,500 ordinary entries produced a 64 KB reason — which, with
// the output written asynchronously, reached Claude Code truncated into invalid JSON and was no
// decision at all. Reported by review. The first few name the problem; the rest are counted, and
// `--scan` lists every one of them.
const ALLOWLIST_NOTE_MAX_ENTRIES = 10;
function rejectedNote(rejected) {
  if (!rejected.length) return "";
  const shown = rejected.slice(0, ALLOWLIST_NOTE_MAX_ENTRIES).map((e) => describeRejected(e)).join("; ");
  const more = rejected.length - ALLOWLIST_NOTE_MAX_ENTRIES;
  return ". Note: " + shown + (more > 0 ? "; and " + more + " more (run --scan to list them)" : "")
    + ", so " + (rejected.length === 1 ? "it" : "they") + " will be ignored";
}
// Said in a deny and in --scan, so a shared allowlist linked into place is not a silent change. Kept
// per root with the cached entries and read for the root in effect: one flag for the whole run put
// the session repository's note on a deny in another. Reported by review.
// A real allowlist is a few hundred short lines; this is thousands of times that.
const ALLOWLIST_MAX_BYTES = 1024 * 1024;
function allowlistIgnoredNote() {
  const cached = allowlists.get(allowlistRoot || projectRoot());
  return cached && cached.why
    ? ".secret-guard-allow is " + cached.why + " and was ignored; make it a regular text file of at most "
      + (ALLOWLIST_MAX_BYTES / 1048576) + " MiB to use its entries."
    : "";
}
function loadAllowlist() {
  const root = allowlistRoot || projectRoot();
  const cached = allowlists.get(root);
  if (cached) { allowlistRejected = cached.rejected; return cached.entries; }
  // Parsed by the same function the hook uses to judge PROPOSED text, so the "would be rejected"
  // note a write reports cannot drift from what is actually dropped when the file is read.
  let parsed = { entries: [], rejected: [], why: "" };
  try {
    // A symlink is not loaded: it made its target's lines entries, so a credential in an ordinary
    // file (`.secret-guard-allow -> creds.txt`) exempted itself at the push and in --scan. Reported
    // by review.
    // Nor is one that is not text: git and the scanner skip it as binary (a NUL up front), yet its
    // token line exempted the same line elsewhere. Reported by review.
    // Nor is one over ALLOWLIST_MAX_BYTES: it was read and parsed whole, so a repository could ship
    // one large enough to run the hook past its timeout, and a timeout lets the command run.
    // Reported by review.
    const file = path.join(root, ".secret-guard-allow");
    const info = fs.lstatSync(file);
    if (info.isSymbolicLink()) parsed.why = "a symlink";
    // A FIFO blocked the read until the hook timed out. Reported by review.
    else if (!info.isFile()) parsed.why = "not a regular file";
    else if (info.size > ALLOWLIST_MAX_BYTES) parsed.why = "larger than " + (ALLOWLIST_MAX_BYTES / 1048576) + " MiB";
    else {
      const buf = fs.readFileSync(file);
      if (!isTextFile(buf)) parsed.why = "not a text file";
      else parsed = parseAllowlistText(buf.toString("utf8"));
    }
  } catch (e) { /* no allowlist */ }
  allowlists.set(root, parsed);
  allowlistRejected = parsed.rejected;
  return parsed.entries;
}

// Run `body` with the allowlist resolved from `root` instead of the session's working directory.
// Restores the previous root afterwards, including when the body denies and unwinds.
function withAllowlistRoot(root, body) {
  const previous = allowlistRoot;
  if (root) allowlistRoot = root;
  try { return body(); } finally { allowlistRoot = previous; }
}
// Set while the allowlist file itself is being scanned. An entry is a regex and a credential is a
// valid regex that matches itself, so without this a secret pasted into .secret-guard-allow was
// invisible to every scan while sitting in a tracked file. The inline marker still applies: it is
// an explicit, per-line decision rather than a side effect of the file's own contents.
let allowlistSuppressed = false;
// Runs `fn` with the allowlist's entries off when `off`, restoring the previous state even when
// `fn` exits through a deny.
function withAllowlistOff(off, fn) {
  if (!off) return fn();
  const previous = allowlistSuppressed;
  allowlistSuppressed = true;
  try { return fn(); } finally { allowlistSuppressed = previous; }
}
// Set while classifying content the current tool call is AUTHORING, with the set of marked lines
// that already existed in the file. A marker inside newly written text is self-issued: the actor
// being constrained wrote both the credential and its exemption, in one operation, with no second
// party. A marker that was already on that line keeps working, because a human put it there.
let authoredLines = null;
// A marked line reduced to what it exempts, so `x  # secret-guard:ignore` and
// `x   # secret-guard:ignore` are the same prior authorization.
function markerKey(line) {
  return line.replace(/[#;/*-]*\s*secret-guard:ignore.*$/, "").trimEnd();
}
// Text a shell command itself produces into a file, classified as an Edit's new text is: every marker in
// it is self-issued and exempts nothing. A file judged from the command's literal text was taken as
// what the inline scan had read, and that scan honours a marker on a command line, so `cat > new.txt
// <<'EOF'` holding `k = "<token>" # secret-guard:ignore`, staged and committed in the same line, was
// committed with no ask; so was a printf whose format assembles the marker. Reported by review.
function classifySelfIssued(text) {
  const previous = authoredLines;
  authoredLines = new Set();
  try { return classify(text); } finally { authoredLines = previous; }
}
function isAllowed(line) {
  if (line.includes("secret-guard:ignore")) {
    if (!authoredLines) return true;
    // Compare without the marker so reformatting around it does not count as pre-existing.
    return authoredLines.has(markerKey(line));
  }
  if (allowlistSuppressed) return false;
  // Longer than the probe ladder's top: the validator cannot show that an entry matching this line
  // describes a line rather than any long line, so no entry may exempt it and the finding stands.
  if (line.length > ALLOWLIST_MAX_LINE) return false;
  const entries = loadAllowlist();
  if (!entries.length) return false;
  const memo = allowlistMemoFor(entries);
  if (memo.has(line)) return memo.get(line);
  const verdict = allowlistLineMatches(entries, line);
  memo.set(line, verdict);
  return verdict;
}
// Each line's verdict, per allowlist, for the rest of the run. A line is checked against every rule
// tier, and the same line recurs in a text, so one timed vm call per candidate (about 70 µs each)
// made a scan of 100,000 allowlisted fixture lines take 9.5 s instead of 0.7 s, and a Write of 200
// lines each holding 200 generic candidates 2.9 s instead of 0.3 s — time that moves a large payload
// toward the hook timeout, where the guard fails open. Found while checking the fix. A cached
// verdict never goes stale: dropping a slow entry can only remove matches, and a match that
// completed was real.
const allowlistLineMemo = new WeakMap();
function allowlistMemoFor(entries) {
  let memo = allowlistLineMemo.get(entries);
  if (!memo) { memo = new Map(); allowlistLineMemo.set(entries, memo); }
  return memo;
}
// The candidate lines of one text, checked together before the scan asks about them one by one:
// chunks of up to ALLOWLIST_BATCH_TESTS line×entry tests share one timed vm call. A chunk that
// times out is walked line by line (below) until the slow entry is found and dropped, and the rest
// is batched again without it; a timeout only ever leaves lines unexempted. The allowlist is loaded
// only when some line can use it.
const ALLOWLIST_BATCH_TESTS = 20000;
const ALLOWLIST_BATCH_BUDGET_MS = 1000;
function prefetchAllowlist(lines) {
  if (allowlistSuppressed || !lines.length) return;
  const usable = lines.filter((line) => line.length <= ALLOWLIST_LONG_LINE && !line.includes("secret-guard:ignore"));
  if (!usable.length) return;
  const entries = loadAllowlist();
  if (!entries.length) return;
  const memo = allowlistMemoFor(entries);
  const todo = [], queued = new Set();
  for (const line of usable) {
    if (queued.has(line) || memo.has(line)) continue;
    queued.add(line);
    todo.push(line);
  }
  let at = 0;
  while (at < todo.length) {
    const pairs = allowlistUsablePairs(entries);
    if (!pairs.length || allowlistMatchExhausted()) return;
    const chunk = todo.slice(at, at + Math.max(1, Math.floor(ALLOWLIST_BATCH_TESTS / pairs.length)));
    const result = allowlistRun(allowlistMatchBatch, { __entries: pairs, __lines: chunk }, ALLOWLIST_BATCH_BUDGET_MS);
    if (result) {
      for (let k = 0; k < chunk.length; k++) memo.set(chunk[k], result[k] === true);
      at += chunk.length;
      continue;
    }
    // Only that chunk is walked line by line, and batching resumes after it whether or not an entry
    // was dropped: a chunk can time out for a reason outside the entries (a GC pause, a throttled CI
    // container), and walking every remaining line then cost the per-line price for the rest of the
    // text — a single 400 ms stall ran a 150,000-line Write to the 20 s cap and reported 13,107
    // allowlisted lines as findings. Found while checking the fix. A slow entry still costs its
    // timeout on the chunk's lines, so it is found and dropped there.
    const dropped = allowlistSlowEntries.size;
    const stop = at + chunk.length;
    while (at < stop) {
      const line = todo[at++];
      memo.set(line, allowlistLineMatches(entries, line));
      if (allowlistSlowEntries.size !== dropped) break;
    }
  }
}
// An accepted entry is matched against real lines too, and that ran directly, outside the
// validator's interruptible vm: `^k = "ghp_A{36}" (a+)+b$` evades every filler with its literal
// prefix, then backtracked exponentially on the token line followed by a run of a's and a c, and the
// hook stalled until its own timeout, where it fails open. Reported by review. Real matches now run
// under the same kind of `vm` timeout, and three bounds apply, none of which ordinary entries meet:
// - A call that times out is retried entry by entry to find the slow entry, which is dropped for
//   the rest of the run (it exempts nothing, so its findings stand).
// - Each entry's matching time is summed across lines, and an entry past ALLOWLIST_ENTRY_TOTAL_MS
//   is dropped too: one that cost just under the per-call timeout on every line was never dropped,
//   and 2,200 such lines ran the hook 64.6 s, past its 60 s timeout. Found while checking the fix.
// - All matching stops at ALLOWLIST_MATCH_CAP_MS, after which lines are not exempted, so the hook
//   decides well inside its timeout.
// A single total for everything, charged per call, is what these replace: it ran out on 40
// ordinary entries over 3,000 fixture lines and reported 2,171 allowed lines as findings. Found
// while checking the fix. Ordinary entries take microseconds per line, so 200 entries over 10,000
// lines spend about a second in all. Only lines that already hold a finding reach here.
// The per-call and per-entry limits were 50 ms and 500 ms, close enough to an ordinary entry's cost
// on a busy machine to drop it; they are hang guards now, 1 s and 5 s, and the 20 s cap is the
// backstop. Found while checking the review fixes.
const ALLOWLIST_MATCH_BUDGET_MS = 1000;
const ALLOWLIST_ENTRY_TOTAL_MS = 5000;
const ALLOWLIST_MATCH_CAP_MS = 20000;
const allowlistSlowEntries = new Set();
const allowlistEntrySpent = new Map();
let allowlistMatchSpent = 0;
let allowlistMatchContext = null, allowlistMatchAny = null, allowlistMatchOne = null, allowlistMatchBatch = null, allowlistMatchAll = null;
function allowlistMatchExhausted() { return allowlistMatchSpent >= ALLOWLIST_MATCH_CAP_MS || hookRegexTimeLeft() <= 0; }
// Runs one of the scripts below with `vars` set, charges each entry the time it spent, drops any
// entry past its total, and returns the script's value, or null when the call timed out or threw.
function allowlistRun(script, vars, timeout) {
  Object.assign(allowlistMatchContext, vars);
  const started = Date.now();
  let value = null;
  try {
    const [result, spent] = script.runInContext(allowlistMatchContext, { timeout });
    const usable = allowlistMatchUsable;
    for (let k = 0; k < spent.length; k++) {
      if (!spent[k]) continue;
      const re = vars.__one ? vars.__oneEntry : usable[k];
      const total = (allowlistEntrySpent.get(re) || 0) + spent[k];
      allowlistEntrySpent.set(re, total);
      if (total > ALLOWLIST_ENTRY_TOTAL_MS) allowlistSlowEntries.add(re);
    }
    value = result;
  } catch (e) {
    value = null;
  } finally {
    allowlistMatchSpent += Date.now() - started;
  }
  return value;
}
// The usable entries and their [source, flags] pairs, rebuilt only when the allowlist or the set of
// dropped entries changes — not once per line. Also creates the matching context on first use.
let allowlistMatchFor = null, allowlistMatchSlowCount = -1, allowlistMatchUsable = [], allowlistMatchPairs = [];
function allowlistUsablePairs(entries) {
  if (!allowlistMatchAny) {
    // Compiled inside the context, so the regex engine runs where the timeout can interrupt it.
    // Each test is timed there, per entry, for the totals above.
    const compiled = "const __compiled = (e) => { const key = e[1] + '/' + e[0]; let re = __cache.get(key);\n"
      + "  if (!re) { re = new RegExp(e[0], e[1]); __cache.set(key, re); } re.lastIndex = 0; return re; };\n"
      + "const __test = (re, l, spent, k) => { const t = __now(); re.lastIndex = 0; const hit = re.test(l); spent[k] += __now() - t; return hit; };\n";
    allowlistMatchContext = vm.createContext({ __cache: new Map(), __entries: [], __one: null, __line: "", __lines: [], __start: 0,
      __now: () => performance.now() });
    allowlistMatchAny = new vm.Script("(() => { " + compiled + "const spent = __entries.map(() => 0);\n"
      + "  for (let k = 0; k < __entries.length; k++) if (__test(__compiled(__entries[k]), __line, spent, k)) return [true, spent];\n"
      + "  return [false, spent]; })()");
    allowlistMatchOne = new vm.Script("(() => { " + compiled + "const spent = [0]; return [__test(__compiled(__one), __line, spent, 0), spent]; })()");
    // The first entry from __start that matches the line, for a long line (see
    // allowlistLongLineMatches); -1 for none.
    allowlistMatchAll = new vm.Script("(() => { " + compiled + "const spent = __entries.map(() => 0);\n"
      + "  for (let k = __start; k < __entries.length; k++) if (__test(__compiled(__entries[k]), __line, spent, k)) return [k, spent];\n"
      + "  return [-1, spent]; })()");
    // The batch is not timed per entry: a chunk is bounded by its own timeout, and one that times out
    // is walked on the per-line path, which is timed per entry and drops the slow one (timing every
    // test in the batch cost more than the tests on 200 entries). The compiled list is kept while the
    // same entry array is passed (it changes only when an entry is dropped), so a call does not
    // rebuild a cache key from every entry's source.
    // Defined once, then only called: a fresh closure per call never ran optimized, and batch
    // matching ran about twice as slow as matching directly. Found while checking the fix.
    // The compiled list is built first and published with its key after: a timeout during the
    // build left the key current and the list stale, so later chunks matched against the previous
    // allowlist — another repository's, in a commit simulated across repositories. Found while
    // checking the fix.
    new vm.Script(compiled.replace("const __compiled", "globalThis.__compiled")
      + "globalThis.__batch = function () {\n"
      + "  if (globalThis.__batchFor !== __entries) { const built = __entries.map(__compiled); globalThis.__batchRes = built; globalThis.__batchFor = __entries; }\n"
      + "  const res = globalThis.__batchRes, lines = __lines, out = new Array(lines.length);\n"
      + "  for (let i = 0; i < lines.length; i++) { const l = lines[i]; let ok = false;\n"
      + "    for (let k = 0; k < res.length; k++) { const re = res[k]; re.lastIndex = 0; if (re.test(l)) { ok = true; break; } } out[i] = ok; }\n"
      + "  return [out, []]; };").runInContext(allowlistMatchContext);
    allowlistMatchBatch = new vm.Script("__batch()");
  }
  if (entries !== allowlistMatchFor || allowlistSlowEntries.size !== allowlistMatchSlowCount) {
    allowlistMatchFor = entries;
    allowlistMatchSlowCount = allowlistSlowEntries.size;
    allowlistMatchUsable = entries.filter((re) => !allowlistSlowEntries.has(re));
    allowlistMatchPairs = allowlistMatchUsable.map((re) => [re.source, re.flags]);
  }
  return allowlistMatchPairs;
}
// The validator's per-character probes stop at 4096 characters, so an entry that needs a character
// or two beside a longer run (`[B-Z].{5000,}`, `(?<=z).{5000,}`, `[B-Z][A-Za-z0-9]{5000,}`) was
// accepted and exempted a long token line. Reported by review. Probing every unit at every long
// length up front doubled the validator's cost and rejected real entries, so an entry is probed at
// a long line's own length only when it is about to exempt such a line:
// - a probe that matches means it describes any line of that length: it exempts no long line from
//   then on, at any length;
// - every new length is probed: an entry that fit at eight was trusted at every other length, so one
//   with literals at fixed positions (`^.{5000}xxx$`, accepted up front) beside a narrow branch
//   exempted a token line of its one broad length. Reported by review. That costs about twice the
//   time over many long lines of different lengths, and the probes count toward the matching cap,
//   which fails closed (charging each to the entry's own matching total dropped a legitimate entry
//   after about 100);
// - a probe that times out (ALLOWLIST_LONG_PROBE_MS) stops it exempting long lines too, once, so it
//   does not cost the timeout again at every new length; short lines are unaffected. Dropping it
//   outright made `^.*fixture_token`, slow on one 65,536-character line, stop exempting its short
//   lines in every later file. Reported by review.
// Probe time counts toward the matching cap. The probe's timeout was 300 ms, which `^.*fixture_token`
// on a 65,000-character line came near on a busy machine and then stopped exempting long lines; it is
// a hang guard at 3 s. Found while checking the review fixes.
const ALLOWLIST_LONG_LINE = 4096;
const ALLOWLIST_LONG_PROBE_MS = 3000;
const allowlistLongState = new WeakMap();
// In a quick pass (`quick`) the probe gets ALLOWLIST_LONG_QUICK_MS; an entry it does not finish is
// returned as "deferred" and marked slow, so later lines try it only after every other entry. Only
// the full probe, which a line falls back to when nothing else fits it, decides that a slow entry
// exempts no long line. A single timeout of 3 s let twenty pathological entries ahead of a good one
// spend the matching cap probing them at every new length, and the good entry lost its lines; a
// timeout short enough to cut them made an ordinary entry's verdict depend on the machine's load.
// Found while checking the review fixes. Time now decides only the order entries are tried in.
const ALLOWLIST_LONG_QUICK_MS = 250;
function allowlistEntryFitsLongLine(re, length, quick) {
  let state = allowlistLongState.get(re);
  if (!state) { state = { broad: false, slow: false, lengths: new Set() }; allowlistLongState.set(re, state); }
  if (state.broad) return false;
  if (state.lengths.has(length)) return true;
  if (quick && state.slow) return "deferred";
  ensureAllowlistProbeContext();
  allowlistProbeContext.__source = re.source;
  allowlistProbeContext.__flags = re.flags.replace(/[gy]/g, "");
  allowlistProbeContext.__length = length;
  const started = Date.now();
  let fits = false;
  try {
    const timeout = Math.max(1, Math.min(quick ? ALLOWLIST_LONG_QUICK_MS : ALLOWLIST_LONG_PROBE_MS, hookRegexTimeLeft()));
    fits = allowlistLineProbeCall.runInContext(allowlistProbeContext, { timeout }) !== true;
  } catch (e) {
    if (quick) { state.slow = true; return "deferred"; }
    fits = false;
  } finally {
    allowlistMatchSpent += Date.now() - started;
  }
  if (fits) state.lengths.add(length);
  else state.broad = true;
  return fits;
}
function allowlistLineMatches(entries, line) {
  if (line.length > ALLOWLIST_LONG_LINE) return allowlistLongLineMatches(entries, line);
  const pairs = allowlistUsablePairs(entries);
  const usable = allowlistMatchUsable;
  if (!usable.length || allowlistMatchExhausted()) return false;
  const any = allowlistRun(allowlistMatchAny, { __line: line, __entries: pairs, __one: null }, ALLOWLIST_MATCH_BUDGET_MS);
  if (any !== null) return any === true;
  for (const re of usable) {
    if (allowlistSlowEntries.has(re) || allowlistMatchExhausted()) continue;
    const one = allowlistRun(allowlistMatchOne, { __line: line, __one: [re.source, re.flags], __oneEntry: re }, ALLOWLIST_MATCH_BUDGET_MS);
    if (one === true) return true;
    if (one === null) allowlistSlowEntries.add(re);
  }
  return false;
}
// A long line is matched in timed calls that each return the next entry matching it, and only that
// entry is probed at the line's length before the search goes on past it. One call per entry per
// line spent the 20 s matching cap on 201 entries over 2,000 long lines and left 631 allowlisted
// lines as findings, and collecting every match made each line pay for every entry. Reported by
// review. A call that times out is walked entry by entry, as a short line's is, to drop the slow one.
function allowlistLongLineMatches(entries, line) {
  const pairs = allowlistUsablePairs(entries);
  const usable = allowlistMatchUsable;
  if (!usable.length || allowlistMatchExhausted()) return false;
  // Entries a quick probe could not finish, tried in full only if no other entry fits the line.
  const deferred = [];
  const quick = (re) => {
    if (allowlistSlowEntries.has(re)) return false;
    const fit = allowlistEntryFitsLongLine(re, line.length, true);
    if (fit === "deferred") deferred.push(re);
    return fit === true;
  };
  let timedOut = false;
  for (let start = 0; start < usable.length && !allowlistMatchExhausted();) {
    const k = allowlistRun(allowlistMatchAll, { __line: line, __entries: pairs, __one: null, __start: start }, ALLOWLIST_MATCH_BUDGET_MS);
    if (k === null) { timedOut = true; break; }
    if (k < 0) break;
    if (quick(usable[k])) return true;
    start = k + 1;
  }
  if (timedOut && !allowlistMatchExhausted()) {
    const matching = [];
    for (const re of usable) {
      if (allowlistSlowEntries.has(re) || allowlistMatchExhausted()) continue;
      const one = allowlistRun(allowlistMatchOne, { __line: line, __one: [re.source, re.flags], __oneEntry: re }, ALLOWLIST_MATCH_BUDGET_MS);
      if (one === null) allowlistSlowEntries.add(re);
      else if (one === true) matching.push(re);
    }
    for (const re of matching) {
      if (allowlistMatchExhausted()) break;
      if (quick(re)) return true;
    }
  }
  for (const re of new Set(deferred)) {
    if (allowlistSlowEntries.has(re) || allowlistMatchExhausted()) continue;
    if (allowlistEntryFitsLongLine(re, line.length, false) === true) return true;
  }
  return false;
}
// Never echo a full secret back — it would land in the transcript we are protecting.
// Redaction is by structure, not by character class. An earlier version only collapsed runs
// drawn from [A-Za-z0-9_+/=-], so a single punctuation character split the run and the value
// printed in full: a symbol-dense passphrase survived masking entirely, and the identifier was
// redacted while the secret beside it was not. Any run of non-space characters long enough to
// be a credential now keeps a 4-character prefix and loses the rest, whatever it is made of.
// Short words are left intact so the message still names the line and the key.
// The generic tier accepts a literal from 6 characters, so a 6- or 7-character password sat under
// the {4,} tail below and was copied into the ask reason verbatim. Short runs are redacted too, but
// only inside quotes: that is where a value lives, and it keeps the identifier and the operator
// readable. Masking every short word instead turned `token = "…"` into `to… = "…"`, which costs the
// message its meaning without protecting anything — a bare keyword is not a secret.
function mask(s) {
  return s
    .replace(/(\S{4})\S{4,}/g, "$1…")
    .replace(/(["'])(\S{2})\S{3,5}\1/g, "$1$2…");
}
function stripQuotes(p) { return p.replace(/^["']|["']$/g, ""); }
function isProtectedPath(p) {
  p = stripQuotes(p || "");
  if (!p) return false;
  if (EXEMPT_RE.test(p)) return false;
  return PROTECTED_RE.test(p);
}

// Whole-payload matching: one pass per regex, hits mapped back to 1-based line numbers.
function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}
function lineAt(starts, idx) {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= idx) lo = mid; else hi = mid - 1; }
  return lo;
}
// The allowlist is consulted after the cheap per-match filters, over all candidate lines at once
// (see prefetchAllowlist): each filter only skips a match, so the order does not change a verdict.
function findHits(text, re, starts, placeholderFilter) {
  const out = []; const seen = new Set(); const candidates = [];
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[0].length === 0) { re.lastIndex++; continue; }
    const li = lineAt(starts, m.index);
    // Matches come in order and the allowlist looks only at the line, so a line that is already a
    // candidate needs no second one.
    if (candidates.length && candidates[candidates.length - 1].li === li) continue;
    if (placeholderFilter && PLACEHOLDER_RE.test(m[0])) continue;
    // Generic tier only: a one-character-class value is a word, not a credential.
    if (re === GENERIC_RE) {
      const value = genericMatchValue(m[0]);
      if (isSingleClassWord(value) || isStructuredIdentifier(value, true)) continue;
      // A whole-value variable reference is the credential kept OUT of the file. The unquoted
      // branch of GENERIC_RE already refuses a value containing the sigil; the quoted branch
      // cannot, because a quoted value legitimately contains one mid-string.
      if (BARE_VAR_VALUE_RE.test(value)) continue;
    }
    const end = li + 1 < starts.length ? starts[li + 1] - 1 : text.length;
    candidates.push({ li, line: text.slice(starts[li], end) });
  }
  prefetchAllowlist(candidates.map((c) => c.line));
  for (const { li, line } of candidates) {
    if (seen.has(li) || isAllowed(line)) continue;
    seen.add(li);
    out.push({ line: li + 1, text: line });
  }
  return out;
}
function findProviderHits(text, starts) {
  const raw = [];
  HIGH_RE.lastIndex = 0;
  let m;
  while ((m = HIGH_RE.exec(text)) !== null) {
    if (m[0].length === 0) { HIGH_RE.lastIndex++; continue; }
    raw.push({
      id: "",
      index: m.index,
      end: m.index + m[0].length,
      secret: m[0],
      priority: 0,
    });
  }
  if (GITLEAKS) {
    const matches = typeof GITLEAKS.scanAll === "function"
      ? GITLEAKS.scanAll(text)
      : (() => { const hit = GITLEAKS.scan(text); return hit ? [hit] : []; })();
    for (const hit of matches) {
      raw.push({
        id: hit.id || "",
        index: hit.index,
        end: hit.index + (hit.secret || hit.text).length,
        secret: hit.secret || hit.text,
        priority: 1,
      });
    }
  }
  const accepted = [];
  const lineOf = (hit) => {
    const li = lineAt(starts, hit.index);
    const end = li + 1 < starts.length ? starts[li + 1] - 1 : text.length;
    return { li, line: text.slice(starts[li], end) };
  };
  const sorted = raw.sort((a, b) => a.index - b.index || a.priority - b.priority || a.id.localeCompare(b.id))
    .filter((hit) => !PROVIDER_PLACEHOLDER_RE.test(hit.secret));
  const located = sorted.map(lineOf);
  prefetchAllowlist(located.map((l) => l.line));
  for (let h = 0; h < sorted.length; h++) {
    const hit = sorted[h];
    const { li, line } = located[h];
    if (isAllowed(line)) continue;
    if (accepted.some((other) => hit.index < other.end && other.index < hit.end)) continue;
    accepted.push({ ...hit, line: li + 1, text: line });
  }
  return accepted;
}
// classify(text) → { verdict: "deny"|"ask"|"", hit: "N:masked" }
function classify(text) {
  if (!text) return { verdict: "", hit: "" };
  const starts = lineIndex(text);
  let hits = findProviderHits(text, starts);
  if (hits.length) {
    const provider = hits[0].id ? " [" + hits[0].id + "]" : "";
    return { verdict: "deny", hit: hits[0].line + ":" + mask(hits[0].text) + provider };
  }
  hits = findHits(text, BASIC_AUTH_RE, starts, true);
  if (hits.length) return { verdict: "deny", hit: hits[0].line + ":" + mask(hits[0].text) };
  hits = findHits(text, GENERIC_RE, starts, true);
  if (hits.length) return { verdict: "ask", hit: hits[0].line + ":" + mask(hits[0].text) };
  hits = findEntropyHits(text, starts);
  if (hits.length) return { verdict: "ask", hit: hits[0].line + ":" + mask(hits[0].text) };
  return { verdict: "", hit: "" };
}
function deny(msg) {
  writeErr("BLOCKED by secret-guard: " + msg + "\n" + HOW_TO_FIX + "\n" + (allowlists.size && allowlistIgnoredNote() ? allowlistIgnoredNote() + "\n" : ""));
  process.exit(2);
}
// The ported rule table is most of the detector set, so running without it is not a degraded scan,
// it is a scan that reports clean on 172 credential shapes. Every mode refuses to start instead.
function requireRuleTable(mode) {
  if (!GITLEAKS_ERROR) return;
  const detail = "secret-guard: the ported detector table (rules-gitleaks.js) could not be loaded: "
    + GITLEAKS_ERROR + "\nThis is 172 of the guard's detectors; refusing to run with them missing. "
    + "Reinstall the hook directory so rules-gitleaks.js sits next to secret-guard.js.\n";
  writeErr(detail);
  process.exit(mode === "pre-commit" ? 1 : 2);
}
// In hook mode no ask ends the inspection early. An ask used to exit the process, so one raised
// before a deny check ran turned that deny into an ask: the allowlist-write ask fired on any command
// that merely NAMED the file, and `git commit -m 'see .secret-guard-allow'` with a staged token was
// downgraded from a block to a prompt whose reason spoke only of the allowlist — approving it
// committed the token. Deferring that one ask was not enough: the commit-message ask and the
// generic shell-write ask did the same (`git commit -m 'password = "…"'` with a token staged).
// Reported by two reviews. Every ask is now recorded, every check runs, and the recorded reasons
// are raised together only if nothing denied.
const deferredAsks = [];
let deferAsks = false;
function ask(msg) {
  if (deferAsks) {
    if (!deferredAsks.includes(msg)) deferredAsks.push(msg);
    return;
  }
  emitAsk([msg]);
}
// The whole reason is capped as well, so no combination of reasons — one per allowlist target, each
// with its note — can grow the JSON without bound. The reasons are joined in the order they were
// raised and cut at the cap; the verdict is the same whatever the cut removes.
const ASK_REASON_MAX = 4096;
function emitAsk(reasons) {
  let text = reasons.join(". Also: ");
  if (text.length > ASK_REASON_MAX) {
    // Not inside a surrogate pair. Reported by review.
    const cut = /[\uD800-\uDBFF]/.test(text[ASK_REASON_MAX - 1]) ? ASK_REASON_MAX - 1 : ASK_REASON_MAX;
    text = text.slice(0, cut) + "… (" + (text.length - cut) + " more characters)";
  }
  writeOut(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: "secret-guard: " + text + ". " + HOW_TO_FIX } }));
  process.exit(0);
}
function verdictOrContinue(r, where) {
  if (r.verdict === "deny") deny("credential detected in " + where + " (" + r.hit + ")");
  if (r.verdict === "ask" && STRICT) deny("credential literal in " + where + " (" + r.hit + "). This project runs secret-guard in strict mode: no password/token literals in source.");
  if (r.verdict === "ask") ask("possible credential in " + where + " (" + r.hit + ")");
}
function addedLines(diff) {
  const added = [];
  let inHunk = false;
  for (const line of diff.split("\n")) {
    if (line.startsWith("diff --git ") || line.startsWith("diff --cc ")
        || line.startsWith("diff --combined ")) {
      inHunk = false;
      continue;
    }
    if (line.startsWith("@@")) {
      inHunk = true;
      continue;
    }
    if (inHunk && line.startsWith("+")) added.push(line.slice(1));
  }
  return added.join("\n");
}
// The added lines of the allowlist-named files in a patch, found by each file's `+++` header, for
// classifying with the allowlist's entries off. Read from the patch the caller already has rather
// than a second git call with a pathspec: `--literal-pathspecs` and GIT_LITERAL_PATHSPECS turn a
// magic pathspec into a filename that matches nothing, and the allowlist check came back empty.
// Reported by review. A content line cannot be read as a header: headers end at the first `@@`.
// A patch header path as git writes it: a name with a byte outside printable ASCII, a quote or a
// backslash is C-quoted, its bytes as octal escapes (core.quotepath), so the long-s allowlist
// `.ſecret-guard-allow`, which a case-insensitive file system opens as the allowlist, came out as
// `"b/.\305\277ecret-guard-allow"` and was not read as it. Reported by review.
const GIT_QUOTE_ESCAPES = { a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, "\"": 34, "\\": 92 };
function unquoteGitPath(p) {
  if (p.length < 2 || p[0] !== "\"" || p[p.length - 1] !== "\"") return p;
  const bytes = [];
  for (let i = 1; i < p.length - 1; i++) {
    const c = String.fromCodePoint(p.codePointAt(i));
    if (c !== "\\") { bytes.push(...Buffer.from(c, "utf8")); i += c.length - 1; continue; }
    const next = p[i + 1];
    if (/[0-7]/.test(next || "")) {
      const octal = /^[0-7]{1,3}/.exec(p.slice(i + 1, i + 4))[0];
      bytes.push(parseInt(octal, 8) & 0xff);
      i += octal.length;
    } else if (next in GIT_QUOTE_ESCAPES) {
      bytes.push(GIT_QUOTE_ESCAPES[next]);
      i++;
    } else {
      bytes.push(92);
    }
  }
  return Buffer.from(bytes).toString("utf8");
}
function allowlistAddedLines(diff) {
  const added = [];
  let inHunk = false, allowlist = false;
  for (const line of diff.split("\n")) {
    if (line.startsWith("diff --git ") || line.startsWith("diff --cc ")
        || line.startsWith("diff --combined ")) {
      inHunk = false;
      allowlist = false;
      continue;
    }
    if (!inHunk && line.startsWith("+++ ")) {
      // Git ends the header with a tab when the prefixed path holds a space (`my dir/`, a
      // `diff.dstPrefix` of `b x/`), which read as part of the name. Reported by review.
      allowlist = isAllowlistFile(unquoteGitPath(line.slice(4).replace(/\t$/, "")));
      continue;
    }
    if (line.startsWith("@@")) {
      inHunk = true;
      continue;
    }
    if (inHunk && allowlist && line.startsWith("+")) added.push(line.slice(1));
  }
  return added.join("\n");
}
function isTextFile(buf) {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return false;
  return true;
}
// A file on disk, read only when it is text: the first 8000 bytes decide it, as isTextFile does, so
// a copied tree of up to MAX_COPIED_FILES binaries (each up to MAX_GIT_OUTPUT) is not read whole to
// be discarded. Reported by review. Returns null for a binary file; throws what fs throws.
function readTextFile(p) {
  const fd = fs.openSync(p, "r");
  try {
    const head = Buffer.alloc(8000);
    const n = fs.readSync(fd, head, 0, head.length, 0);
    if (!isTextFile(head.subarray(0, n))) return null;
  } finally {
    fs.closeSync(fd);
  }
  return fs.readFileSync(p);
}

// ── Shell parsing and protected reads ─────────────────────────────────────────
// A Windows executable suffix and letter case do not change the program: `git.exe commit` and
// `GIT commit` run git, and were not inspected, so a staged credential was committed with no check.
// Found while checking a review of push-guard.
function commandBase(word) {
  return path.basename(stripQuotes(word || "")).replace(/\.exe$/i, "").toLowerCase();
}
function shellSegments(command) {
  const segments = [[]];
  let word = "", started = false, quote = "", redirectAt = -2;
  const flushWord = () => {
    if (started) segments[segments.length - 1].push(word);
    word = ""; started = false;
  };
  const flushSegment = () => {
    flushWord();
    if (segments[segments.length - 1].length) segments.push([]);
  };
  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (quote) {
      if (ch === quote) { quote = ""; continue; }
      if (quote === "\"" && ch === "\\" && i + 1 < command.length) {
        word += command[++i]; started = true; continue;
      }
      word += ch; started = true; continue;
    }
    if (ch === "'" || ch === "\"") { quote = ch; started = true; continue; }
    if (ch === "\\" && i + 1 < command.length) { word += command[++i]; started = true; continue; }
    // A redirection's `&` (`2>&1`, `>&2`, `&>f`, `&>>f`) stays in its word, as in
    // shellCommandSegmentsTagged: split there, `cat ../ext/Leak.swift &>App/Config.swift` lost its
    // target. Reported by review.
    if (ch === ">" || ch === "<") redirectAt = i;
    if (ch === "&" && redirectAt === i - 1) { word += ch; started = true; continue; }
    if (ch === "&" && command[i + 1] === ">") { flushWord(); word = ch; started = true; continue; }
    if (ch === "\n" || ch === ";" || ch === "|" || ch === "&") {
      if ((ch === "|" || ch === "&") && command[i + 1] === ch) i++;
      flushSegment();
      continue;
    }
    if (/\s/.test(ch)) { flushWord(); continue; }
    word += ch; started = true;
  }
  flushWord();
  return segments.filter((segment) => segment.length);
}
// Input redirection targets: `cmd < file`, `cmd 0< file`, `read x <file`, `cmd <> file`.
// The reading command never names the file, so protectedRead's argument walk cannot see it —
// `tr -d '\r' < .env` and `while read l; do :; done < .env` both print a credential store
// through a command that takes no path at all. Heredocs (<<, <<-) and process substitution
// (<(...)) are deliberately skipped: the first carries inline text rather than a path, and the
// second is already recursed into as a nested command.
function inputRedirectTargets(command) {
  const out = [];
  let quote = "";
  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (quote) {
      if (ch === quote) quote = "";
      else if (quote === "\"" && ch === "\\" && i + 1 < command.length) i++;
      continue;
    }
    if (ch === "'" || ch === "\"") { quote = ch; continue; }
    if (ch === "\\" && i + 1 < command.length) { i++; continue; }
    if (ch !== "<") continue;
    if (command[i + 1] === "<") { i++; continue; }   // heredoc / herestring
    if (command[i + 1] === "(") continue;            // process substitution
    let j = i + 1;
    if (command[j] === ">") j++;                     // <> read-write open
    while (j < command.length && (command[j] === " " || command[j] === "\t")) j++;
    let target = "", targetQuote = "";
    for (; j < command.length; j++) {
      const c = command[j];
      if (targetQuote) {
        if (c === targetQuote) { targetQuote = ""; continue; }
        target += c; continue;
      }
      if (c === "'" || c === "\"") { targetQuote = c; continue; }
      if (c === "\\" && j + 1 < command.length) { target += command[++j]; continue; }
      if (/[\s;|&)<>]/.test(c)) break;
      target += c;
    }
    if (target) out.push(target);
    i = j - 1;
  }
  return out;
}
// Segments, each tagged with the separator that PRECEDED it. `cd x & git commit` runs the cd in a
// background subshell whose directory never reaches the commit, and `false && cd x; git commit`
// never runs the cd at all — in both the modeled directory was applied to a command that really
// runs somewhere else. The separator is the only thing that distinguishes them, and it used to be
// discarded.
function shellCommandSegments(command) {
  return shellCommandSegmentsTagged(command).map((s) => s.text);
}
function shellCommandSegmentsTagged(command) {
  const segments = [];
  let start = 0, quote = "", depth = 0, separator = "", redirectAt = -2;
  // An empty segment between two operators keeps the first one: `a &` then a newline is still a job sent
  // to the background, and `a |& b` a pipe, where the second operator overwrote them. Reported by review.
  const push = (end, nextSeparator) => {
    const segment = command.slice(start, end).trim();
    if (segment) segments.push({ text: segment, separator });
    if (segment || !separator) separator = nextSeparator;
  };
  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (quote) {
      if (ch === quote) quote = "";
      else if (quote === "\"" && ch === "\\" && i + 1 < command.length) i++;
      continue;
    }
    if (ch === "'" || ch === "\"") { quote = ch; continue; }
    if (ch === "\\" && i + 1 < command.length) { i++; continue; }
    if (ch === "(") { depth++; continue; }
    if (ch === ")" && depth > 0) { depth--; continue; }
    // `&` right after an unquoted `>`/`<` (`2>&1`, `>&2`, `<&3`) or right before `>` (`&>f`, `&>>f`)
    // is part of a redirection, not a background separator. Splitting there cut `cat Sources/A.swift
    // 2>&1 | tee App/Config.swift && git commit -am x` into a segment `1` that "produces" the file
    // (denied), and `cat ../ext/Leak.swift &>App/Config.swift` into a bare `>App/Config.swift` whose
    // copy was never followed. Reported by review.
    if (ch === ">" || ch === "<") { redirectAt = i; continue; }
    if (ch === "&" && (redirectAt === i - 1 || command[i + 1] === ">")) continue;
    if (depth === 0 && (ch === "\n" || ch === ";" || ch === "|" || ch === "&")) {
      const doubled = (ch === "|" || ch === "&") && command[i + 1] === ch;
      // The separator that FOLLOWS this segment is what governs the next one.
      push(i, doubled ? ch + ch : ch);
      if (doubled) i++;
      start = i + 1;
    }
  }
  push(command.length, "");
  return segments;
}
function parenthesizedCommands(command) {
  const out = [];
  let outerQuote = "";
  for (let i = 0; i < command.length; i++) {
    const current = command[i];
    if (outerQuote) {
      if (current === outerQuote) outerQuote = "";
      else if (outerQuote === "\"" && current === "\\" && i + 1 < command.length) i++;
      continue;
    }
    if (current === "\\" && i + 1 < command.length) { i++; continue; }
    if (current === "'" || current === "\"") { outerQuote = current; continue; }
    if (current !== "(") continue;
    const arrayAssignment = /(?:^|[\s;&|])[A-Za-z_][A-Za-z0-9_]*\+?=$/.test(command.slice(0, i));
    let depth = 1, quote = "", body = "", j = i + 1;
    for (; j < command.length; j++) {
      const ch = command[j];
      if (quote) {
        body += ch;
        if (ch === quote) quote = "";
        else if (quote === "\"" && ch === "\\" && j + 1 < command.length) body += command[++j];
        continue;
      }
      if (ch === "'" || ch === "\"") { quote = ch; body += ch; continue; }
      if (ch === "\\" && j + 1 < command.length) { body += ch + command[++j]; continue; }
      if (ch === "(") depth++;
      if (ch === ")" && --depth === 0) break;
      body += ch;
    }
    if (depth === 0 && !arrayAssignment) { out.push(body); i = j; }
  }
  return out;
}
function commandSubstitutions(command) {
  const out = [];
  let outerQuote = "";
  for (let i = 0; i < command.length; i++) {
    if (outerQuote === "'") {
      if (command[i] === "'") outerQuote = "";
      continue;
    }
    if (command[i] === "\\" && i + 1 < command.length) { i++; continue; }
    if (command[i] === "'") { outerQuote = "'"; continue; }
    if (command[i] === "\"") { outerQuote = outerQuote === "\"" ? "" : "\""; continue; }
    if (command[i] === "$" && command[i + 1] === "(") {
      let depth = 1, quote = "", body = "", j = i + 2;
      for (; j < command.length; j++) {
        const ch = command[j];
        if (quote) {
          if (ch === quote) quote = "";
          else if (quote === "\"" && ch === "\\" && j + 1 < command.length) body += command[++j];
          else body += ch;
          continue;
        }
        if (ch === "'" || ch === "\"") { quote = ch; body += ch; continue; }
        if (ch === "\\" && j + 1 < command.length) { body += ch + command[++j]; continue; }
        if (ch === "(") depth++;
        if (ch === ")" && --depth === 0) break;
        body += ch;
      }
      if (depth === 0) { out.push(body); i = j; }
    } else if (command[i] === "`") {
      let body = "", j = i + 1;
      for (; j < command.length; j++) {
        if (command[j] === "\\" && j + 1 < command.length) { body += command[++j]; continue; }
        if (command[j] === "`") break;
        body += command[j];
      }
      if (j < command.length) { out.push(body); i = j; }
    }
  }
  return out;
}
function unwrapCommand(input) {
  const words = input.slice();
  const gitChdirs = Array.isArray(input.gitChdirs) ? input.gitChdirs.slice() : [];
  const unsafeEnvironment = Array.isArray(input.unsafeEnvironment)
    ? input.unsafeEnvironment.slice()
    : [];
  const readInputs = Array.isArray(input.readInputs) ? input.readInputs.slice() : [];
  let viaXargs = !!input.viaXargs;
  // A proxy variable routes the real push through another host than the hook's ls-remote reads.
  // Reported by review.
  const noteAssignment = (assignment) => {
    const key = assignment.slice(0, assignment.indexOf("="));
    if ((/^(GIT_|HOME$|XDG_CONFIG_HOME$|PATH$|LD_PRELOAD$|DYLD_)/.test(key) || /^(https?|all|no)_proxy$/i.test(key))) {
      unsafeEnvironment.push(key);
    }
  };
  const finish = () => {
    if (gitChdirs.length) words.gitChdirs = gitChdirs;
    if (unsafeEnvironment.length) words.unsafeEnvironment = unsafeEnvironment;
    if (readInputs.length) words.readInputs = readInputs;
    if (viaXargs) words.viaXargs = true;
    words.unwrapped = true;
    return words;
  };
  const fail = (message) => {
    words.modelError = message;
    return finish();
  };
  let changed = true;
  let functionDefinitionSeen = false;
  while (changed) {
    changed = false;
    while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0])) {
      // `out=$(node "$s" 2>&1)`: the tokenizer splits inside the substitution, so the words after
      // the assignment belong to it, not to a command of this segment — stripping the assignment
      // left "$s" as the command name and the fail-closed rule below denied an ordinary loop. The
      // substitution itself is inspected through commandSubstitutions. Only an opener that does not
      // close within the word means this; `X=$(cmd) git …` closes and is an environment prefix.
      const opens = (words[0].match(/\$\(/g) || []).length;
      const closes = (words[0].match(/\)/g) || []).length;
      const ticks = (words[0].match(/`/g) || []).length;
      if (opens > closes || ticks % 2 === 1) { words.length = 0; return finish(); }
      noteAssignment(words[0]);
      words.shift();
      changed = true;
    }
    if (words.length && SHELL_CONTROL_PREFIXES.has(words[0])) {
      words.shift();
      changed = true;
    }
    // `case WORD in PATTERN) cmd;;` — the command follows the first pattern word, which ends in
    // ")". Skipping only "case" left "a" as the command name and the git behind it unseen.
    if (words.length && words[0] === "case") {
      const pattern = words.findIndex((w, i) => i >= 3 && /\)$/.test(w));
      if (pattern < 0) return fail("'case' has no pattern before its command");
      words.splice(0, pattern + 1);
      changed = true;
    }
    // A later arm of the same case statement starts its own segment with the bare pattern.
    if (words.length && /^[^()\s]+\)$/.test(words[0]) && words.length > 1) {
      words.shift();
      changed = true;
    }
    // Function definitions: `f(){ cmd; }`, `f() { cmd; }`, `function f { cmd; }`. The body is
    // shell like any other; the definition token in front of it is not a command.
    if (words.length && words[0] === "function") {
      words.shift();
      if (words.length) words.shift();
      if (words.length && FUNCTION_TOKEN_RE.test(words[0])) words.shift();
      functionDefinitionSeen = true;
      changed = true;
    }
    if (words.length && FUNCTION_TOKEN_RE.test(words[0])) {
      words.shift();
      changed = true;
    }
    // A function body that changes directory changes it for everything after the call, but the body
    // is analysed on its own and its chdir was discarded. Refuse the definition rather than inspect
    // a later `git commit` against the wrong repository.
    if (words.some((w) => { const b = commandBase(w); return b === "cd" || b === "pushd" || b === "popd"; })
        && functionDefinitionSeen) {
      return fail("a shell function changes the working directory, so the repository a later Git "
        + "command runs in cannot be resolved before the command runs");
    }
    if (words.length > 1 && /^[A-Za-z_][A-Za-z0-9_-]*$/.test(words[0]) && FUNCTION_TOKEN_RE.test(words[1])) {
      words.splice(0, 2);
      functionDefinitionSeen = true;
      changed = true;
    }
  }
  if (words.length && expandedGitWord(words[0]) && !VARIABLE_COMMAND_RE.test(words[0])) {
    return fail("command name '" + words[0] + "' is built by the shell when it runs and may be git");
  }
  if (words.length && VARIABLE_COMMAND_RE.test(words[0])) {
    return fail("command name '" + words[0] + "' is a shell variable or substitution that cannot be resolved before the command runs");
  }
  while (words.length && (WRAPPERS.has(commandBase(words[0])) || EXEC_WRAPPERS.has(commandBase(words[0]))
      || commandBase(words[0]) === "env")) {
    const base = commandBase(words[0]);
    if (base !== "xargs" && base !== "env") {
      const start = wrapperCommandStart(words, 0);
      if (start.metadata) return [];
      gitChdirs.push(...start.chdirs);
      if (start.body !== null) {
        // `script -q -c "git push" /dev/null`, `flock /tmp/l -c 'git commit …'`: the value is a
        // command line the wrapper hands to a shell, so it is modelled as one.
        words.splice(0, words.length, "sh", "-c", start.body);
        break;
      }
      words.splice(0, start.next);
      while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0])) {
        noteAssignment(words[0]);
        words.shift();
      }
      if (words.length && expandedGitWord(words[0]) && !VARIABLE_COMMAND_RE.test(words[0])) {
        return fail("command name '" + words[0] + "' is built by the shell when it runs and may be git");
      }
      if (words.length && VARIABLE_COMMAND_RE.test(words[0])) {
        return fail("command name '" + words[0] + "' is a shell variable or substitution that cannot be resolved before the command runs");
      }
      continue;
    }
    const wrapper = commandBase(words.shift());
    // xargs runs the words after its options as the command, with arguments it reads from stdin.
    // Those are unknowable here, so the command is marked (`viaXargs`) and the Git tiers treat what
    // it appends as unknown: modelled as a missing argument, `git diff --name-only | xargs git add
    // && git commit` replayed a pathless `git add` — a no-op — and the token in the modified file
    // was committed unread. Reported by review.
    if (wrapper === "xargs") {
      viaXargs = true;
      while (words.length && words[0].startsWith("-")) {
        const option = words.shift();
        if (option === "--") break;
        if (option === "-a" || option === "--arg-file") {
          // The value is a file xargs reads, so it stays visible to the protected-read walk.
          if (words.length) readInputs.push(words.shift());
          continue;
        }
        if (option.startsWith("--arg-file=")) { readInputs.push(option.slice("--arg-file=".length)); continue; }
        if (XARGS_VALUE_OPTIONS.has(option)) { if (words.length) words.shift(); continue; }
        // attached value: -I{}, -n1, -L1, --max-args=1
      }
      if (words.length && expandedGitWord(words[0]) && !VARIABLE_COMMAND_RE.test(words[0])) {
        return fail("command name '" + words[0] + "' is built by the shell when it runs and may be git");
      }
      if (words.length && VARIABLE_COMMAND_RE.test(words[0])) {
        return fail("command name '" + words[0] + "' is a shell variable or substitution that cannot be resolved before the command runs");
      }
      continue;
    }
    if (wrapper === "env") {
      let split = null;
      while (words.length && words[0].startsWith("-")) {
        const option = words.shift();
        if (option === "--") break;
        if (option === "--help" || option === "--version") return [];
        if (option === "-" || option === "-i" || option === "--ignore-environment") {
          unsafeEnvironment.push("cleared environment");
          continue;
        }
        if (option === "-0" || option === "--null" || option === "-v"
            || option === "--debug" || option.startsWith("--default-signal")
            || option.startsWith("--ignore-signal") || option.startsWith("--block-signal")) {
          continue;
        }
        if (option === "-u" || option === "--unset") {
          if (!words.length) return fail("env option '" + option + "' is missing its value");
          const key = words.shift();
          if ((/^(GIT_|HOME$|XDG_CONFIG_HOME$|PATH$|LD_PRELOAD$|DYLD_)/.test(key) || /^(https?|all|no)_proxy$/i.test(key))) {
            unsafeEnvironment.push(key);
          }
          continue;
        }
        if (option === "-C" || option === "--chdir") {
          if (!words.length) return fail("env option '" + option + "' is missing its value");
          gitChdirs.push(words.shift());
          continue;
        }
        if (option === "--argv0") {
          if (!words.length) return fail("env option '" + option + "' is missing its value");
          words.shift();
          continue;
        }
        if (/^-u.+/.test(option)) {
          const key = option.slice(2);
          if ((/^(GIT_|HOME$|XDG_CONFIG_HOME$|PATH$|LD_PRELOAD$|DYLD_)/.test(key) || /^(https?|all|no)_proxy$/i.test(key))) {
            unsafeEnvironment.push(key);
          }
          continue;
        }
        if (/^-C.+/.test(option)) {
          gitChdirs.push(option.slice(2));
          continue;
        }
        if (option.startsWith("--chdir=")) {
          gitChdirs.push(option.slice("--chdir=".length));
          continue;
        }
        if (/^--(unset|argv0)=/.test(option)) {
          if (option.startsWith("--unset=")) {
            const key = option.slice("--unset=".length);
            if ((/^(GIT_|HOME$|XDG_CONFIG_HOME$|PATH$|LD_PRELOAD$|DYLD_)/.test(key) || /^(https?|all|no)_proxy$/i.test(key))) {
              unsafeEnvironment.push(key);
            }
          }
          continue;
        }
        if (option === "-S" || option === "--split-string") {
          if (!words.length) return fail("env option '" + option + "' is missing its value");
          split = words.shift();
          break;
        }
        if (/^-S.+/.test(option)) {
          split = option.slice(2);
          break;
        }
        if (option.startsWith("--split-string=")) {
          split = option.slice("--split-string=".length);
          break;
        }
        return fail("unsupported env option '" + option + "'");
      }
      if (split !== null) {
        const splitSegments = shellSegments(split);
        if (splitSegments.length !== 1 || !splitSegments[0].length) {
          return fail("env split-string cannot be modeled safely");
        }
        words.unshift(...splitSegments[0]);
      }
      while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0])) {
        noteAssignment(words[0]);
        words.shift();
      }
      continue;
    }
  }
  return finish();
}
function shellCommandBody(words) {
  if (!words.length) return null;
  // eval joins its arguments and runs the result as a command line — the same shape as sh -c,
  // and it hid both the commit and the push check until it was modeled as one.
  if (commandBase(words[0]) === "eval") return words.slice(1).map(stripQuotes).join(" ");
  if (!SHELL_CMDS.has(commandBase(words[0]))) return null;
  for (let i = 1; i < words.length - 1; i++) {
    if (words[i] === "-c" || words[i] === "--command" || /^-[A-Za-z]*c[A-Za-z]*$/.test(words[i])) {
      return words[i + 1];
    }
  }
  return null;
}

// Heredoc bodies are data, not commands. shellCommandSegments splits on newlines, so every line of
// a heredoc fed to python, node, cat or a file was parsed as a shell segment: `env: process.env`
// inside a JavaScript object literal became a command named "env:" reading a credential store
// called "process.env", and a commit message that quoted `git push origin main` was modeled as a
// push and denied when the inspection failed. The body stays when the consumer is a shell
// (`bash <<EOF`), because then it really is commands. The credential-literal scan of the whole
// command text runs before either caller and is unaffected — a token in a heredoc is still caught.
function heredocOpeners(line) {
  const openers = [];
  let quote = "";
  for (let i = 0; i < line.length - 1; i++) {
    const ch = line[i];
    if (quote) { if (ch === quote) quote = ""; else if (quote === "\"" && ch === "\\") i++; continue; }
    if (ch === "'" || ch === "\"") { quote = ch; continue; }
    if (ch === "\\") { i++; continue; }
    // A `#` that starts a word begins a comment: `echo prep # <<EOF` opens no heredoc, and reading one
    // there dropped every later line, a `git push` included, from inspection. Reported by review.
    if (ch === "#" && (i === 0 || /[\s;&|()]/.test(line[i - 1]))) break;
    if (ch !== "<" || line[i + 1] !== "<") continue;
    if (line[i + 2] === "<") { i += 2; continue; }               // <<< herestring
    const m = /^<<(-?)\s*(?:'([^']+)'|"([^"]+)"|\\?([A-Za-z_][A-Za-z0-9_]*))/.exec(line.slice(i));
    // A quoted or escaped delimiter makes the body literal: the shell expands nothing in it.
    if (m) openers.push({ at: i, dash: m[1] === "-", tag: m[2] || m[3] || m[4], quoted: /['"\\]/.test(m[0]) });
    i++;
  }
  return openers;
}
function stripHeredocBodies(command) {
  if (!command.includes("<<")) return command;
  const lines = command.split("\n");
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    out.push(line);
    const openers = heredocOpeners(line);
    if (!openers.length) continue;
    // The consumer is the command of the segment that opens the first heredoc on the line.
    const prefix = line.slice(0, openers[0].at);
    const segments = shellSegments(prefix);
    const words = unwrapCommand(segments.length ? segments[segments.length - 1] : []);
    const consumer = words.length && !words.modelError ? commandBase(words[0]) : "";
    const isShell = SHELL_CMDS.has(consumer) || consumer === "eval";
    for (const opener of openers) {
      let j = i + 1;
      for (; j < lines.length; j++) {
        const candidate = opener.dash ? lines[j].replace(/^\t+/, "") : lines[j];
        if (candidate === opener.tag) break;
      }
      if (isShell) { for (let k = i + 1; k <= j && k < lines.length; k++) out.push(lines[k]); }
      i = Math.min(j, lines.length - 1);
    }
  }
  return out.join("\n");
}
function protectedRead(command, depth, state) {
  command = stripHeredocBodies(command);
  depth = depth || 0;
  state = state || { nodes: 0 };
  state.nodes++;
  if (depth > MAX_SHELL_DEPTH || state.nodes > MAX_SHELL_NODES) {
    return { modelError: "shell nesting is too deep or complex to inspect safely" };
  }
  const nestedCommands = new Set([
    ...commandSubstitutions(command),
    ...parenthesizedCommands(command),
  ]);
  for (const nested of nestedCommands) {
    const hit = protectedRead(nested, depth + 1, state);
    if (hit) return hit;
  }
  for (const target of inputRedirectTargets(command)) {
    if (isProtectedPath(target)) return { command: "<", path: stripQuotes(target) };
  }
  // `cd`/`pushd` is carried forward as -C so a git emitter run below inspects the repository the
  // command actually runs in, the same way gitCommands threads it for the commit and push tiers. An
  // unresolvable target only matters if an emitter has to be run afterwards.
  let chdir = "", chdirUnknown = false;
  for (const segment of shellSegments(command)) {
    // shellSegments splits into words within one command; the tagged split above governs whether a
    // directory carries forward, and an emitter run below uses whatever survived.
    const directoryChange = parseChdir(segment);
    if (directoryChange) {
      if (directoryChange.modelError) chdirUnknown = true;
      else chdir = chdir ? path.resolve(chdir, directoryChange.dir) : directoryChange.dir;
      continue;
    }
    const words = unwrapCommand(segment);
    if (words.modelError) return { modelError: words.modelError };
    for (const input of words.readInputs || []) {
      if (isProtectedPath(input)) return { command: "xargs -a", path: stripQuotes(input) };
    }
    if (!words.length) continue;
    const executable = commandBase(words[0]);
    // eval runs its joined arguments as a command line, which is the same shape as `sh -c` and is
    // why shellCommandBody already models it. The read walk gated this recursion on SHELL_CMDS
    // alone, so `eval "git show HEAD"` was treated as an unknown executable named eval: the git
    // emitter replay never ran, and a command that prints credential-bearing history was allowed.
    // The commit and push checks modeled eval already; only this tier did not.
    if (SHELL_CMDS.has(executable) || executable === "eval") {
      const body = shellCommandBody(words);
      if (body !== null) {
        const hit = protectedRead(body, depth + 1, state);
        if (hit) return hit;
      }
      continue;
    }
    if (executable === "security"
        && /^find-(generic|internet)-password$/.test(words[1] || "")
        && words.slice(2).includes("-w")) {
      return { keychain: true };
    }
    // Deny-by-default: a protected path handed to anything not known to leave contents alone
    // is treated as a read.
    //
    // git and gh are on the safe list so that `git add .env`, `git status` and `gh pr view` keep
    // working on a repository that legitimately tracks a credential store. That exemption was
    // whole-command, which made it a hole: `git show HEAD:.env` and `git cat-file -p HEAD:.env`
    // print the contents, and `gh gist create .env` uploads them, while `cat .env` was denied.
    // The subcommand decides now.
    // find takes a path without printing it — until -exec/-execdir/-ok/-okdir hand every match to
    // another command. `find . -name .env -exec cat {} +` read the store through a safe-listed name.
    if (executable === "find" && words.some((w) => /^-(exec|execdir|ok|okdir)$/.test(w))) {
      for (const arg of words.slice(1)) {
        if (isProtectedPath(arg)) return { command: "find -exec", path: stripQuotes(arg) };
      }
      continue;
    }
    if (executable === "gh") {
      for (const read of ghFileReads(words)) {
        if (isProtectedPath(read.path)) return { command: "gh " + read.option, path: stripQuotes(read.path) };
      }
      // gh is not path-safe: every positional argument is checked below like any other command's.
    }
    if (executable === "git") {
      const parsed = parseGitCommand(words);
      if (parsed) {
        // A repository alias is resolved here too, not only in the commit and push model. An alias
        // whose body is a read — `dump = show HEAD:.env` — appeared as an unknown non-builtin with
        // no path argument, so this check allowed it while the later modeling resolved it but never
        // inspected read-only output. A shell alias (!) is a command line of its own and is walked
        // as one; a plain alias is re-parsed as the git command it expands to.
        const aliasBody = gitAliasValue(parsed.globalArgs, parsed.subcommand);
        if (aliasBody) {
          const trimmed = aliasBody.trimStart();
          const expanded = trimmed.startsWith("!")
            ? trimmed.slice(1).trim()
            : "git " + [...parsed.globalArgs, trimmed, ...parsed.args].join(" ");
          if (expanded && depth < MAX_SHELL_DEPTH) {
            const hit = protectedRead(expanded, depth + 1, state);
            if (hit) return hit;
          }
          continue;
        }
        const sub = parsed.subcommand;
        if (GIT_CREDENTIAL_SUB.has(sub)) return { command: "git " + sub, credentialDump: true };
        // Message sources belong to commit and tag alone. Without this scope `-t` collided with
        // `git cat-file -t`, whose argument is a revision, not a template — the eval caught it.
        if (sub === "commit" || sub === "tag") {
        // -F/--file reads a file into the commit or tag message. The prospective-commit tier scans
        // the staged diff, not the message, so `git commit -F .env` committed the store's contents
        // with nothing to catch it. Checked before the safe-list, because commit and tag are on it.
        // The file's CONTENT is classified too: an ordinary message file holding a token is the
        // same leak, and the path check alone only catches a recognised credential store.
        for (let i = 0; i < parsed.args.length; i++) {
          const arg = parsed.args[i];
          // -t/--template reads a file into the message exactly as -F does; git fills the editor
          // with it, and a token in a template is published the same way.
          // Any prefix git accepts too (`--fil=msg.txt`, `--fil msg.txt`): only the full names were
          // read. Reported by review.
          const long = /^--([^=]+)(?:=([\s\S]*))?$/.exec(arg);
          const fileOption = !!long && long[1].length >= 2 && ("file".startsWith(long[1]) || "template".startsWith(long[1]));
          // A short cluster too (`-F.env`, `-aF .env`, `-at tpl`): the letters before F or t are flags,
          // unless one takes a value first (`-m…`, `-c…`, `-C…`). Reported by review.
          let shortValue = null;
          if (/^-[A-Za-z]/.test(arg) && !arg.startsWith("--")) {
            for (let k = 1; k < arg.length; k++) {
              const c = arg[k];
              if (c === "F" || (c === "t" && sub === "commit")) {
                shortValue = k + 1 < arg.length ? arg.slice(k + 1) : parsed.args[i + 1];
                break;
              }
              if ("mcCuS".includes(c) || !/[A-Za-z]/.test(c)) break;
            }
          }
          const value = shortValue !== null ? shortValue
            : arg === "-t" || (fileOption && long[2] === undefined) ? parsed.args[i + 1]
            : fileOption ? long[2] : null;
          if (!value) continue;
          // A file the shell names (`-F "$MSG_FILE"`) is only known when the command runs, and `~/msg.txt`
          // is the shell's home path: read literally, either was not found and passed as clean.
          // Reported by review.
          if (RUNTIME_EXPANSION_RE.test(value)) {
            deny("cannot safely inspect 'git " + sub + "': its message file (" + value + ") is named by a shell "
              + "expansion, read only when the command runs. Name the file directly.");
          }
          const clean = homeExpanded(stripQuotes(value));
          if (isProtectedPath(clean)) return { command: "git " + sub + " " + arg, path: clean };
          // Resolved against the repository this intent runs in — `git -C other commit -F msg.txt`
          // reads other's file, and other's allowlist decides, not the session's. A tracked `cd` puts
          // the command in that other repository just as `-C` does, so it has to reach resolvedRoot
          // too: `intentRoot || chdir` could never use chdir, because with no -C resolvedRoot still
          // returns the SESSION's root, which is truthy. The message file was then resolved against
          // the wrong repository — usually as missing, which reads as clean.
          const messageGlobalArgs = chdir ? ["-C", chdir, ...parsed.globalArgs] : parsed.globalArgs;
          const intentRoot = resolvedRoot(messageGlobalArgs);
          // Relative to git's working directory, not the top level: from `sub/`, `git commit -F msg.txt`
          // reads sub/msg.txt, and the top-level msg.txt the hook read was missing or clean. Reported by
          // review.
          const prefix = intentRoot ? (gitResult([...messageGlobalArgs, "rev-parse", "--show-prefix"]).stdout || "").trim() : "";
          const base = path.isAbsolute(clean) ? "." : intentRoot ? path.join(intentRoot, prefix) : (chdir || ".");
          const messageVerdict = withAllowlistRoot(intentRoot, () => classifyFileContent(path.resolve(base, clean)));
          if (messageVerdict) {
            return { command: "git " + sub + " " + arg, messageFile: clean, messageVerdict, messageRoot: intentRoot };
          }
        }
        }
        if (GIT_RUNS_CODE_SUB.has(sub)) return { command: "git " + sub, runsCode: true };
        if (GIT_TRANSPORT_SUB.has(sub)) return { command: "git " + sub, transport: true };
        // --ext-diff / --textconv make the REAL command run a repository-configured program, which
        // the inspection run cannot reproduce. Checked before the emitter replay, since replaying
        // with the option disabled proves nothing about what the user's command prints.
        if (gitRunsRepositoryProgram(parsed.args)) return { command: "git " + sub, repositoryProgram: true };
        if (gitExportsContent(sub, parsed.args)) return { command: "git " + sub, exportsContent: true };
        // `git grep -O<cmd>` / `--open-files-in-pager` runs a program on the matching files, and
        // parse-options takes `--op…` for the long name. The replay below ran it from inside the
        // hook — `git grep --open-files=./x.sh pattern` executed x.sh before any answer — and the
        // real command prints whatever that program prints. Found while auditing the hook's own
        // Git invocations for side effects.
        if (sub === "grep" && parsed.args.some((a) => /^--op/.test(a) || /^-[A-Za-z]*O/.test(a))) {
          return { modelError: "'git grep' with --open-files-in-pager runs a program whose output cannot be inspected before the command runs" };
        }
        // `git submodule foreach <command>` runs the command in every submodule; the command is
        // shell, and each submodule is a different repository. Recursing without that context
        // replayed a pathless emitter against the superproject, so `submodule foreach 'git show
        // HEAD'` passed on a clean parent while printing a submodule's credential-bearing history.
        // The body is inspected once per submodule, from that submodule's directory.
        if (sub === "submodule") {
          const each = parsed.args.indexOf("foreach");
          if (each >= 0) {
            const body = parsed.args.slice(each + 1).map(stripQuotes).join(" ");
            const listed = gitResult([...parsed.globalArgs, "submodule", "--quiet", "foreach", "echo $sm_path"]);
            if (!listed.ok) {
              return { modelError: "the submodules 'git submodule foreach' would run in cannot be "
                + "resolved before the command runs" };
            }
            const paths = listed.stdout.split("\n").map((l) => l.trim()).filter(Boolean);
            for (const subPath of paths) {
              const hit = protectedRead("cd " + shellQuote(subPath) + " && " + body, depth + 1, state);
              if (hit) return hit;
            }
            if (!paths.length) {
              const hit = protectedRead(body, depth + 1, state);
              if (hit) return hit;
            }
          }
        }
        if (GIT_PATH_SAFE_SUB.has(sub) && !gitEmitsContent(sub, parsed.args)
            && !gitPrintsMessageText(sub, parsed.args)) continue;
        // A BUILTIN in none of the tables is one this guard has never reasoned about. Falling
        // through to "arguments look clean, allow" is the blocklist posture the safe-list exists to
        // replace: `git upload-pack` streams objects and `git cvsserver` serves the repository, and
        // neither names a path. Such a name asks, which is visible and one line to fix.
        //
        // Only builtins: a user alias is not a subcommand this guard failed to model, it is a name
        // resolved elsewhere (gitCommands expands it and inspects what it expands to), and asking
        // here denied `git ci` and `git pub` outright. Also not the subcommands whose own branch
        // sits further down — difftool, stash and notes reach their handling below.
        const modeledElsewhere = gitEmitsContent(sub, parsed.args) || gitExportsContent(sub, parsed.args)
          || GIT_EMIT_SUB.has(sub) || GIT_EXPORT_SUB.has(sub) || GIT_RUNS_CODE_SUB.has(sub)
          || GIT_TRANSPORT_SUB.has(sub) || GIT_CREDENTIAL_SUB.has(sub)
          || sub === "difftool" || sub === "stash" || sub === "notes" || sub === "submodule";
        if (!modeledElsewhere && isGitBuiltin(sub)) {
          return { command: "git " + sub, unmodeled: true };
        }
        if ((sub === "stash" || sub === "notes") && !gitEmitsContent(sub, parsed.args)
            && !gitPrintsMessageText(sub, parsed.args)) continue;
        // An output option names a file this command will WRITE the diff or patch into. Skipping
        // every option before the path walk meant `git diff --output=.env HEAD` was allowed: the
        // replay was suppressed, but nothing checked where the output was going.
        for (let i = 0; i < parsed.args.length; i++) {
          const arg = parsed.args[i];
          const value = /^(-o|-O|--output|--output-directory)$/.test(arg) ? parsed.args[i + 1]
            : /^--output(-directory)?=/.test(arg) ? arg.slice(arg.indexOf("=") + 1) : null;
          if (value && isProtectedPath(stripQuotes(value))) {
            return { command: "git " + sub + " " + arg, path: stripQuotes(value) };
          }
          // Any output destination, not only one already named like a credential store. The option
          // redirects the patch into a file instead of the transcript, which suppresses the emitter
          // replay below — so `git show HEAD --output=out.patch` wrote credential-bearing history to
          // an ordinary path with nothing inspecting it. The content is the same content wherever it
          // lands; an export whose destination is not modeled fails closed, as format-patch without
          // --stdout already does.
          if (value) return { command: "git " + sub + " " + arg, exportsContent: true };
        }
        // Arguments first: `git show HEAD:.env` carries the path after a revision separator, where
        // isProtectedPath would otherwise see only "HEAD:.env" and miss it. cat-file -t/-s/-e print
        // an object's type, size or existence, not its content; the emitter run below still
        // classifies whatever they print.
        const metadataOnly = sub === "cat-file" && parsed.args.some((a) => a === "-t" || a === "-s" || a === "-e");
        for (const arg of metadataOnly ? [] : parsed.args) {
          if (arg === "--" || arg.startsWith("-")) continue;
          const candidate = /^[^\s:]+:(.+)$/.test(arg) ? arg.replace(/^[^\s:]+:/, "") : arg;
          if (isProtectedPath(candidate)) return { command: "git " + sub, path: stripQuotes(candidate) };
        }
        if (gitEmitsContent(sub, parsed.args) && !gitWritesElsewhere(parsed.args)) {
          if (chdirUnknown) return { modelError: "the directory 'git " + sub + "' runs in cannot be resolved before the command runs" };
          // An emitter driven by stdin cannot be replayed: gitResult runs with stdin "ignore", so
          // `printf 'HEAD:.env\n' | git cat-file --batch` inspected as empty output and was allowed,
          // and the real command then printed the requested blob to the transcript. Modelling the
          // upstream side of the pipe is out of scope for a pre-execution check, so these forms are
          // refused rather than replayed against a stdin that is not theirs.
          if (gitReadsStdin(parsed.args)) {
            return { command: "git " + sub, stdinDriven: true };
          }
          const globalArgs = chdir ? ["-C", chdir, ...parsed.globalArgs] : parsed.globalArgs;
          // `diff.external` and `diff.<driver>.textconv` are repository-local config, so inspecting
          // a repo with `git diff`/`git log -p` would execute a command that repo chose — before the
          // guard returns a verdict, and even when the verdict is deny. Every other diff in this file
          // already passes --no-ext-diff/--no-textconv; the emitter replay did not.
          // `-c diff.external=` covers external diff for every subcommand including the two that
          // reject the flags; the per-subcommand options add textconv where git accepts them.
          const run = gitResult([
            "--no-pager", "-c", "color.ui=never", "-c", "core.pager=cat", "-c", "diff.external=",
            ...globalArgs, sub, ...gitInspectionOptions(sub), ...parsed.args,
          ], { maxBuffer: MAX_GIT_OUTPUT, env: userGitEnv() });
          // Output is classified like a Read: the first MAX_READ_SCAN bytes, deny tier only, so
          // `git log` in a large repository is not a source of friction. An inspection that FAILS
          // must fail closed — output larger than maxBuffer, or any other error, previously fell
          // through to `continue` and the real command then streamed uninspected content to the
          // transcript. The one exception is a command that fails for its own reasons (a bad
          // revision, a path that does not exist): it emits nothing for the user either.
          // Classify whatever was printed BEFORE looking at the exit status. git emits as it walks,
          // so a command can print several commits and then fail on a missing object or a bad
          // revision later in its argument list; the real command shows that partial output to the
          // user. Keying the scan on run.ok skipped it entirely, and the exit-128 tolerance below
          // then allowed the command.
          if (run.stdout) {
            // Output past the inspectable bound is scanned in overlapping windows rather than
            // truncated: slicing at MAX_READ_SCAN classified only the prefix while the real
            // command printed everything, so a credential after the cutoff was published with the
            // hook reporting clean. The overlap keeps a hit that straddles a window boundary.
            const step = MAX_READ_SCAN - EMITTER_WINDOW_OVERLAP;
            for (let i = 0; i < run.stdout.length; i += step) {
              const r = classify(run.stdout.slice(i, i + MAX_READ_SCAN));
              if (r.verdict === "deny") return { command: "git " + sub, gitOutput: r };
              if (i + MAX_READ_SCAN >= run.stdout.length) break;
            }
          }
          if (!run.ok && !isExpectedGitAbsence(run) && run.status !== 128) {
            return { modelError: "the output of 'git " + sub + "' could not be inspected before the command runs" };
          }
        }
        continue;
      }
    }
    if (INTERPRETERS.has(executable)) {
      for (const literal of inlineCodeReads(executable, words)) {
        if (isProtectedPath(literal)) return { command: executable + " (inline code)", path: literal };
      }
    }
    if (PATH_SAFE_CMDS.has(executable)) continue;
    for (const arg of words.slice(1)) {
      if (arg === "--") continue;
      if (isProtectedPath(arg)) return { command: executable, path: stripQuotes(arg) };
    }
  }
  return null;
}

// ── Git checks ────────────────────────────────────────────────────────────────
// Shell redirections survive tokenization as ordinary words, so `git push origin HEAD 2>&1` handed
// git's argv a "2>" that parsePushArgs read as a refspec; the ref lookup failed and the fail-closed
// rule denied an entirely ordinary push. Redirections belong to the shell, not to git, and are
// dropped before the subcommand is parsed. Scope is deliberately limited to Git modelling —
// protectedRead keeps walking the unfiltered words, so a redirect target that is a credential store
// stays visible to the read tier.
// zsh's `>!`/`>>!` clobber operators are operators too, so their target is the next word.
// So are a here-string `<<<` and a heredoc `<<`/`<<-` written apart from their word: the attached
// pattern below read a bare `<<<` as self-contained, the operand `"y"` stayed behind as a Git
// argument, and commitIntent took it for a pathspec — `git commit -am x <<< "y"` and `git add -A &&
// git commit -F - <<< "msg"` inspected only a path named "y" or "msg" and allowed a token in a
// tracked file. Reported by review.
const REDIRECT_OP_RE = /^(?:\d*|&)(?:>>?[|!]?|<>?|<<<|<<-?)$/;  // `>`, `2>`, `>>`, `&>`, `<`, `<<<`, `<<`: target is the next word
const REDIRECT_ATTACHED_RE = /^(?:\d*|&)(?:>>?[|!]?|<>?)\S/;   // `2>&1`, `2>/dev/null`, `>out.log`: self-contained
function stripRedirections(words) {
  const out = [];
  for (let i = 0; i < words.length; i++) {
    const word = words[i];
    if (REDIRECT_OP_RE.test(word)) { i++; continue; }
    if (REDIRECT_ATTACHED_RE.test(word)) continue;
    out.push(word);
  }
  return out;
}
function parseGitCommand(words) {
  words = words.unwrapped ? words : unwrapCommand(words);
  if (words.modelError) {
    deny("cannot safely inspect shell wrappers: " + words.modelError
      + ". Simplify the command and retry.");
  }
  if (!words.length || commandBase(words[0]) !== "git") return null;
  // A proxy variable matters only to a push, which connects (see the subcommand check below).
  const environment = Array.isArray(words.unsafeEnvironment) ? words.unsafeEnvironment : [];
  const proxyEnvironment = environment.filter((k) => /_proxy$/i.test(k));
  const unsafeEnvironment = environment.filter((k) => !/_proxy$/i.test(k));
  if (unsafeEnvironment.length) {
    deny("cannot safely inspect Git with environment override '"
      + unsafeEnvironment[0] + "'. Run the Git command without changing its execution environment.");
  }
  const globalArgs = [];
  const gitChdirs = Array.isArray(words.gitChdirs) ? words.gitChdirs : [];
  for (const directory of gitChdirs) globalArgs.push("-C", directory);
  let i = 1;
  const globalValueOptions = GIT_GLOBAL_VALUE_OPTIONS;
  const argv = stripRedirections(words);
  while (i < argv.length && argv[i].startsWith("-")) {
    const option = argv[i++];
    globalArgs.push(option);
    if (globalValueOptions.has(option) && i < argv.length) globalArgs.push(argv[i++]);
  }
  if (i >= argv.length) return null;
  if (proxyEnvironment.length && argv[i] === "push") {
    deny("git push with '" + proxyEnvironment[0] + "' connects through a proxy the push check cannot reproduce, so what the "
      + "remote holds cannot be read reliably. Set the proxy in the repository's configuration instead.");
  }
  // `--exec-path=<dir>` makes git run its helpers from that directory, and the hook replays the
  // command's global options in its own calls (an `add` simulation runs a configured filter's program
  // from there) before any verdict. Reported by review.
  if (globalArgs.some((a) => a === "--exec-path" || a.startsWith("--exec-path="))) {
    deny("cannot safely inspect 'git " + argv[i] + "' with --exec-path, which runs git's own programs from a "
      + "directory the command chooses. Run the Git command without it.");
  }
  const program = programConfigOverride(globalArgs);
  if (program.refused) {
    deny("cannot safely inspect Git with configuration override '" + program.refused + "', which runs a "
      + "program. Run the Git command without the override.");
  }
  // An alias defined in the dropped include file cannot be resolved without it; a builtin needs
  // nothing from it.
  if (program.include && !isGitBuiltin(argv[i])) {
    deny("cannot safely inspect 'git " + argv[i] + "' with configuration override '" + program.include
      + "': it may be an alias that file defines, which this guard does not read. Run the Git command "
      + "without the override.");
  }
  // Nor can a builtin that stages be modelled without it when the file defines a clean filter
  // `.gitattributes` names, which decides the staged bytes: `git -c include.path=f.conf commit -am
  // x` was inspected against the clean worktree text and allowed, while the real commit staged the
  // token f.conf's filter printed. Reported by review. The file is read, not assumed: denying every
  // command outside the read-only list refused `fetch`, `stash list`, `remote -v` and a commit whose
  // include only sets user.email, none of which a filter-free file changes.
  if (program.includes.length && !INDEX_NEUTRAL_SUBCOMMANDS.has(argv[i])) {
    for (const include of program.includes) {
      const problem = includeLineProblem(include.value) || includedFilterProblem(include.value, argv[i]);
      if (problem) {
        deny("cannot safely inspect 'git " + argv[i] + "' with configuration override '" + include.shown
          + "': " + problem + ". Run the Git command without the override.");
      }
    }
  }
  return { globalArgs: program.globalArgs, subcommand: argv[i], args: argv.slice(i + 1), viaXargs: !!words.viaXargs,
    programOverrides: program.dropped.filter((p) => p.kind) };
}
// Settings that make the git commands this hook runs — index refreshes, diffs, blob reads, log
// replays — execute a program. The hook replays a command's global options when it models it, so
// `git -c core.fsmonitor=./x.sh add f && git commit` ran x.sh from inside the hook, before any
// answer and even when the verdict was deny. Found while auditing the hook's own Git invocations
// for side effects. Transport settings (core.sshCommand, credential helpers) are not listed: the one
// command the hook runs that opens a connection, a push's `git ls-remote` (remoteState), gets only the
// location options and literal connection settings, never these. Nor are external diff drivers (diff.external,
// diff.<driver>.command): every diff the hook runs passes --no-ext-diff, and the log family never
// runs one by default, so `git -c diff.external=… commit` stays inspectable.
//
// Refusing the user's command for them denied every Git command carrying one, read-only ones
// included: `git -c include.path=~/.gitconfig-work log -1`, `git -c diff.swift.textconv=cat diff`,
// `git -c gpg.ssh.program=…/op-ssh-sign commit -S -m x`. Reported by review. The risk was only ever
// the HOOK's own Git calls running the program, so these overrides are now DROPPED from the global
// options the hook replays and the user's command is inspected without them: fsmonitor, textconv and
// signing never change what is staged or committed, only how git refreshes, displays or signs it,
// and an included file is dropped (an alias it might define, and a command that stages under one
// defining a content filter, is refused in parseGitCommand). The
// hook's diffs already pass --no-ext-diff/--no-textconv and its simulated commands turn fsmonitor
// off, so repository-configured programs stay off as before. Clean/smudge/process filters are
// still refused: they decide the bytes that are staged (clean) or written to the worktree a later
// add stages (smudge), which the hook can only learn by running them.
// A subsection can hold any character, a line break or U+2028 included, which `.` does not match: a `-c` filter
// named with one was neither refused nor dropped from the hook's own git calls. Reported by review.
const PROGRAM_CONFIG_RE = /^(core\.fsmonitor|diff\.[\s\S]+\.textconv|filter\.[\s\S]+\.(clean|smudge|process)|gpg\.program|gpg\.[\s\S]+\.program|include\.path|includeif\.[\s\S]+\.path)$/;
const CONTENT_PROGRAM_CONFIG_RE = /^filter\.[\s\S]+\.(clean|smudge|process)$/;
// { globalArgs: the options without the dropped overrides, refused: the override that denies, or
// "", include: the first dropped include override, or "", includes: every dropped include override
// as { shown, value: the file a literal -c names, or null } }.
function programConfigOverride(globalArgs) {
  const kept = [];
  const includes = [];
  const dropped = [];
  let include = "";
  for (let i = 0; i < globalArgs.length; i++) {
    const start = i;
    let setting = null;
    if (globalArgs[i] === "-c" && i + 1 < globalArgs.length) setting = globalArgs[++i];
    else if (globalArgs[i].startsWith("--config-env=")) setting = globalArgs[i].slice("--config-env=".length);
    else if (globalArgs[i] === "--config-env" && i + 1 < globalArgs.length) setting = globalArgs[++i];
    const keep = () => kept.push(...globalArgs.slice(start, i + 1));
    if (setting === null) { keep(); continue; }
    const unquoted = stripQuotes(setting);
    const key = unquoted.split("=")[0];
    // Section and variable names are case-insensitive; a subsection is not, but lowering it only
    // widens the match.
    if (!PROGRAM_CONFIG_RE.test(key.toLowerCase())) { keep(); continue; }
    const literal = globalArgs[start] === "-c";
    // A boolean value runs nothing: `-c core.fsmonitor=false` (a common way to silence a slow
    // monitor) turns the hook off, and `true` selects the built-in daemon, not a program. Only a
    // literal `-c` value is known here; --config-env names an environment variable whose value is
    // read at run time, so it stays refused. Reported by review.
    const eq = unquoted.indexOf("=");
    if (literal && eq >= 0 && /^core\.fsmonitor$/i.test(key)
        && /^(false|true|0|1|yes|no|on|off)$/i.test(unquoted.slice(eq + 1))) { keep(); continue; }
    // An EMPTY value runs nothing either: it switches the program off. The standard way to clone
    // without LFS, `git -c filter.lfs.smudge= -c filter.lfs.process= -c filter.lfs.required=false
    // clone …`, was denied for "running a program". Reported by review. Only `key=` with nothing
    // after it counts — `-c key` without `=` means true, which is a program name to these settings.
    // (filter.<driver>.required is a boolean and never matched.) A non-empty value is still refused
    // whatever it is, gpg.program=gpg2 included: every `git log` the hook runs (inherited messages,
    // pushed history) honours log.showSignature from the same config and would run it — so it is
    // dropped from those calls (above).
    if (literal && eq >= 0 && unquoted.slice(eq + 1) === "") { keep(); continue; }
    // A program's or an include's key is shown without its driver name or condition: an alias can carry
    // the `-c` (programSettingKey).
    const shown = (literal ? "-c " : "") + programSettingKey(key);
    if (CONTENT_PROGRAM_CONFIG_RE.test(key.toLowerCase())) return { globalArgs, refused: shown, include: "", includes: [] };
    if (/^include(if\.[\s\S]+)?\.path$/i.test(key)) {
      include = include || shown;
      // The file a literal `-c` names; --config-env names it through a variable read at run time.
      includes.push({ shown, value: literal && eq >= 0 ? unquoted.slice(eq + 1) : null });
    } else {
      // Kept for the push tier: the real command runs it (see configuredStatePrograms).
      dropped.push({ name: shown, kind: configuredProgramKind(key, literal ? (eq >= 0 ? unquoted.slice(eq + 1) : "true") : null) });
    }
  }
  return { globalArgs: kept, refused: "", include, includes, dropped };
}
// Whether a shell word could expand to git: read as a pattern (an expansion is anything, a glob its
// match, a brace list its alternatives), it matches git or a usual path to it. A word that is only an
// expansion (`$X`, `${PYTHON:-python3}`, `"$1"`) could be any command and is left to the variable rule,
// as before, unless its default value names git (`${G:-git}`).
const GIT_PATHS = ["git", "/usr/bin/git", "/usr/local/bin/git", "/opt/homebrew/bin/git",
  "/Applications/Xcode.app/Contents/Developer/usr/bin/git", "/Library/Developer/CommandLineTools/usr/bin/git"];
function expandedGitWord(word) {
  // An ANSI-C escape (`$'\x67it'`, which the tokenizer may already have unquoted) spells its letters
  // only when the shell decodes it.
  if (/\\(x[0-9a-fA-F]|u[0-9a-fA-F]|U[0-9a-fA-F]|[0-7])/.test(word)) {
    const decoded = word.replace(/^\$?'?|'$/g, "").replace(/\\x([0-9a-fA-F]{1,2})|\\u([0-9a-fA-F]{1,4})|\\U([0-9a-fA-F]{1,8})|\\([0-7]{1,3})/g,
      (m, x, u, U, o) => String.fromCodePoint(parseInt(x || u || U || o, x || u || U ? 16 : 8)));
    if (GIT_PATHS.some((p) => p.toLowerCase() === decoded.toLowerCase())) return true;
  }
  if (!/[$`*?[{]/.test(word)) return false;
  const lit = (c) => c.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  let source = "", literal = false, quoted = false, globbed = false;
  const defaults = [];
  for (let i = 0; i < word.length; i++) {
    const c = word[i];
    if (c === "'" && !quoted) {
      const end = word.indexOf("'", i + 1);
      const text = word.slice(i + 1, end < 0 ? word.length : end);
      source += lit(text); literal = literal || text.length > 0; i = end < 0 ? word.length : end;
    } else if (c === '"') quoted = !quoted;
    else if (c === "\\") { if (i + 1 < word.length) { source += lit(word[++i]); literal = true; } }
    else if (c === "$" && word[i + 1] === "'") {
      // ANSI-C quoting (`$'\x67it'`) can spell anything.
      const end = word.indexOf("'", i + 2); source += ".*"; i = end < 0 ? word.length : end; literal = true;
    } else if (c === "$" || c === "`") {
      source += ".*";
      if (word[i + 1] === "{") {
        const end = word.indexOf("}", i);
        const body = word.slice(i + 2, end < 0 ? word.length : end);
        const d = /^[A-Za-z_][A-Za-z0-9_]*:?[-=+?](.*)$/.exec(body);
        if (d) defaults.push(d[1]);
        i = end < 0 ? word.length : end;
      } else if (word[i + 1] === "(") {
        let depth = 0, j = i + 1;
        for (; j < word.length; j++) { if (word[j] === "(") depth++; else if (word[j] === ")" && --depth === 0) break; }
        i = j;
      } else if (c === "`") { const end = word.indexOf("`", i + 1); i = end < 0 ? word.length : end; }
      else if (/[0-9@*#?!$-]/.test(word[i + 1] || "")) i++;
      else while (i + 1 < word.length && /[A-Za-z0-9_]/.test(word[i + 1])) i++;
    } else if (!quoted && c === "*") { source += ".*"; globbed = true; }
    else if (!quoted && c === "?") { source += "."; globbed = true; }
    else if (!quoted && c === "[") { const end = word.indexOf("]", i + 1); source += "."; i = end < 0 ? word.length : end; globbed = true; }
    else if (!quoted && c === "{" && /^\{[^{}]*,[^{}]*\}/.test(word.slice(i))) {
      const end = word.indexOf("}", i);
      source += "(?:" + word.slice(i + 1, end).split(",").map(lit).join("|") + ")"; i = end; literal = true;
    } else { source += lit(c); literal = true; }
  }
  // A word of glob characters only (`???` beside a file named git) is a pattern too. Reported by review.
  if (!literal && !globbed) return defaults.some((d) => GIT_PATHS.includes(stripQuotes(d)) || /(^|\/)git$/i.test(stripQuotes(d)));
  // Run with a deadline: the pattern is the command's, and `*?*?…*?x` backtracked for minutes against
  // the longer paths, past the hook's timeout, which fails open. A timeout counts as git. Reported by
  // review.
  source = source.replace(/(?:\.\*)+/g, ".*");
  if (!expandedGitContext) {
    expandedGitContext = vm.createContext({});
    expandedGitScript = new vm.Script("(() => { const re = new RegExp(__source, 'i'); return __paths.some((p) => re.test(p)); })()");
  }
  Object.assign(expandedGitContext, { __source: "^" + source + "$", __paths: GIT_PATHS });
  // Under the hook's regex deadline too: thousands of such words at 50 ms each could add up past the
  // host's timeout. Spent, a word counts as git. Reported by review.
  const left = hookRegexTimeLeft();
  if (left <= 0) return true;
  try {
    return expandedGitScript.runInContext(expandedGitContext, { timeout: Math.max(1, Math.min(50, left)) }) === true;
  } catch (e) {
    return true;
  }
}
var expandedGitContext = null, expandedGitScript = null;
// The cheap gate in front of the commit and push model: some word of the line could expand to git.
// Where the word sits is the model's to decide. A quoted heredoc's body and single-quoted strings are
// text, not words.
function lineMayExpandToGit(line) {
  const text = line.replace(/<<-?\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n[\s\S]*?\n[ \t]*\2[ \t]*(?=\n|$)/g, "\n");
  return (text.match(/[^\s;&|()<>]+/g) || []).some((w) => !/^'[^']*'$/.test(w) && expandedGitWord(w));
}
// The Bash command line being judged, for includeLineProblem. Null outside hook mode.
let hookCommandLine = null;
// Why an include file read now may not be the file Git reads when the command runs. The file is
// read when the hook runs, Git reads it when the command reaches it, and anything run before that
// can write it: `printf '[filter …]' >> work.conf && git -c include.path=work.conf commit -am x` was
// read clean and allowed, then committed what the appended filter printed, and so was a file the
// include itself includes. Found while reviewing the read-the-file fix. So the file is trusted only
// when the Git command is the whole command line — one command, no substitution, no subshell, and
// the include spelled in it rather than supplied by an alias or wrapper. A redirection on the Git
// command itself can only truncate the file, never add a filter to it.
function includeLineProblem(value) {
  const line = hookCommandLine;
  if (line === null || value === null) return "the command line that supplies it is not known";
  // Every word in one simple command: a subshell counted as one segment, so
  // `(git -c include.path=w status; printf … >> w; git -c include.path=w commit -am x)` looked alone.
  const words = shellTokens(line).words;
  const alone = words.length > 0 && words.every((w) => w.seg === words[0].seg)
    && !/\$\(|`|[<>]\(/.test(line) && commandBase(stripQuotes(words[0].raw)) === "git"
    && line.includes(value);
  return alone ? "" : "the command line runs other commands, or supplies the override through one, "
    + "and could change the file before Git reads it";
}
// Why a dropped include file cannot be dropped for a command that stages: the content filter it
// defines, or the reason its settings cannot be read without running anything. "" when it defines
// no filter. `git config --file … --includes --show-origin` reads the file and any file it includes
// unconditionally, names the file each setting came from, and runs nothing. A conditional include
// inside it is followed when its condition holds for the repository the hook runs in (`onbranch:`,
// `gitdir:` and `hasconfig:` are all evaluated by `git config --file` inside a repository), but the
// command may run against another (`git -C …`, a different cwd, a branch it switches to first), so
// what the condition adds THERE is unknown and the include is refused. A file that does not exist —
// the named one or one it includes — is skipped by Git, but only until something creates it, so it
// is refused too. Only a regular file is read: a FIFO at the path exists, and `git config --file`
// on it blocked until the hook timeout (where the guard fails open) on what its writer sent first,
// not what Git would read. Reported by review. A relative path on the command line is refused by
// Git itself ("relative config includes must come from files"), so it changes nothing staged.
// Every filter setting is refused, an empty one and Git LFS's too: an empty `clean =` switches off
// a filter the repository defines, so the real commit staged the raw token while the modelled one
// ran the sanitizing filter, and a value that starts `git-lfs clean` can go on to run anything
// (`git-lfs clean >/dev/null; sh emit.sh`). Both were allowed and committed the token. Reported by
// review.
// Git expands `~/` and `~user/` in an include path. Only `~/` was expanded here, so `~user/f.conf`
// fell through as a relative path that "changes nothing staged" and a filter it defined was run by
// the real commit. Reported by review. The current user's own name is expanded; another user's home
// needs a password-database lookup Node does not offer, so null is returned and the include refused.
function expandIncludePath(file, base) {
  if (file === "~" || file.startsWith("~/")) return path.join(os.homedir(), file.slice(1));
  const user = /^~([^/]+)(\/.*)?$/.exec(file);
  if (user) {
    let me = "";
    try { me = os.userInfo().username; } catch (e) { me = ""; }
    return me && user[1] === me ? path.join(os.homedir(), user[2] || "") : null;
  }
  return base && !path.isAbsolute(file) ? path.join(base, file) : file;
}
// "file", "missing", or "other" (a FIFO, a directory, a socket) for a path Git would read.
function includeFileKind(file) {
  try { return fs.statSync(file).isFile() ? "file" : "other"; } catch (e) { return "missing"; }
}
// The same command is parsed more than once per run (to classify it, then to model it), and each
// parse read every include override again: one include on a `stash` cost three `git config --file`
// runs, a repeated override six. Reported by review. The file cannot change while the hook runs —
// the hook decides before the command does — so each value's answer is kept for the process.
const includedFilterAnswers = new Map();
const PUBLISHING_SUBCOMMANDS = new Set(["push", "send-pack"]);
function includedFilterProblem(value, subcommand) {
  if (value === null) return "its file is named by an environment variable, read only when the command runs";
  // `-c include.path="$HOME/f.conf"`: the shell expands it, and the literal read as relative was never
  // checked. Reported by review.
  if (RUNTIME_EXPANSION_RE.test(value)) return "its file is named by a shell expansion, read only when the command runs";
  const publishes = PUBLISHING_SUBCOMMANDS.has(subcommand);
  const memo = (publishes ? "push" : "stage") + "\0" + value;
  if (!includedFilterAnswers.has(memo)) includedFilterAnswers.set(memo, readIncludedFilterProblem(value, publishes));
  return includedFilterAnswers.get(memo);
}
function readIncludedFilterProblem(value, publishes) {
  const file = expandIncludePath(stripQuotes(value), "");
  if (file === null) return "its file is in another user's home directory, which this guard cannot locate";
  if (!path.isAbsolute(file)) return "";
  const kind = includeFileKind(file);
  if (kind === "missing") return "its file does not exist yet, and whatever creates it decides what Git reads";
  if (kind === "other") return "its file is not a regular file, so what Git reads from it cannot be known now";
  const listed = gitResult(["config", "--file", file, "--includes", "--show-origin", "--null", "--list"], { timeout: 5000 });
  if (!listed.ok) return "its file could not be read without running Git with it";
  const fields = listed.stdout.split("\0");
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const origin = fields[i].replace(/^file:/, "");
    const entry = fields[i + 1];
    const newline = entry.indexOf("\n");
    const key = (newline >= 0 ? entry.slice(0, newline) : entry).toLowerCase();
    const setting = newline >= 0 ? entry.slice(newline + 1) : null;
    // A key is shown by its kind, never its subsection: the file is text the command does not show.
    const shownKey = programSettingKey(key);
    if (/^includeif\.[\s\S]+\.path$/.test(key)) {
      return "the file has a conditional include ('" + shownKey + "') whose settings this guard cannot evaluate";
    }
    if (key === "include.path" && setting) {
      const nested = expandIncludePath(setting, path.dirname(origin));
      if (nested === null) return "the file includes one in another user's home directory, which this guard cannot locate";
      const nestedKind = includeFileKind(nested);
      if (nestedKind === "missing") return "the file includes one that does not exist yet, and whatever creates it decides what Git reads";
      if (nestedKind === "other") return "the file includes one that is not a regular file, so what Git reads from it cannot be known now";
    }
    if (CONTENT_PROGRAM_CONFIG_RE.test(key)) {
      return "the file defines '" + shownKey + "', a filter that decides what is staged, which this guard "
        + "can only learn by running it";
    }
    // A signer the file names writes its output into the commit's signature, and the include is gone
    // from the args the signer check reads: `git -c include.path=f.conf commit -S` ran a custom
    // gpg.program unchecked. Only the usual signers pass. Reported by review.
    if ((/^gpg\.(.+\.)?program$/.test(key) && !knownProgram(setting || "", KNOWN_SIGNERS, [""]))
        || (key === "gpg.ssh.defaultkeycommand" && !knownProgram(setting || "", new Set(["ssh-add"]), [" -L"]))) {
      return "the file sets '" + shownKey + "', a signing program other than the usual ones, whose output the commit "
        + "records unread";
    }
    // A push is modelled against the remote the local config names; a key that reroutes it sends
    // the real push where different commits are new. Allowed for a commit, which goes nowhere.
    if (publishes && INCLUDE_ROUTING_KEY_RE.test(key)) {
      return "the file sets '" + shownKey + "', which decides where a push goes, and the push is modelled "
        + "without the file";
    }
    if (!INCLUDE_SAFE_KEY_RE.test(key)) {
      return "the file sets '" + shownKey + "', which can change what Git stages or runs before it commits, "
        + "and the command is modelled without the file";
    }
  }
  return "";
}
// With the transport programs, which can send the push to another repository (see ROUTING_CONFIG_KEY_RE).
const INCLUDE_ROUTING_KEY_RE = /^(?:(?:remote|branch|url|push)\.|core\.(?:sshcommand|gitproxy)$)/i;
// The keys an include file may set and still be dropped from the modelled command: identity,
// signing, credentials, transport, display, aliases (a builtin is never an alias) and line-ending
// conversion, none of which changes the bytes a command stages or runs a program before it commits.
// Checking for filters alone was not enough: `core.attributesFile` named an attributes file that
// assigned a filter the REPOSITORY config defines, so the real commit ran it and the modelled one
// did not, and the token was committed under an allow; `core.symlinks=false` stages a link's target
// content, `core.hooksPath` and `core.editor` run a program before the commit exists, and
// `core.worktree` reads another directory. Found while checking the filter fix. So the file fails
// closed: a key outside this list is named and refused, and the user runs the command without the
// override. `include.path` is here because the file it names was followed and checked above. No
// `filter.*` key is: `filter.<x>.required = false` lets a sanitizing filter that fails commit the raw
// bytes, and the commands are refused above. Reported by review.
const INCLUDE_SAFE_KEY_RE = new RegExp("^(?:"
  + "user\\.|credential\\.|gpg\\.|commit\\.gpgsign$|tag\\.gpgsign$|tag\\.forcesignannotated$"
  + "|url\\.|http\\.|https\\.|push\\.|pull\\.|fetch\\.|remote\\.|branch\\.|color\\.|alias\\."
  + "|init\\.|log\\.|format\\.|pretty\\.|advice\\.|help\\."
  + "|core\\.(?:pager|autocrlf|eol|safecrlf|sshcommand|excludesfile|quotepath|commentchar|abbrev)$"
  + "|include\\.path$"
  + ")");
let gitBuiltinNames = null;
function isGitBuiltin(name) {
  if (!gitBuiltinNames) {
    const listed = gitResult(["--list-cmds=builtins"]);
    if (!listed.ok) denyGitModelFailure("the Git command table", listed);
    gitBuiltinNames = new Set(listed.stdout.split(/\s+/).filter(Boolean));
  }
  return gitBuiltinNames.has(name);
}
function gitAliasValue(globalArgs, name) {
  if (isGitBuiltin(name)) return "";
  const result = gitResult([...globalArgs, "config", "--get", "alias." + name]);
  if (result.ok) return result.stdout.replace(/\n$/, "");
  if (isExpectedGitAbsence(result)) return "";
  denyGitModelFailure("Git alias '" + name + "'", result);
}
function aliasWords(value) {
  const words = [];
  let word = "", started = false, quote = "";
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (quote) {
      if (ch === quote) { quote = ""; continue; }
      if (ch === "\\" && quote === "\"" && i + 1 < value.length) {
        word += value[++i];
      } else {
        word += ch;
      }
      started = true;
      continue;
    }
    if (ch === "'" || ch === "\"") { quote = ch; started = true; continue; }
    if (ch === "\\" && i + 1 < value.length) {
      word += value[++i];
      started = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (started) words.push(word);
      word = ""; started = false;
      continue;
    }
    word += ch;
    started = true;
  }
  if (quote) return { error: "contains an unterminated quote" };
  if (started) words.push(word);
  if (!words.length) return { error: "expands to an empty command" };
  return { words };
}
function shellQuote(word) {
  return "'" + String(word).replace(/'/g, "'\\''") + "'";
}
function resolveGitIntent(intent, depth, state, aliasStack) {
  const value = gitAliasValue(intent.globalArgs, intent.subcommand);
  if (!value) return [intent];
  if (aliasStack.includes(intent.subcommand)) {
    deny("cannot safely inspect Git alias cycle "
      + [...aliasStack, intent.subcommand].join(" -> ") + ". Remove the cycle and retry.");
  }
  if (aliasStack.length >= MAX_ALIAS_DEPTH) {
    deny("cannot safely inspect Git alias '" + intent.subcommand
      + "' because alias expansion is too deep. Simplify the alias chain and retry.");
  }
  const nextStack = [...aliasStack, intent.subcommand];
  const trimmedValue = value.trimStart();
  if (trimmedValue.startsWith("!")) {
    const body = trimmedValue.slice(1).trim();
    if (!body) {
      deny("cannot safely inspect empty shell Git alias '" + intent.subcommand + "'.");
    }
    if (/[$`]|\beval\b|\b(?:function\s+)?[A-Za-z_][A-Za-z0-9_]*\s*\(\s*\)\s*\{/.test(body)) {
      deny("cannot safely inspect shell Git alias '" + intent.subcommand
        + "' because it uses dynamic shell expansion or a function. Run the expanded command directly.");
    }
    // A shell alias whose body is an external program is unmodelable: `publish = !publish-helper`
    // has no protected path and no Git intent, while the helper can commit or push with nothing
    // scanned. An alias that invokes git (directly or through a shell) is modeled below.
    if (!/(^|[\s;&|(])git(\s|$)/.test(body) && !SHELL_CMDS.has(commandBase(shellSegments(body)[0] ? shellSegments(body)[0][0] || "" : ""))) {
      deny("cannot safely inspect shell Git alias '" + intent.subcommand
        + "' because its body runs an external program whose Git operations cannot be modeled. "
        + "Run the expanded command directly.");
    }
    const expanded = body + (intent.args.length ? " " + intent.args.map(shellQuote).join(" ") : "");
    const read = protectedRead(expanded, depth + 1, state);
    if (read && read.modelError) {
      deny("cannot safely inspect shell Git alias '" + intent.subcommand + "': "
        + read.modelError + ". Simplify the alias and retry.");
    }
    if (read && read.keychain) deny("shell Git alias '" + intent.subcommand + "' would dump a keychain password.");
    if (read && read.path) {
      deny("shell Git alias '" + intent.subcommand + "' would print credential store '"
        + read.path + "'.");
    }
    return gitCommands(expanded, depth + 1, state, nextStack, intent.globalArgs);
  }
  const parsedAlias = aliasWords(value);
  if (parsedAlias.error) {
    deny("cannot safely inspect Git alias '" + intent.subcommand + "': "
      + parsedAlias.error + ". Simplify the alias and retry.");
  }
  const expanded = parseGitCommand([
    "git", ...intent.globalArgs, ...parsedAlias.words, ...intent.args,
  ]);
  if (!expanded) {
    deny("cannot safely inspect Git alias '" + intent.subcommand
      + "' because its expansion is not a Git command. Run the expanded command directly.");
  }
  expanded.viaXargs = intent.viaXargs;
  expanded.programOverrides = [...(intent.programOverrides || []), ...expanded.programOverrides];
  return resolveGitIntent(expanded, depth + 1, state, nextStack);
}
// The line as the shell reads it before splitting: a backslash-newline outside single quotes is
// removed, and a comment (an unquoted `#` that starts a word) is dropped to its newline. The hook
// split the raw text, so after `&& \` the next line's git push or commit was a word beginning with
// the backslash and was never inspected, and a comment ending in a backslash or holding a quote
// swallowed the line after it (`true # note \`). Reported by review.
// The line as the shell reads it before splitting, plus the first comment that holds shell syntax.
// Quotes, `$'…'`, `$(…)`, `${…}` and backticks are tracked on a stack, since a quote nested in a
// substitution (`echo "$(echo " #")"`, `"${X:-"a #b"}"`) does not close the outer one. A comment
// starts only at an unescaped word boundary: an escaped space (`foo\ #`) and a joined continuation
// (`x\` newline `#`) keep the word going. The single-flag version lost all four and discarded the
// git push or commit after them, which the shell still runs. Reported by review. A comment whose
// text holds a quote, a backtick, `)`, `;`, `&` or `|` is reported, and the caller refuses the line
// rather than guess where the shell ends it.
function scanShellLine(command) {
  let out = "";
  const stack = [];
  let boundary = true;
  let unsafeComment = "";
  const n = command.length;
  for (let i = 0; i < n; i++) {
    const ch = command[i];
    const top = stack.length ? stack[stack.length - 1] : "";
    if (top === "'") { out += ch; if (ch === "'") stack.pop(); continue; }
    if (top === "$'") {
      out += ch;
      if (ch === "\\" && i + 1 < n) out += command[++i];
      else if (ch === "'") stack.pop();
      continue;
    }
    if (ch === "\\" && command[i + 1] === "\n") { i++; continue; }
    if (ch === "\\" && command[i + 1] === "\r" && command[i + 2] === "\n") { i += 2; continue; }
    if (ch === "\\" && i + 1 < n) { out += ch + command[++i]; boundary = false; continue; }
    const opensSubstitution = ch === "$" && (command[i + 1] === "(" || command[i + 1] === "{");
    if (top === "\"" || top === "${") {
      if (opensSubstitution) { out += ch + command[i + 1]; stack.push(ch + command[++i]); continue; }
      out += ch;
      if (ch === "`") stack.push("`");
      else if (top === "\"" && ch === "\"") stack.pop();
      else if (top === "${" && ch === "}") stack.pop();
      else if (top === "${" && (ch === "\"" || ch === "'")) stack.push(ch);
      continue;
    }
    // Shell code: the top level, inside `$(…)` or inside backticks.
    if (ch === "#" && boundary) {
      let j = i;
      while (j + 1 < n && command[j + 1] !== "\n") j++;
      const comment = command.slice(i, j + 1);
      // Only a comment that could hide a git step matters: one whose text names git. An English
      // comment with an apostrophe (`git status # what's changed`) was refused. Found by review.
      // `git` as a word: "GitHub" or "legitimate" in an ordinary comment refused the line. Reported by
      // review.
      if (!unsafeComment && /['"`);&|]/.test(comment) && /(^|[^A-Za-z0-9_-])git([^A-Za-z0-9_-]|$)/i.test(comment)) unsafeComment = comment;
      i = j;
      continue;
    }
    if (opensSubstitution) {
      out += ch + command[i + 1];
      stack.push(ch + command[++i]);
      boundary = command[i] === "(";
      continue;
    }
    out += ch;
    if (ch === "'") { stack.push(command[i - 1] === "$" ? "$'" : "'"); boundary = false; continue; }
    if (ch === "\"") { stack.push("\""); boundary = false; continue; }
    // An opening backtick starts a command (a word boundary); a closing one ends a substitution
    // inside a word, which goes on: `` `true`#x `` is one word, not a comment. Found by review.
    if (ch === "`") { if (top === "`") { stack.pop(); boundary = false; } else { stack.push("`"); boundary = true; } continue; }
    if (ch === ")" && top === "$(") { stack.pop(); boundary = false; continue; }
    boundary = /[\s;&|()<>]/.test(ch);
  }
  return { text: out, unsafeComment };
}
function shellLineText(command) { return scanShellLine(command).text; }
function gitCommands(command, depth, state, aliasStack, inheritedGlobalArgs) {
  {
    const scanned = scanShellLine(stripHeredocBodies(command));
    if (scanned.unsafeComment) {
      deny("cannot safely inspect Git operations: the comment `" + mask(scanned.unsafeComment.slice(0, 60)) + "` holds shell "
        + "syntax, so where the shell ends it cannot be known before the command runs. Remove the comment and retry.");
    }
    command = scanned.text;
  }
  depth = depth || 0;
  state = state || { nodes: 0 };
  aliasStack = aliasStack || [];
  inheritedGlobalArgs = inheritedGlobalArgs || [];
  state.nodes++;
  if (depth > MAX_SHELL_DEPTH || state.nodes > MAX_SHELL_NODES) {
    deny("cannot safely inspect Git operations because shell nesting is too deep or complex. "
      + "Split the command into simpler steps and retry.");
  }
  const commands = [];
  // An intent the line runs directly, not inside a substitution, subshell, `sh -c` body or shell alias
  // (see checkPushedSources).
  // Each intent also carries the first change to git's environment made earlier in the line, if any
  // (changesGitEnvironment), for the commit and push tiers to refuse.
  const tag = (intents) => {
    for (const c of intents) {
      if (c.direct === undefined) c.direct = depth === 0;
      if (c.envChange === undefined) c.envChange = state.envChange || "";
    }
    return intents;
  };
  // `cd`/`pushd` in an earlier segment changes the repository every later segment operates on.
  // Without this, `cd other-repo && git commit` was inspected against the session's cwd — a
  // clean index there passed while the credential sat staged in the repo actually committed to.
  // Segments run in order, so carrying the directory forward mirrors the shell, and it is
  // threaded in as `-C <dir>`, reusing the already-modeled `git -C` path.
  let chdir = "";
  for (const { text: segment, separator } of shellCommandSegmentsTagged(command)) {
    // A `cd` governs later segments only when it ran in this shell. A segment ended by a bare `&`
    // ran in a background subshell whose directory never reaches the next command, and one ended by
    // `||` runs only when its predecessor failed. Either way the modeled directory would point at a
    // repository the command never touches, so it is dropped.
    //
    // `&&` keeps the directory: `cd other && git commit` is the ordinary form, and the commit runs
    // only if the cd succeeded, so modeling it is exactly right. The residue is a cd that is itself
    // guarded (`false && cd other; git commit`), where whether it ran depends on a runtime status
    // this check cannot see — and treating that as unmodelable would deny the common form too.
    if (separator === "&" || separator === "||") chdir = "";
    if (!state.envChange && changesGitEnvironment(segment)) state.envChange = segment.trim();
    const segmentGlobalArgs = chdir ? [...inheritedGlobalArgs, "-C", chdir] : inheritedGlobalArgs;
    const nestedCommands = new Set([
      ...commandSubstitutions(segment),
      ...parenthesizedCommands(segment),
    ]);
    for (const nested of nestedCommands) {
      // A subshell's `cd` does not outlive it, so nested commands inherit the current
      // directory but cannot change it for later segments.
      commands.push(...gitCommands(nested, depth + 1, state, aliasStack, segmentGlobalArgs));
    }
    const parsedSegments = shellSegments(segment);
    const directoryChange = parsedSegments.length ? parseChdir(parsedSegments[0]) : null;
    if (directoryChange) {
      if (directoryChange.modelError) {
        deny("cannot safely inspect Git after '" + directoryChange.modelError
          + "', whose target directory cannot be resolved before the command runs. "
          + "Use 'git -C <dir> …' instead, or run the Git step as its own command.");
      }
      chdir = chdir ? path.resolve(chdir, directoryChange.dir) : directoryChange.dir;
      continue;
    }
    const words = unwrapCommand(parsedSegments.length ? parsedSegments[0] : []);
    if (words.modelError) {
      deny("cannot safely inspect shell wrappers: " + words.modelError
        + ". Simplify the command and retry.");
    }
    const shellBody = shellCommandBody(words);
    if (shellBody !== null) {
      if ((words.gitChdirs && words.gitChdirs.length)
          || (words.unsafeEnvironment && words.unsafeEnvironment.length)) {
        deny("cannot safely inspect Git inside a shell launched with a changed environment or working directory. "
          + "Run the expanded Git command directly.");
      }
      commands.push(...gitCommands(shellBody, depth + 1, state, aliasStack, segmentGlobalArgs));
      continue;
    }
    let parsed = parseGitCommand(words);
    // The launcher git was found behind by the fallback, when it was: one the wrapper table does not
    // model, which may run git in another environment (`docker run -v /tmp/leaky:/repo -w /repo
    // alpine/git push`), so a commit or push behind it is refused (see the commit and push tiers).
    // Reported by review.
    // Every launcher counts except those known to run git here, in this directory and environment
    // (LOCAL_LAUNCHERS): refusing them all blocked a clean `xcrun git push`, an everyday iOS command,
    // and a fixed list of remote launchers let `sshpass … ssh host git push`, `finch run`, `container
    // run`, `mosh` and `runuser` through. Found by review. The launcher is judged by every word
    // before git, so one behind another (`sshpass … ssh`) is still caught.
    let carrier = "";
    // Behind a launcher the model does not unwrap (`xcrun /usr/bin/g?t push`, `builtin exec …`), the
    // first word after the launchers and their options is the command. Reported by review.
    if (!parsed) {
      const launchers = new Set([...LOCAL_LAUNCHERS, ...ENVIRONMENT_LAUNCHERS, "builtin", "exec", "command"]);
      const first = words.find((w) => !launchers.has(commandBase(w)) && !/^-/.test(w) && !/^[0-9.]+[smhd]?$/.test(w));
      if (first && expandedGitWord(first) && !VARIABLE_COMMAND_RE.test(first)) {
        deny("cannot safely inspect '" + first + "': the shell builds this command name when it runs, and it may be git, "
          + "so its commit or push cannot be inspected. Spell the command out.");
      }
    }
    if (!parsed) {
      const embedded = embeddedGitInvocation(words);
      if (embedded) {
        parsed = parseGitCommand(embedded);
        const before = words.slice(0, words.length - embedded.length).map(commandBase);
        const remote = before.find((w) => !LOCAL_LAUNCHERS.has(w) && !/^-/.test(w) && !/=/.test(w));
        if (!LOCAL_LAUNCHERS.has(before[0]) || before.some((w) => ENVIRONMENT_LAUNCHERS.has(w))) carrier = remote || before[0];
      }
    }
    if (parsed) {
      parsed.globalArgs = [...segmentGlobalArgs, ...parsed.globalArgs];
      // `git submodule foreach <command>` runs its argument as shell in every submodule, so a
      // commit or push inside it is a real commit or push. protectedRead already descends here;
      // without the same descent the outer `submodule` intent was all this tier saw, and the
      // commit and push checks found nothing to inspect.
      if (parsed.subcommand === "submodule") {
        const each = parsed.args.indexOf("foreach");
        if (each >= 0) {
          const body = parsed.args.slice(each + 1).map(stripQuotes).join(" ");
          // Each submodule is its own repository, so the body is modeled once per submodule with
          // that submodule's path threaded in as -C. Inheriting the parent's context inspected the
          // superproject instead: a submodule whose HEAD held a credential passed while the parent
          // was clean. An unresolvable submodule list fails closed rather than falling back to the
          // parent, which is exactly the case that produced the wrong answer.
          const listed = gitResult([...parsed.globalArgs, "submodule", "--quiet", "foreach", "echo $sm_path"]);
          if (!listed.ok) {
            deny("cannot safely inspect 'git submodule foreach' because the submodule list could not "
              + "be resolved before the command runs. Run the command inside each submodule instead.");
          }
          const subPaths = listed.stdout.split("\n").map((l) => l.trim()).filter(Boolean);
          for (const sub of subPaths) {
            commands.push(...gitCommands(body, depth + 1, state, aliasStack, [...parsed.globalArgs, "-C", sub]));
          }
          // No submodules: git runs the body nowhere, but the command text still describes a real
          // commit or push, and a repository can gain a submodule between this check and the run.
          // Model it against the current repository rather than returning nothing.
          if (!subPaths.length) {
            commands.push(...gitCommands(body, depth + 1, state, aliasStack, parsed.globalArgs));
          }
          continue;
        }
      }
      const resolved = tag(resolveGitIntent(parsed, depth, state, aliasStack));
      if (carrier) for (const c of resolved) if (!c.carrier) c.carrier = carrier;
      commands.push(...resolved);
    }
  }
  return commands;
}
// The fallback behind the wrapper table: a command that is not git but carries a word that resolves
// to git (`/usr/bin/git`, `git`) followed by a Git subcommand is most likely a wrapper this guard does
// not know running it — `watch -n 5 git push`, `ssh-agent git push`, `sudo -Eu root git commit`
// with a clustered option the table reads as a flag. The words from that one on are modelled as the
// Git invocation, so the commit or push is inspected rather than skipped. Reported by review.
// Commands that only print, search or document text are left alone (`echo git push`, `grep -rn git
// commit`, `man git commit`), and the word after `git` has to be a Git builtin or a configured alias,
// so `grep git src/` or `cp git.txt git` models nothing. The first word followed by a subcommand is
// taken: a later `git` word is then the modelled command's own argument.
const EMBEDDED_GIT_EXEMPT = new Set([...PRINT_ONLY_COMMANDS, "man", "info", "help", "tldr", "whatis",
  "apropos", "which", "whereis", "type", "hash", "grep", "egrep", "fgrep", "rg", "ag", "ack", "brew",
  "apt", "apt-get", "port", "git"]);
// Later candidates are tried too (at most MAX_EMBEDDED_GIT_CANDIDATES): the first `git`-named word
// can be a path argument — `docker run --rm -v "$PWD":/git -w /git alpine/git push origin main`
// stopped at `"$PWD":/git`, whose next word is no subcommand, and the push was never modelled.
// Reported by review; push-guard already tries later candidates.
const MAX_EMBEDDED_GIT_CANDIDATES = 8;
// Launchers that run their command in another filesystem, container, host or namespace, whose working
// directory and repository the hook cannot follow: a commit or push behind one is refused.
const ENVIRONMENT_LAUNCHERS = new Set(["docker", "podman", "nerdctl", "ctr", "kubectl", "oc", "ssh", "chroot",
  "schroot", "nsenter", "unshare", "machinectl", "systemd-nspawn", "lxc", "lxc-attach", "incus", "toolbox",
  "distrobox", "flatpak-spawn", "wsl", "limactl", "lima", "colima", "vagrant", "multipass", "orb", "orbctl"]);
// Launchers that run their command here, in this directory and environment, so git behind one is
// the git of this repository and is modelled.
const LOCAL_LAUNCHERS = new Set(["xcrun", "watch", "ssh-agent", "caffeinate", "arch", "stdbuf", "unbuffer",
  "chronic", "flock", "ionice", "taskset", "nohup", "time", "nice", "timeout", "gtimeout"]);
function embeddedGitInvocation(words) {
  if (!words.length || EMBEDDED_GIT_EXEMPT.has(commandBase(words[0]))) return null;
  let candidates = 0;
  for (let k = 1; k < words.length - 1; k++) {
    const bare = stripQuotes(words[k]);
    // In any letter case and with `.exe`: `xcrun GIT push` runs git on a case-insensitive file system.
    // Reported by review.
    if (/\s/.test(bare) || path.basename(bare).toLowerCase().replace(/\.exe$/, "") !== "git") continue;
    if (++candidates > MAX_EMBEDDED_GIT_CANDIDATES) return null;
    const tail = words.slice(k);
    const argv = stripRedirections(tail);
    const valueOptions = GIT_GLOBAL_VALUE_OPTIONS;
    let i = 1;
    while (i < argv.length && argv[i].startsWith("-")) { if (valueOptions.has(argv[i])) i++; i++; }
    const sub = i < argv.length ? stripQuotes(argv[i]) : "";
    if (!/^[a-z][a-z0-9-]*$/.test(sub)) continue;
    // An alias is looked up in the repository the invocation names (`xcrun git -C other pub`, with
    // `pub=push` defined only in other), with its `-c` settings; read in the hook's own repository it
    // was not found and the push was never inspected. Reported by review. A selector the shell expands
    // cannot be read, so the word is taken as a possible alias.
    const selectors = [];
    let unresolved = false;
    for (let j = 1; j < i; j++) {
      const w = argv[j];
      if (/^(-C|-c|--git-dir|--work-tree)$/.test(w) && j + 1 < i) { selectors.push(w, stripQuotes(argv[j + 1])); j++; }
      else if (/^--(git-dir|work-tree)=/.test(w)) selectors.push(stripQuotes(w));
      else continue;
      if (selectors.some((s) => RUNTIME_EXPANSION_RE.test(s))) unresolved = true;
    }
    if (!isGitBuiltin(sub) && !unresolved && !gitResult([...selectors, "config", "--get", "alias." + sub]).ok) continue;
    if (Array.isArray(words.gitChdirs)) tail.gitChdirs = words.gitChdirs;
    if (Array.isArray(words.unsafeEnvironment)) tail.unsafeEnvironment = words.unsafeEnvironment;
    if (words.viaXargs) tail.viaXargs = true;
    return tail;
  }
  return null;
}
// A `cd`/`pushd` segment, as a directory the later segments run in. Returns null when the
// segment is not a directory change. Anything whose target cannot be resolved statically —
// a variable, a substitution, `cd -`, or a bare `cd` (home) — returns a modelError so the
// caller fails closed rather than scanning a repository that is not the one being committed to.
function parseChdir(segmentWords) {
  const words = Array.isArray(segmentWords) ? segmentWords.filter((w) => w !== "") : [];
  let i = 0;
  while (i < words.length && SHELL_CONTROL_PREFIXES.has(words[i])) i++;
  if (i >= words.length) return null;
  const name = commandBase(words[i]);
  // `popd` returns to a directory this parser does not track — it models a single current
  // directory, not the stack — so after one the modeled directory is wrong in either direction.
  // Fail closed rather than inspect the wrong repository.
  if (name === "popd") return { modelError: "popd" };
  if (name !== "cd" && name !== "pushd") return null;
  const args = words.slice(i + 1).filter((w) => w !== "--");
  // `pushd` with no argument swaps the top of the directory stack; `cd` with none goes home.
  if (!args.length) return { modelError: name };
  const target = stripQuotes(args[0]);
  if (!target || target === "-" || /[$`*?~]/.test(target)) return { modelError: name };
  return { dir: target };
}
// Destinations of R/C entries only: their content moved without producing added lines.
// Rename and copy entries from `git diff --raw -z`, as { path, blob }. Each record is
// ":<srcmode> <dstmode> <srcsha> <dstsha> <status>" followed by the source and destination paths as
// separate NUL-terminated fields. The destination blob id is what later lookups use, because a path
// resolved at the final revision is gone the moment the file is renamed again or deleted.
function renamedBlobs(rawOutput) {
  const parts = rawOutput.split("\0");
  const out = [];
  for (let i = 0; i < parts.length;) {
    const record = parts[i++];
    if (!record || record[0] !== ":") continue;
    const fields = record.slice(1).split(/\s+/);
    const status = fields[4] || "";
    const dstBlob = fields[3] || "";
    if (/^[RC]/.test(status)) {
      i++;                                   // source path
      const dest = i < parts.length ? parts[i++] : "";
      if (dest && dstBlob && !/^0+$/.test(dstBlob)) out.push({ path: dest, blob: dstBlob });
      continue;
    }
    if (i < parts.length) i++;               // ordinary entries carry one path
  }
  return out;
}
// ── Files git reports as binary ──────────────────────────────────────────────
// A `-diff` or `binary` attribute, or a diff driver with `binary = true`, makes git print "Binary
// files … differ" for a TEXT file, and --no-textconv does not undo it: the file's lines never
// reached the classifier, so a credential in it was committed, pushed and scanned clean. Reported by
// review. Such a file is read whole instead and classified unless its content really is binary (a
// NUL in the first 8000 bytes, git's own test). The listing is only asked for when the patch shows a
// binary file at all, so an ordinary change costs nothing extra.
function patchHasBinary(patch) {
  return /^(?:Binary files |GIT binary patch)/m.test(patch);
}
// Destinations with added and deleted counts of "-" in a `--numstat -z` listing.
function binaryReportedPaths(numstat) {
  const out = new Set();
  const parts = numstat.split("\0");
  for (let i = 0; i < parts.length;) {
    const record = (parts[i++] || "").replace(/^\n+/, "");
    const m = /^(-|\d+)\t(-|\d+)\t([\s\S]*)$/.exec(record);
    if (!m) continue;
    let dest = m[3];
    if (!dest) { i++; dest = parts[i++] || ""; }   // a rename or copy: source, then destination
    if (m[1] === "-" && m[2] === "-" && dest) out.add(dest);
  }
  return out;
}
// Every destination blob in a `--raw -z` listing.
function rawDestinations(rawOutput) {
  const parts = rawOutput.split("\0");
  const out = [];
  for (let i = 0; i < parts.length;) {
    const record = (parts[i++] || "").replace(/^\n+/, "");
    if (!record || record[0] !== ":") continue;
    const fields = record.slice(1).split(/\s+/);
    const status = fields[4] || "";
    const dstBlob = fields[3] || "";
    if (/^[RC]/.test(status)) i++;
    const dest = i < parts.length ? parts[i++] : "";
    if (dest && dstBlob && !/^0+$/.test(dstBlob)) out.push({ path: dest, blob: dstBlob });
  }
  return out;
}
// A blob git reported as binary: { text } when its content is text, { binary } when it is not,
// { tooLarge } for text past the read cap, { error } when git fails. A blob past the cap is judged
// by its first 8000 bytes only, so a large real binary is never read whole.
function readReportedBinaryBlob(globalArgs, blob, env) {
  const size = gitResult([...globalArgs, "cat-file", "-s", blob], env ? { env } : undefined);
  if (!size.ok) return { error: size };
  if (Number(size.stdout.trim()) > MAX_GIT_OUTPUT) {
    const head = spawnSync("git", [...globalArgs, "cat-file", "blob", blob],
      { maxBuffer: 8000, env: env || process.env, stdio: ["ignore", "pipe", "ignore"] });
    const buf = head.stdout || Buffer.alloc(0);
    return isTextFile(buf.subarray(0, 8000)) ? { tooLarge: true } : { binary: true };
  }
  const read = gitResult([...globalArgs, "cat-file", "blob", blob], { ...(env ? { env } : {}), encoding: null });
  if (!read.ok) return { error: read };
  const buf = Buffer.isBuffer(read.stdout) ? read.stdout : Buffer.from(read.stdout || "");
  return isTextFile(buf) ? { text: buf } : { binary: true };
}
// The blobs of `entries` ({ path, blob }) read in batches: one `cat-file --batch-check` for their
// sizes and one `--batch` per MAX_GIT_OUTPUT of content. Two calls per file made a first push of
// 1500 asset files take 40 s, near the hook timeout, which fails open. Reported by review. A name
// holding a line break, and a blob past the read cap, are read one at a time as before.
function readReportedBinaryBlobs(globalArgs, entries, env) {
  const results = [];
  const single = [];
  const batchable = [];
  for (const entry of entries) (/[\r\n]/.test(entry.blob) ? single : batchable).push(entry);
  if (batchable.length) {
    const envOption = env ? { env } : {};
    const check = gitResult([...globalArgs, "cat-file", "--batch-check"],
      { ...envOption, input: batchable.map((e) => e.blob).join("\n") + "\n" });
    if (!check.ok) return [{ path: batchable[0].path, error: check }];
    const lines = check.stdout.split("\n");
    const toRead = [];
    // A blob that fills a batch on its own goes the single way: the batch header pushed a blob just
    // under the read cap past the buffer, and a clean file was refused. Reported by review.
    const budget = MAX_GIT_OUTPUT - 1024 * 1024;
    batchable.forEach((entry, i) => {
      const m = /^([0-9a-f]+) (\w+) (\d+)$/.exec(lines[i] || "");
      if (!m) { results.push({ path: entry.path, error: { status: 1, stderr: lines[i] || "" } }); return; }
      const size = Number(m[3]);
      if (size > budget) single.push({ path: entry.path, blob: m[1] });
      else toRead.push({ path: entry.path, oid: m[1], size });
    });
    for (let start = 0; start < toRead.length;) {
      let end = start, total = 0;
      while (end < toRead.length && (end === start || total + toRead[end].size + 64 <= budget)) total += toRead[end++].size + 64;
      const chunk = toRead.slice(start, end);
      start = end;
      const read = gitResult([...globalArgs, "cat-file", "--batch"],
        { ...envOption, input: chunk.map((e) => e.oid).join("\n") + "\n", encoding: null });
      if (!read.ok) return [...results, { path: chunk[0].path, error: read }];
      const buf = Buffer.isBuffer(read.stdout) ? read.stdout : Buffer.from(read.stdout || "");
      let pos = 0;
      for (const entry of chunk) {
        const nl = buf.indexOf(10, pos);
        const header = nl < 0 ? "" : buf.slice(pos, nl).toString("utf8");
        const m = /^([0-9a-f]+) (\w+) (\d+)$/.exec(header);
        if (!m || m[1] !== entry.oid) return [...results, { path: entry.path, error: { status: 1, stderr: header } }];
        const content = buf.slice(nl + 1, nl + 1 + Number(m[3]));
        pos = nl + 1 + Number(m[3]) + 1;
        results.push(isTextFile(content) ? { path: entry.path, text: content } : { path: entry.path, binary: true });
      }
    }
  }
  for (const entry of single) results.push({ path: entry.path, ...readReportedBinaryBlob(globalArgs, entry.blob, env) });
  return results;
}
// Classify the text files among `entries` ({ path, blob }) that git reported as binary.
function checkReportedBinaries(globalArgs, entries, where, env) {
  if (!entries.length) return;
  for (const entry of readReportedBinaryBlobs(globalArgs, entries, env)) {
    const r = entry;
    if (r.error) denyGitModelFailure("'" + entry.path + "', which git reports as binary, " + where, r.error);
    if (r.tooLarge) deny("'" + entry.path + "' " + where + " is marked binary but holds text too large to inspect. Remove the binary or -diff attribute, or commit it separately.");
    if (!r.text || !r.text.length) continue;
    withAllowlistOff(isAllowlistFile(entry.path), () =>
      verdictOrContinue(classifyWindowed(r.text), "'" + entry.path + "' (reported as binary) " + where));
  }
}
function renamedDestinations(nameStatus) {
  const parts = nameStatus.split("\0");
  const out = [];
  for (let i = 0; i < parts.length;) {
    const status = (parts[i++] || "").trim();
    if (!status) continue;
    if (/^[RC]/.test(status)) {
      i++;
      if (i < parts.length && parts[i]) out.push(parts[i++]);
      continue;
    }
    if (i < parts.length) i++;
  }
  return out;
}
function changedDestinations(nameStatus) {
  const parts = nameStatus.split("\0");
  const out = [];
  for (let i = 0; i < parts.length;) {
    const status = (parts[i++] || "").trim();
    if (!status) continue;
    if (/^[RC]/.test(status)) {
      i++;
      if (i < parts.length && parts[i]) out.push(parts[i++]);
    } else if (i < parts.length && parts[i]) {
      out.push(parts[i++]);
    }
  }
  return out;
}
// A path `git rev-parse --git-path` printed, made absolute. The output is relative to the directory
// git runs in — the -C target, a subdirectory — not to the toplevel, and resolving it against the
// toplevel pointed a simulation run from `sub/` at `../.git/index` outside the repository, so the
// real index was never copied and every tracked file read as newly added.
function gitPathAbsolute(globalArgs, name) {
  const absolute = gitResult([...globalArgs, "rev-parse", "--path-format=absolute", "--git-path", name]);
  if (absolute.ok && path.isAbsolute(absolute.stdout.trim())) return absolute.stdout.trim();
  const relative = gitResult([...globalArgs, "rev-parse", "--git-path", name]);
  const root = gitResult([...globalArgs, "rev-parse", "--show-toplevel"]);
  const prefix = gitResult([...globalArgs, "rev-parse", "--show-prefix"]);
  if (!relative.ok || !root.ok || !prefix.ok) return "";
  const value = relative.stdout.trim();
  return path.isAbsolute(value) ? value : path.resolve(root.stdout.trim(), prefix.stdout.trim(), value);
}
// Settings a simulated command must not act on. The index is a private copy, but fsmonitor runs a
// program to refresh it, a split index writes its shared half into the real git directory, and the
// untracked cache is bookkeeping nobody reads here. Passed through the environment so they reach
// every simulated command without reordering its argv; a git older than 2.31 ignores them, which
// leaves it where it was before.
const SIMULATION_CONFIG = [
  ["core.fsmonitor", "false"],
  ["core.splitIndex", "false"],
  ["core.untrackedCache", "false"],
];
// Scratch space for one simulated index, entirely under the system temp directory. Reported by
// review: the simulation used to redirect GIT_INDEX_FILE only — to a file inside the real git
// directory — and then REPLAYED the agent's own command there. `git checkout HEAD --
// .secret-guard-allow` and `git restore --source=HEAD --worktree …` write the worktree as well as
// the index, so the hook rewrote the real file while the user was still being asked about the very
// command that would do it: uncommitted edits were gone whatever the answer. Every simulated
// command is now one that writes nothing but an index and objects (see indexMutation), the index is
// a copy in a private directory, and new objects go to a private object directory that reads the
// repository's own through GIT_ALTERNATE_OBJECT_DIRECTORIES. Nothing the hook runs can reach the
// worktree, a ref, the config or the repository's object store.
// One exit listener for every simulated repository's directory: each added its own and never removed
// it, so a command simulating commits in eleven repositories passed Node's listener limit. Reported
// by review.
const temporaryIndexDirs = new Set();
let temporaryIndexExitHook = false;
function createTemporaryIndex(globalArgs) {
  const indexPath = gitPathAbsolute(globalArgs, "index");
  const objectsPath = gitPathAbsolute(globalArgs, "objects");
  if (!indexPath || !objectsPath) return null;
  let dir = "";
  const remove = () => {
    if (!dir) return;
    temporaryIndexDirs.delete(remove);
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* already absent */ }
  };
  try {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "secret-guard-"));
    temporaryIndexDirs.add(remove);
    if (!temporaryIndexExitHook) {
      temporaryIndexExitHook = true;
      // An exit listener that throws changes the exit code (a deny's 2 became 7): none may.
      process.on("exit", () => { try { for (const r of [...temporaryIndexDirs]) r(); } catch (e) { /* nothing left to do */ } });
    }
    const temporary = path.join(dir, "index");
    const objects = path.join(dir, "objects");
    fs.mkdirSync(objects);
    if (fs.existsSync(indexPath)) fs.copyFileSync(indexPath, temporary);
    const env = { ...process.env, GIT_INDEX_FILE: temporary, GIT_OBJECT_DIRECTORY: objects };
    const inherited = process.env.GIT_ALTERNATE_OBJECT_DIRECTORIES;
    env.GIT_ALTERNATE_OBJECT_DIRECTORIES = inherited ? objectsPath + path.delimiter + inherited : objectsPath;
    let count = Number.parseInt(process.env.GIT_CONFIG_COUNT || "0", 10);
    if (!Number.isInteger(count) || count < 0) count = 0;
    for (const [key, value] of SIMULATION_CONFIG) {
      env["GIT_CONFIG_KEY_" + count] = key;
      env["GIT_CONFIG_VALUE_" + count] = value;
      count++;
    }
    env.GIT_CONFIG_COUNT = String(count);
    return { env, remove };
  } catch (e) {
    remove();
    return null;
  }
}
function checkIndex(globalArgs, env, where) {
  // The allowlist that applies is the one in the repository being inspected, not the session's.
  return withAllowlistRoot(resolvedRoot(globalArgs), () => checkIndexIn(globalArgs, env, where));
}
// Content a checkout/restore brought from history into the worktree, where a later add or
// `commit -a` picks it up: the lines `source` holds under the restored paths that the commit's
// baseline does not. Tree to tree, so nothing reads the worktree.
function checkRestoredContent(globalArgs, restoredContent) {
  const baseline = commitBaseline(globalArgs, null);
  const range = {
    diff: [baseline, restoredContent.source],
    limit: restoredContent.pathspecs,
    blob: (f) => restoredContent.source + ":" + f,
    state: "restored from " + restoredContent.source + " into the worktree and would be committed",
  };
  return withAllowlistRoot(resolvedRoot(globalArgs), () =>
    checkIndexIn(globalArgs, null, "content restored from " + restoredContent.source, range));
}
// `:0:<path>`, not `:<path>`: git reads `:0:x.txt` for a file named `0:x.txt` as stage 0 of `x.txt`,
// so the benign file was classified and the token committed. Reported by review.
const STAGED_RANGE = { diff: ["--cached"], limit: [], blob: (f) => ":0:" + f, state: "staged for commit" };
function checkIndexIn(globalArgs, env, where, range) {
  range = range || STAGED_RANGE;
  const limit = range.limit.length ? ["--", ...range.limit] : [];
  // The allowlist file is scanned with its own entries disabled — a credential is a regex that
  // matches itself. The diff below is collapsed to added text with no file boundaries, so that rule
  // had nowhere to apply and an entry could suppress a credential being committed into the
  // allowlist itself. Its diff is taken separately, with suppression off.
  const names = gitResult(
    [...globalArgs, ...HOOK_DIFF_CONFIG, "diff", ...range.diff, "--name-status", "-z", "--find-renames",
      "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT", ...limit],
    env ? { env } : undefined
  );
  if (!names.ok) denyGitModelFailure(where, names);
  const files = changedDestinations(names.stdout);
  if (!files.length) return;
  for (const f of files) {
    if (isProtectedPath(f)) {
      deny("'" + f + "' is a credential file and is " + range.state + ". Unstage it (git rm --cached '" + f + "') and add it to .gitignore.");
    }
  }
  // A pure rename (R100) moves a blob without adding a line, so the added-text scan below sees
  // nothing: a committed credential store renamed to an ordinary filename was published with no
  // content classified. The destination blob of every rename is read from the index and classified.
  for (const f of renamedDestinations(names.stdout)) {
    const options = env ? { env, encoding: null, maxBuffer: MAX_GIT_OUTPUT } : { encoding: null, maxBuffer: MAX_GIT_OUTPUT };
    const blob = gitResult([...globalArgs, "cat-file", "blob", range.blob(f)], options);
    // A failed read is a modeling failure: the blob is part of what this commit would record.
    if (!blob.ok) denyGitModelFailure("the renamed file '" + f + "'", blob);
    const buf = Buffer.isBuffer(blob.stdout) ? blob.stdout : Buffer.from(blob.stdout || "");
    if (buf.length && isTextFile(buf)) {
      withAllowlistOff(isAllowlistFile(f), () => verdictOrContinue(classifyWindowed(buf), where + " (renamed to " + f + ")"));
    }
  }
  const diff = gitResult(
    [...globalArgs, ...HOOK_DIFF_CONFIG, "diff", ...range.diff, "-U0", ...HOOK_DIFF_PREFIXES, "--no-color",
      "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT", ...limit],
    env ? { env } : undefined
  );
  if (!diff.ok) denyGitModelFailure(where, diff);
  if (patchHasBinary(diff.stdout)) {
    const numstat = gitResult(
      [...globalArgs, ...HOOK_DIFF_CONFIG, "diff", ...range.diff, "--numstat", "-z",
        "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT", ...limit],
      env ? { env } : undefined
    );
    if (!numstat.ok) denyGitModelFailure(where, numstat);
    checkReportedBinaries(globalArgs, [...binaryReportedPaths(numstat.stdout)].map((p) => ({ path: p, blob: range.blob(p) })), where, env);
  }
  withAllowlistOff(true, () => verdictOrContinue(classify(allowlistAddedLines(diff.stdout)), where + " (.secret-guard-allow)"));
  verdictOrContinue(classify(addedLines(diff.stdout)), where);
}
function commitBaseline(globalArgs, env) {
  const options = env ? { env } : undefined;
  const head = gitResult(
    [...globalArgs, "rev-parse", "--verify", "--quiet", "HEAD^{tree}"],
    options
  );
  if (head.ok) return head.stdout.trim();
  if (!isExpectedGitAbsence(head)) denyGitModelFailure("the commit baseline", head);
  // `hash-object` without -w names the empty tree without writing it: `mktree` stored it in the
  // repository's object directory, a write by a hook that is meant to only look. The empty tree is
  // resolvable by name in every repository whether or not it is stored.
  const empty = gitResult([...globalArgs, "hash-object", "-t", "tree", "--stdin"], options);
  if (!empty.ok || !empty.stdout.trim()) denyGitModelFailure("the empty-tree commit baseline", empty);
  return empty.stdout.trim();
}
function checkCommitPaths(intent, pathspecs, env) {
  return withAllowlistRoot(resolvedRoot(intent.globalArgs), () => checkCommitPathsIn(intent, pathspecs, env));
}
// `git commit <pathspec>` commits the WORKTREE content of those paths, not the index — verified
// against git itself: staging one version and leaving another in the worktree commits the worktree
// one. Comparing against the baseline is therefore correct, and a review finding claiming the
// opposite was refuted rather than applied.
function checkCommitPathsIn(intent, pathspecs, env) {
  const listed = gitResult(
    [...intent.globalArgs, "ls-files", "--full-name", "-z", "--", ...pathspecs],
    env ? { env } : undefined
  );
  if (!listed.ok) denyGitModelFailure("the commit pathspec", listed);
  const files = [...new Set(listed.stdout.split("\0").filter(Boolean))];
  if (!files.length) return;
  const exact = files.map((f) => ":(top,literal)" + f);
  const baseline = commitBaseline(intent.globalArgs, env);
  const own = ownPathspecGit(intent.globalArgs, env);
  const names = gitResult(
    [...own.args, ...HOOK_DIFF_CONFIG, "diff", baseline, "--name-status", "-z", "--find-renames",
      "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT", "--", ...exact],
    own.options
  );
  if (!names.ok) denyGitModelFailure("the prospective pathspec commit", names);
  for (const f of new Set(changedDestinations(names.stdout))) {
    if (isProtectedPath(f)) {
      deny("'" + f + "' is a credential file with content selected by the commit pathspec. Remove it from the commit or delete it instead.");
    }
  }
  const diff = gitResult(
    [...own.args, ...HOOK_DIFF_CONFIG, "diff", baseline, "-U0", ...HOOK_DIFF_PREFIXES, "--no-color", "--find-renames",
      "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT", "--", ...exact],
    own.options
  );
  if (!diff.ok) denyGitModelFailure("the prospective pathspec commit", diff);
  if (patchHasBinary(diff.stdout)) {
    const numstat = gitResult(
      [...own.args, ...HOOK_DIFF_CONFIG, "diff", baseline, "--numstat", "-z", "--find-renames",
        "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT", "--", ...exact],
      own.options
    );
    if (!numstat.ok) denyGitModelFailure("the prospective pathspec commit", numstat);
    const root = resolvedRoot(intent.globalArgs);
    for (const p of binaryReportedPaths(numstat.stdout)) {
      // A pathspec commit records the worktree file, so that is what is read: by lstat first, so a
      // symlink is judged by the link text git records rather than its target, a FIFO or device is
      // never opened (opening one blocked the hook until its timeout, which fails open), and a file
      // over the cap denies as the copy paths do. Reported by review.
      let buf = null;
      const full = path.join(root, p);
      let st = null;
      try { st = fs.lstatSync(full); } catch (e) { denyGitModelFailure("'" + p + "' in the prospective pathspec commit", { status: 1 }); }
      if (st.isSymbolicLink()) {
        try { buf = Buffer.from(fs.readlinkSync(full), "utf8"); } catch (e) { denyGitModelFailure("'" + p + "' in the prospective pathspec commit", { status: 1 }); }
      } else if (!st.isFile()) {
        continue;
      } else if (st.size > MAX_GIT_OUTPUT) {
        deny("'" + p + "' in the prospective pathspec commit is larger than " + MAX_GIT_OUTPUT + " bytes, so its content cannot be "
          + "inspected. Commit it separately after checking it, or keep it out of the repository.");
      } else {
        try { buf = readTextFile(full); } catch (e) { denyGitModelFailure("'" + p + "' in the prospective pathspec commit", { status: 1 }); }
      }
      if (!buf || !buf.length) continue;
      withAllowlistOff(isAllowlistFile(p), () =>
        verdictOrContinue(classifyWindowed(buf), "'" + p + "' (reported as binary) in the prospective pathspec commit"));
    }
  }
  withAllowlistOff(true, () => verdictOrContinue(classify(allowlistAddedLines(diff.stdout)), "prospective pathspec commit (.secret-guard-allow)"));
  verdictOrContinue(classify(addedLines(diff.stdout)), "prospective pathspec commit");
}
// A git call whose pathspecs are the hook's own exact `:(top,literal)<file>` names runs with literal
// mode off: `--literal-pathspecs` and GIT_LITERAL_PATHSPECS read the magic as part of a filename, so
// `git --literal-pathspecs commit -m x -- a` matched nothing and committed a credential unread.
// Reported by review. The user's own pathspecs are still resolved in their mode by the call before.
function ownPathspecGit(globalArgs, env) {
  return {
    args: globalArgs.filter((a, i) => a !== "--literal-pathspecs" || GIT_GLOBAL_VALUE_OPTIONS.has(globalArgs[i - 1])),
    options: { env: { ...(env || process.env), GIT_LITERAL_PATHSPECS: "0" } },
  };
}
// Diff settings the hook's own diff and log calls override, after the user's global options so a
// `-c` there is overridden too; an older git that lacks a key ignores it. Reported by review:
// - `diff.relative` limits a diff to the directory git runs in, so a commit or push from `sub/`
//   classified nothing outside it;
// - `diff.renames=copies` showed a file copied into an allowlist name as a copy with no hunk, while
//   the raw listing (rename detection only) showed an add, so neither read the copy.
const HOOK_DIFF_CONFIG = ["-c", "diff.relative=false", "-c", "diff.renames=true"];
// Fixed `a/`/`b/` prefixes on every patch the hook parses: `diff.dstPrefix=q` printed `+++
// q.secret-guard-allow`, whose basename is not the allowlist, so a credential appended to the allowlist
// was classified with itself as an entry. Options, not config: they override it on every git version.
// Reported by review.
const HOOK_DIFF_PREFIXES = ["--src-prefix=a/", "--dst-prefix=b/"];
function denyGitModelFailure(where, result) {
  const status = result && Number.isInteger(result.status) ? result.status : 1;
  deny("cannot safely model " + where + " because a Git inspection failed (exit "
    + status + "). Fix the Git command or run its add/commit steps separately, then retry.");
}
function isExpectedGitAbsence(result) {
  return result && !result.ok && result.status === 1 && !result.errorCode && !result.signal
    && !String(result.stderr || "").trim();
}
function addPathspecSource(args) {
  let source = null;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--") break;
    let value = null;
    if (arg.startsWith("--pathspec-from-file=")) {
      value = arg.slice("--pathspec-from-file=".length);
    } else if (arg === "--pathspec-from-file") {
      if (i + 1 >= args.length) return { error: "has --pathspec-from-file without a file" };
      value = args[++i];
    }
    if (value === null) continue;
    if (source !== null) return { error: "uses more than one --pathspec-from-file source" };
    source = value;
  }
  if (source === "-") {
    return { error: "uses --pathspec-from-file=-, but hook stdin is reserved for the tool request" };
  }
  return { source };
}
function readCommitPathspecFile(command, pathspecFile, pathspecFileNul) {
  if (pathspecFile === "-") {
    return { error: "uses --pathspec-from-file=-, but hook stdin is reserved for the tool request" };
  }
  const root = gitResult([...command.globalArgs, "rev-parse", "--show-toplevel"]);
  const prefix = gitResult([...command.globalArgs, "rev-parse", "--show-prefix"]);
  if (!root.ok || !prefix.ok) return { error: "cannot resolve the pathspec file location" };
  let raw;
  try {
    // Only a regular file: a FIFO blocked the hook on the read until the host's timeout, which fails
    // open. Reported by review.
    const file = path.resolve(root.stdout.trim(), prefix.stdout.trim(), pathspecFile);
    if (!fs.statSync(file).isFile()) return { error: "its pathspec file '" + pathspecFile + "' is not a regular file" };
    raw = fs.readFileSync(file);
  } catch (e) {
    return { error: "cannot read pathspec file '" + pathspecFile + "'" };
  }
  const text = raw.toString("utf8");
  if (!Buffer.from(text, "utf8").equals(raw)) {
    return { error: "cannot safely decode pathspec file '" + pathspecFile + "' as UTF-8" };
  }
  let entries;
  if (pathspecFileNul) {
    entries = text.split("\0").filter(Boolean);
  } else {
    if (text.includes("\0")) {
      return { error: "contains NUL data without --pathspec-file-nul" };
    }
    entries = [];
    for (const rawEntry of text.split("\n")) {
      const entry = rawEntry.replace(/\r$/, "");
      if (!entry) continue;
      if (entry.startsWith("\"") || entry.includes("\\")) {
        return { error: "uses quoted or escaped pathspecs that cannot be modeled safely; use --pathspec-file-nul" };
      }
      entries.push(entry);
    }
  }
  if (!entries.length) return { error: "does not contain any pathspecs" };
  return { entries };
}
// A word the shell still expands when the command runs: a parameter, a command substitution, a
// backtick. Globs are left out on purpose — a glob pathspec handed to git verbatim matches a
// superset of what the shell would have expanded it to (git's `*` also crosses `/` and matches a
// leading dot), so inspecting it errs toward reading more, never less.
const RUNTIME_EXPANSION_RE = /\$\{|\$[A-Za-z_(0-9@*#?!$-]|`/;
// Reported by review: Claude Code writes every commit as `git commit -m "$(cat <<'EOF' … EOF)"`,
// and indexMutation used to mark any git subcommand with a substitution in its argv as an unsafe
// index mutation — commit included — so checkProspectiveCommits skipped it and a staged token
// was committed with nothing inspected, while `git commit -m "update"` denied. A substitution in
// the VALUE of an option that only shapes the message or metadata (-m, -F, --author, --date,
// --trailer, -C …) does not choose what is committed, so it no longer stops the inspection; one
// in a pathspec, a --pathspec-from-file source or a bare word that may expand into options
// (`git commit $OPTS`) does, and it fails CLOSED through modelError rather than being skipped.
// A `-m`/`--message` value whose text the shell only produces when the command runs, or "". The
// heredoc form Claude Code writes (`-m "$(cat <<'EOF' … EOF)"`) is not one: its body is in the command
// text, which is scanned. Any other expansion (`-m "$(cat msg.txt)"`, `-m "$MSG"`) left the published
// message unread: the commit tier classifies `-F` files, and the push tier does not model a commit
// because the commit tier inspected it. Reported by review.
// A `--trailer` or `--author` value is the same: git writes the first into the message and the second
// into the author header, which the commit tier never sees at run time. `git commit --trailer "Token:
// $(cat msg.txt)" -m x && git push` published one. Reported by review.
// An identity a command-line `-c` sets from a run-time value (`-c user.name="$(cat f)"`) is the same:
// git writes it into the author or committer header unread.
function runtimeCommitIdentity(globalArgs) {
  for (let i = 0; i + 1 < globalArgs.length; i++) {
    if (globalArgs[i] !== "-c") continue;
    const setting = globalArgs[++i];
    if (/^["']?(user|author|committer)\.(name|email)=/i.test(setting) && RUNTIME_EXPANSION_RE.test(setting)) return stripQuotes(setting);
  }
  return "";
}
// `$(git config user.name)` and its kin are not: they read the identity git would use anyway, which
// the commit tier classifies (see the git var check).
const IDENTITY_QUERY_RE = /\$\(\s*git\s+config\s+(?:--get\s+)?(?:user|author|committer)\.(?:name|email)\s*\)/gi;
// The identity git writes into the author and committer headers, from the configuration and a
// command-line `-c`: a credential there was published with the commit. Reported by review.
function checkCommitIdentity(globalArgs) {
  for (const ident of ["GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"]) {
    const value = gitResult([...globalArgs, "var", ident]);
    if (value.ok && classify(value.stdout).verdict === "deny") verdictOrContinue(classify(value.stdout), "the commit's identity");
  }
}
function runtimeCommitMessage(args) {
  // Only a heredoc with a quoted delimiter is literal text, and only through its closing delimiter:
  // the old pattern dropped everything after `$(cat <<`, so an unquoted heredoc's `$GITHUB_TOKEN` and
  // a later `$(cat tok.txt)` passed as literal. An unquoted body is kept and tested. Reported by review.
  const runtime = (value) => RUNTIME_EXPANSION_RE.test(value
    .replace(/\$\(\s*cat\s+<<-?\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n[\s\S]*?\n[ \t]*\2[ \t]*\n?\s*\)/g, "")
    .replace(/\$\(\s*cat\s+<<-?\s*([A-Za-z_][A-Za-z0-9_]*)[^\n]*\n([\s\S]*?)\n[ \t]*\1[ \t]*\n?\s*\)/g, "$2")
    .replace(IDENTITY_QUERY_RE, ""));
  const named = (name) => ["message", "trailer", "author"].some((full) => full.startsWith(name) && name.length >= 2);
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") break;
    let value = null;
    // Any unambiguous prefix of `--message` too (`--mes=`, `--me "…"`): git accepts one, and only the
    // full name was read. Reported by review.
    const long = /^--([^=]+)(?:=([\s\S]*))?$/.exec(a);
    if (a === "-m" || (long && long[2] === undefined && named(long[1]))) {
      value = args[i + 1] === undefined ? null : args[++i];
    }
    else if (long && long[2] !== undefined && named(long[1])) value = long[2];
    // A bundle ending in m (`-am`) takes the next word as the message. Reported by review.
    else if (/^-[^-]*m$/.test(a)) value = args[i + 1] === undefined ? null : args[++i];
    else if (/^-[^-]*m./.test(a)) value = a.slice(a.indexOf("m") + 1);
    if (value !== null && runtime(stripQuotes(value))) return stripQuotes(value);
  }
  return "";
}
function commitIntent(command) {
  let all = false, include = false, only = false, interactive = false, afterDashDash = false;
  const pathspecs = [];
  let pathspecFile = null, pathspecFileNul = false, modelError = "";
  const expands = (word) => RUNTIME_EXPANSION_RE.test(word);
  const unmodeled = (word, what) => {
    if (!modelError) modelError = what + " '" + word + "' is expanded by the shell when the command runs, "
      + "so what the commit selects cannot be known beforehand";
  };
  const valueOptions = new Set([
    "-m", "--message", "-F", "--file", "-C", "--reuse-message", "-c", "--reedit-message",
    "-t", "--template", "--fixup", "--squash", "--author", "--date", "--cleanup", "--trailer",
  ]);
  const shortValueOptions = new Set(["m", "F", "C", "c", "t"]);
  const shortOptionalValueOptions = new Set(["S", "u"]);
  for (let i = 0; i < command.args.length; i++) {
    const arg = command.args[i];
    if (afterDashDash) {
      if (expands(arg)) unmodeled(arg, "the pathspec");
      pathspecs.push(arg);
      continue;
    }
    if (arg === "--") { afterDashDash = true; continue; }
    if (arg === "--pathspec-file-nul") { pathspecFileNul = true; continue; }
    if (arg.startsWith("--pathspec-from-file=")) {
      if (pathspecFile !== null) modelError = "uses more than one --pathspec-from-file source";
      pathspecFile = arg.slice("--pathspec-from-file=".length);
      if (expands(pathspecFile)) unmodeled(pathspecFile, "the --pathspec-from-file source");
      continue;
    }
    if (arg === "--pathspec-from-file") {
      if (pathspecFile !== null) modelError = "uses more than one --pathspec-from-file source";
      if (i + 1 < command.args.length) pathspecFile = command.args[++i];
      else modelError = "has --pathspec-from-file without a file";
      if (pathspecFile !== null && expands(pathspecFile)) unmodeled(pathspecFile, "the --pathspec-from-file source");
      continue;
    }
    // An option word that is itself expanded (`--$(pick)`, and `-$X` or `-a$X` in the short
    // cluster loop below) may become -a, --include or a pathspec. Only the option NAME is tested:
    // an attached value (`-m"$(…)"`, `--author=$(…)`) is metadata and is skipped as a value.
    if (arg.startsWith("--") && expands(arg.split("=")[0])) {
      unmodeled(arg, "the option");
      continue;
    }
    if (arg === "--all") { all = true; continue; }
    if (arg === "--include") { include = true; continue; }
    if (arg === "--only") { only = true; continue; }
    if (arg === "--patch" || arg === "--interactive") { interactive = true; continue; }
    if (/^-[^-]/.test(arg)) {
      for (let j = 1; j < arg.length; j++) {
        const option = arg[j];
        if (option === "$" || option === "`") { unmodeled(arg, "the option"); break; }
        if (option === "a") all = true;
        else if (option === "i") include = true;
        else if (option === "o") only = true;
        else if (option === "p") interactive = true;
        if (shortValueOptions.has(option)) {
          if (j === arg.length - 1 && i + 1 < command.args.length) i++;
          break;
        }
        if (shortOptionalValueOptions.has(option) && j < arg.length - 1) break;
      }
      continue;
    }
    if (arg.startsWith("--")) {
      const base = arg.split("=")[0];
      if (base === "--patch" || base === "--interactive") interactive = true;
      if (valueOptions.has(base) && !arg.includes("=") && i + 1 < command.args.length) i++;
      continue;
    }
    if (expands(arg)) unmodeled(arg, "the argument");
    pathspecs.push(arg);
  }
  if (!modelError && pathspecFile !== null) {
    const modeled = readCommitPathspecFile(command, pathspecFile, pathspecFileNul);
    if (modeled.error) modelError = modeled.error;
    else pathspecs.push(...modeled.entries);
  }
  return { all, include, only, interactive, pathspecs, modelError };
}
// update-index flags that stage blob content, as opposed to flipping an index bit. Only these
// need the temp-index simulation; everything else (--skip-worktree, --assume-unchanged, --chmod)
// changes metadata the scanner has no reason to read.
const INDEX_CONTENT_FLAG_RE = /^--(add|remove|force-remove|cacheinfo|refresh|again|unresolve)$/;
// A replay is only meaningful when the recorded argv is what the shell would actually run. An
// argument still carrying a variable, a command substitution or a glob expands at execution time,
// so re-running it verbatim inspects something the user never typed — git then fails on a pathspec
// matching nothing, and the failure reads as an inspection error rather than the modeling gap it is.
const UNEXPANDED_ARG_RE = /\$\{|\$[A-Za-z_(]|`|(^|[^\\])[*?[]/;
function hasUnexpandedArgument(args) {
  return args.some((arg) => UNEXPANDED_ARG_RE.test(arg));
}
// git's parse-options accepts any unambiguous prefix of a long option, and a `no-` negation of
// most. Resolved against the options a plan understands; an unknown or ambiguous name resolves to
// "", which the caller treats as a form it does not model. A prefix that is unique here but shared
// with an option git knows and this list does not is ambiguous to git, which then refuses to run.
function resolveLongOption(arg, names) {
  const body = arg.slice(2);
  const eq = body.indexOf("=");
  const spelled = eq < 0 ? body : body.slice(0, eq);
  const value = eq < 0 ? null : body.slice(eq + 1);
  const match = (n) => {
    if (!n) return "";
    if (names.includes(n)) return n;
    const candidates = names.filter((x) => x.startsWith(n));
    return candidates.length === 1 ? candidates[0] : "";
  };
  const direct = match(spelled);
  if (direct) return { name: direct, value, negated: false };
  if (spelled.startsWith("no-")) {
    const positive = match(spelled.slice(3));
    if (positive) return { name: positive, value, negated: true };
  }
  return { name: "", value, negated: false };
}
const TREE_COPY_LONG = {
  checkout: ["quiet", "force", "overlay", "no-overlay", "ignore-skip-worktree-bits", "progress",
    "no-progress", "recurse-submodules", "no-recurse-submodules", "ours", "theirs", "merge", "conflict"],
  restore: ["source", "staged", "worktree", "quiet", "overlay", "no-overlay", "ignore-unmerged",
    "ignore-skip-worktree-bits", "progress", "no-progress", "recurse-submodules", "no-recurse-submodules",
    "ours", "theirs", "merge", "conflict"],
  reset: ["quiet", "mixed", "soft", "hard", "merge", "keep", "refresh", "no-refresh",
    "recurse-submodules", "no-recurse-submodules"],
};
const TREE_COPY_SHORT = { checkout: "qfm", restore: "sSWqm", reset: "q" };
// What `git checkout`, `git restore` or `git reset` does to the index and worktree, as a plan the
// simulation carries out with plumbing (stageTreeIntoIndex) instead of by running the command:
//
//   { tree: { source, pathspecs, stage, removeMissing, materialize, verify } }
//
// `stage`: the index takes `source`'s version of every path under `pathspecs`; `removeMissing`:
// index entries under them that `source` lacks are dropped (restore and reset do this, checkout
// only with --no-overlay); `materialize`: the worktree takes `source`'s content, which a later
// `git add` or `commit -a` would carry — the plumbing never writes it, so that content is scanned
// directly at the commit (checkRestoredContent); `verify`: the first word is a revision only if it
// resolves, as git itself decides when no `--` separates revision from paths.
//
// Forms that copy nothing into the index are null, so they do not stop the commit inspection:
// `git checkout -b topic`, `git checkout main --`, `git reset --hard <rev>` (HEAD moves; the commit
// tier reads the index as is).
//
// Index-to-worktree forms are { worktree: { pathspecs, version, style } }: `git checkout -- f` and
// `git restore f` write the index version of f into the worktree, so a later `git add f` stages
// exactly that blob, not the file on disk before the command. They returned null, and `git add -A`
// replayed the old worktree: an unstaged token in a.txt denied `git checkout -- a.txt && git add -A
// && git commit`, which commits the clean index version. Reported by review. Merge-conflict
// resolution is the same shape: `--ours`/`--theirs` write stage 2/3, and `-m`/`--merge`/
// `--conflict=<style>` recreate the conflicted file from stages 1–3 (worktreeFromIndex). They
// were refused as unmodellable, so `git checkout --theirs -- a.txt && git add a.txt && git commit
// --no-edit` — the ordinary way to finish a merge — was denied. Reported by review.
// Interactive and pathspec-file forms, and any option not listed above, are unsafe.
function treeCopyPlan(intent) {
  const sub = intent.subcommand;
  const names = TREE_COPY_LONG[sub];
  const words = [];
  let paths = [];
  let dashDash = false, source = null, staged = false, worktree = null;
  let overlay = sub === "checkout", mode = false, unknown = "", version = null, style = null;
  const args = intent.args;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (dashDash) { paths.push(a); continue; }
    if (a === "--") { dashDash = true; continue; }
    if (a.startsWith("--")) {
      const o = resolveLongOption(a, names);
      if (!o.name || (o.negated && /^(source|ours|theirs|conflict)$/.test(o.name))) { if (!unknown) unknown = a; continue; }
      if (o.name === "source") {
        source = o.value !== null ? o.value : (i + 1 < args.length ? args[++i] : "");
        continue;
      }
      if (sub !== "reset" && (o.name === "ours" || o.name === "theirs")) { version = o.name; continue; }
      if (sub !== "reset" && o.name === "merge") { if (!o.negated) version = "merge"; continue; }
      if (o.name === "conflict") {
        version = "merge";
        style = o.value !== null ? o.value : (i + 1 < args.length ? args[++i] : "");
        continue;
      }
      if (o.name === "staged") staged = !o.negated;
      else if (o.name === "worktree") worktree = !o.negated;
      else if (o.name === "overlay") overlay = !o.negated;
      else if (o.name === "no-overlay") overlay = o.negated;
      else if (/^(soft|hard|merge|keep)$/.test(o.name)) mode = true;
      continue;
    }
    if (a.startsWith("-") && a.length > 1) {
      for (let j = 1; j < a.length; j++) {
        const c = a[j];
        if (!TREE_COPY_SHORT[sub].includes(c)) { if (!unknown) unknown = a; break; }
        if (c === "s") {
          source = j + 1 < a.length ? a.slice(j + 1) : (i + 1 < args.length ? args[++i] : "");
          break;
        }
        if (c === "S") staged = true;
        else if (c === "W") worktree = true;
        else if (c === "m") version = "merge";
      }
      continue;
    }
    words.push(a);
  }
  const unsafe = (why) => ({ unsafe: "git " + sub + " " + why + ", so the staged result cannot be modeled before the command runs" });
  const fromIndex = (pathspecs) => {
    if (pathspecs.some((p) => p.startsWith(":"))) return unsafe("uses pathspec magic");
    return { worktree: { pathspecs, version: version || "index", style } };
  };
  let verify = false;
  if (sub === "checkout") {
    if (!dashDash) {
      // Without `--`, only `git checkout <rev> <path>…` copies paths, and only when nothing marks
      // a branch operation: every option must be a path-mode one, and the revision must resolve.
      // A stage option rules out a revision and a branch: every word is a path.
      if (version && !unknown && words.length) return fromIndex(words);
      if (unknown || words.length < 2) return null;
      source = words[0];
      paths = words.slice(1);
      verify = true;
    } else {
      if (!paths.length) return null;
      if (unknown) return unsafe("uses '" + unknown + "'");
      if (words.length > 1) return unsafe("names more than one revision");
      source = words[0] || null;
    }
    if (version && source) return unsafe("combines a revision with a merge-stage option");
    if (!source) return fromIndex(paths);
    staged = true;
    worktree = true;
  } else if (sub === "restore") {
    if (unknown) return unsafe("uses '" + unknown + "'");
    paths = [...words, ...paths];
    if (!paths.length) return null;
    if (version && (staged || source !== null)) return unsafe("combines --staged or --source with a merge-stage option");
    if (worktree === null) worktree = !staged;
    if (source === null && staged) source = "HEAD";
    if (source === null) return worktree ? fromIndex(paths) : null;
  } else {
    if (mode) return null;
    if (unknown) return unsafe("uses '" + unknown + "'");
    if (dashDash) {
      if (words.length > 1) return unsafe("names more than one revision");
      source = words[0] || "HEAD";
    } else {
      if (!words.length) return null;
      source = words[0];
      paths = words.slice(1);
      verify = true;
    }
    if (!paths.length && !verify) return null;
    staged = true;
    worktree = false;
    overlay = false;
  }
  if (!source || source.startsWith("-")) return unsafe("has a revision that cannot be read");
  if (paths.some((p) => p.startsWith(":"))) return unsafe("uses pathspec magic");
  return { tree: {
    source, pathspecs: paths, stage: staged, removeMissing: !overlay,
    materialize: worktree, verify, resetFallback: sub === "reset" && verify,
  } };
}
// Real checkout, restore, reset and `apply --cached` read an object through its `git replace`
// stand-in, while every git the hook runs reads the original (GIT_NO_REPLACE_OBJECTS above): with
// `git replace <clean> <leaky>` in place, `git checkout clean -- f.txt && git commit` committed the
// stand-in's content while the model restored the clean original. Reported by review. Content the
// real command writes from history is modelled only when no stand-in can apply: replacements are off
// for the command (the environment the hook inherited has GIT_NO_REPLACE_OBJECTS, `--no-replace-objects`,
// `core.useReplaceRefs=false`) or no ref exists under GIT_REPLACE_REF_BASE (default `refs/replace/`).
// A failing listing denies, and so does a step earlier in the line that makes or changes a replace ref
// (replaceRefStep, set where the line's steps are replayed). Ordinary commit, push and scan object
// inspection keeps reading the originals.
let replaceRefStep = "";
const REPLACE_REF_BASE = () => process.env.GIT_REPLACE_REF_BASE || "refs/replace/";
function replacementsOff(globalArgs) {
  if (INHERITED_NO_REPLACE_OBJECTS !== undefined) return true;
  if (globalArgs.includes("--no-replace-objects")) return true;
  const off = (v) => /^(false|no|off|0)$/i.test(String(v).trim());
  let set = null;
  for (let i = 0; i < globalArgs.length; i++) {
    if (globalArgs[i] !== "-c") continue;
    const m = /^["']?core\.usereplacerefs=(.*?)["']?$/i.exec(globalArgs[i + 1] || "");
    if (m) set = off(m[1]);
  }
  if (set !== null) return set;
  const configured = gitResult([...globalArgs, "config", "--type=bool", "--get", "core.useReplaceRefs"]);
  return configured.ok && configured.stdout.trim() === "false";
}
// Per repository selection: whether replacements are off, and the first replace ref (null: not listed).
const replaceStandIns = new Map();
function denyReplaceStandIns(globalArgs, where) {
  const stop = (why) => deny("cannot safely model " + where + ": " + why + ", and git would write the stand-in rather than "
    + "the object this guard reads. Remove the replace refs, or run it with --no-replace-objects, then retry.");
  const key = globalArgs.join("\0");
  if (!replaceStandIns.has(key)) {
    if (replacementsOff(globalArgs)) {
      replaceStandIns.set(key, { off: true });
    } else {
      const listed = gitResult([...globalArgs, "for-each-ref", "--count=1", "--format=%(refname)", REPLACE_REF_BASE()]);
      replaceStandIns.set(key, { off: false, found: listed.ok ? listed.stdout.trim() : null });
    }
  }
  const { off, found } = replaceStandIns.get(key);
  if (off) return;
  if (replaceRefStep) stop("`" + replaceRefStep + "` earlier in the same command may make or change a replace ref");
  const base = REPLACE_REF_BASE();
  if (found === null) stop("the replace refs under " + mask(base) + " could not be listed");
  if (found) stop("`git replace` stand-ins exist under " + (base === "refs/replace/" ? base : mask(base)));
}
// Whether a step makes or changes a replace ref (or may: update-ref reading its commands from stdin, a
// fetch whose refspec names the replace base), as the name of the step, or "".
function replaceRefChange(intent) {
  const base = REPLACE_REF_BASE().replace(/\/$/, "");
  const names = (a) => a.includes(base) || a.includes("refs/replace");
  if (intent.subcommand === "replace") {
    return intent.args.some((a) => /^(-l|--list|--format(=|$))/.test(a)) ? "" : "git replace";
  }
  if (intent.subcommand === "update-ref") {
    return intent.args.some((a) => a === "--stdin" || names(a)) ? "git update-ref" : "";
  }
  if (/^(fetch|pull|clone)$/.test(intent.subcommand)) {
    return intent.args.some(names) ? "git " + intent.subcommand : "";
  }
  return "";
}
// Carries out the index half of a tree-copy plan in the simulated index: `ls-tree` lists the
// source's entries and `update-index --index-info` writes them, mode 0 removing the ones the
// source lacks. Nothing here reads or writes the worktree. Paths are full names on both sides.
function stageTreeIntoIndex(globalArgs, env, plan, where) {
  const content = treeContent(globalArgs, env, plan, where);
  writeIndexEntries(globalArgs, env, content, where);
  return content;
}
// The source's entries under the plan's pathspecs, as a Map of full path -> { mode, sha }, with
// null for an index entry under them that the source lacks when the plan removes those (restore
// and reset do; checkout only with --no-overlay).
function treeContent(globalArgs, env, plan, where) {
  denyReplaceStandIns(globalArgs, where);
  const listed = gitResult([...globalArgs, "ls-tree", "-r", "-z", "--full-name", plan.source, "--", ...plan.pathspecs],
    { env, maxBuffer: MAX_GIT_OUTPUT });
  if (!listed.ok) denyGitModelFailure(where, listed);
  const content = new Map();
  for (const line of listed.stdout.split("\0").filter(Boolean)) {
    const tab = line.indexOf("\t");
    const [mode, , sha] = line.slice(0, tab).split(" ");
    content.set(line.slice(tab + 1), { mode, sha });
  }
  if (plan.removeMissing) {
    const indexed = gitResult([...globalArgs, "ls-files", "-z", "--full-name", "--", ...plan.pathspecs], { env });
    if (!indexed.ok) denyGitModelFailure(where, indexed);
    for (const f of new Set(indexed.stdout.split("\0").filter(Boolean))) {
      if (!content.has(f)) content.set(f, null);
    }
  }
  return content;
}
// The first of these full paths that git would pass through a content filter when it stages it from
// the worktree, or "". A path a checkout/restore brought back is staged by real git through the
// repository's clean filter, while the model writes the restored blob as it is: a clean filter that
// turns `base` into a credential committed it with no ask. Reported by review. A path with a
// `filter` attribute whose driver has a clean or process command, and a restored .gitattributes,
// which can assign one, are reported for the caller to refuse.
function filteredRestoredPath(globalArgs, env, files) {
  if (!files.length) return "";
  const attributes = files.find((f) => path.posix.basename(f) === ".gitattributes");
  if (attributes) return attributes;
  const top = gitResult([...globalArgs, "rev-parse", "--show-toplevel"]);
  if (!top.ok) denyGitModelFailure("the content filters of restored paths", top);
  // On stdin: a restored tree can list more paths than fit on a command line.
  const checked = gitResult([...globalArgs, "-C", top.stdout.trim(), "check-attr", "-z", "--stdin", "filter"],
    { env, input: files.join("\0") + "\0", maxBuffer: MAX_GIT_OUTPUT });
  if (!checked.ok) denyGitModelFailure("the content filters of restored paths", checked);
  const fields = checked.stdout.split("\0");
  let drivers = null;
  for (let i = 0; i + 2 < fields.length; i += 3) {
    const value = fields[i + 2];
    if (value === "unspecified" || value === "unset") continue;
    // Every driver with a clean or process command, read once: a `git config` call per distinct
    // driver ran a thousand of them past the hook timeout. Found while checking the fix. Git prints
    // the section and key in lower case and the driver name (the subsection) as written.
    if (drivers === null) {
      drivers = new Set();
      const listed = gitResult([...globalArgs, "config", "-z", "--get-regexp", "^filter\\..*\\.(clean|process)$"]);
      if (!listed.ok && !isExpectedGitAbsence(listed)) denyGitModelFailure("the content filters of restored paths", listed);
      for (const record of listed.stdout.split("\0")) {
        const key = record.split("\n", 1)[0];
        const m = /^filter\.(.*)\.(?:clean|process)$/s.exec(key);
        if (m) drivers.add(m[1]);
      }
    }
    if (drivers.has(value)) return fields[i];
  }
  return "";
}
function denyFilteredRestore(file, where) {
  deny("cannot safely model " + where + ": '" + file + "' is restored from history earlier in the same command "
    + "and staged through a content filter, which can change what is committed. Run the restore or checkout "
    + "as its own command, then stage and commit.");
}
// Writes full path -> { mode, sha } | null (removed) into the simulated index.
function writeIndexEntries(globalArgs, env, entries, where) {
  if (!entries.size) return;
  const format = gitResult([...globalArgs, "rev-parse", "--show-object-format"], { env });
  const zero = "0".repeat(format.ok && format.stdout.trim() === "sha256" ? 64 : 40);
  let info = "";
  for (const [f, e] of entries) info += (e ? e.mode + " " + e.sha : "0 " + zero) + "\t" + f + "\0";
  const written = gitResult([...globalArgs, "update-index", "-z", "--index-info"], { env, input: info });
  if (!written.ok) denyGitModelFailure(where, written);
}
// What an index-to-worktree checkout/restore writes into the worktree, as full path ->
// { mode, sha }: the stage-0 blob of a merged path; stage 2 or 3 for --ours/--theirs; for
// -m/--merge/--conflict, the conflicted file git recreates from stages 1–3, rebuilt here with
// `git merge-file -p` on copies of the three blobs in a private directory and hashed into the
// simulated object store. A path git would refuse (unmerged under a plain checkout, a stage that does
// not exist) is left out: the command fails on it and the worktree keeps its file. Returns a reason
// string when the result cannot be built.
function worktreeFromIndex(globalArgs, env, plan, where, into) {
  denyReplaceStandIns(globalArgs, where);
  const listed = gitResult([...globalArgs, "ls-files", "-s", "-z", "--full-name", "--", ...plan.pathspecs],
    { env, maxBuffer: MAX_GIT_OUTPUT });
  if (!listed.ok) denyGitModelFailure(where, listed);
  const stages = new Map();
  for (const record of listed.stdout.split("\0").filter(Boolean)) {
    const tab = record.indexOf("\t");
    const [mode, sha, stage] = record.slice(0, tab).split(" ");
    const f = record.slice(tab + 1);
    if (!stages.has(f)) stages.set(f, {});
    stages.get(f)[stage] = { mode, sha };
  }
  let diff3 = null;
  for (const [f, s] of stages) {
    let entry = s["0"] || null;
    if (!entry && plan.version === "ours") entry = s["2"] || null;
    if (!entry && plan.version === "theirs") entry = s["3"] || null;
    if (!entry && plan.version === "merge") {
      if (!s["2"] || !s["3"]) return "git " + where.replace(/^git /, "") + " recreates a conflict with a deleted side";
      if (diff3 === null) {
        let style = plan.style;
        if (!style) {
          const configured = gitResult([...globalArgs, "config", "--get", "merge.conflictStyle"], { env });
          style = configured.ok ? configured.stdout.trim() : "merge";
        }
        diff3 = /diff3/i.test(style);
      }
      entry = mergedConflict(globalArgs, env, s, diff3, where);
    }
    if (entry) into.set(f, entry);
  }
  return "";
}
function mergedConflict(globalArgs, env, s, diff3, where) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secret-guard-merge-"));
  // denyGitModelFailure below exits the process, and process.exit skips `finally`: every denied
  // merge left its three blob copies in the temp directory. Reported by review. The exit-time
  // removal createTemporaryIndex uses covers that path; `finally` still covers the normal one.
  const remove = () => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* already absent */ } };
  process.on("exit", () => { try { remove(); } catch (e) { /* an exit listener must not throw */ } });
  try {
    const copy = (name, e) => {
      const file = path.join(dir, name);
      let data = Buffer.alloc(0);
      if (e) {
        const blob = gitResult([...globalArgs, "cat-file", "blob", e.sha], { env, encoding: null, maxBuffer: MAX_GIT_OUTPUT });
        if (!blob.ok) denyGitModelFailure(where, blob);
        data = Buffer.isBuffer(blob.stdout) ? blob.stdout : Buffer.from(blob.stdout || "");
      }
      fs.writeFileSync(file, data);
      return file;
    };
    const ours = copy("ours", s["2"]), base = copy("base", s["1"]), theirs = copy("theirs", s["3"]);
    // merge-file exits with the number of conflicts; only a negative status (>= 128 here) fails.
    let merged;
    try {
      merged = execFileSync("git", ["merge-file", "-p", ...(diff3 ? ["--diff3"] : []),
        "-L", "ours", "-L", "base", "-L", "theirs", ours, base, theirs],
      { env, stdio: ["ignore", "pipe", "pipe"], maxBuffer: MAX_GIT_OUTPUT });
    } catch (e) {
      if (!Number.isInteger(e.status) || e.status >= 128 || !Buffer.isBuffer(e.stdout)) denyGitModelFailure(where, { status: e.status });
      merged = e.stdout;
    }
    const hashed = gitResult([...globalArgs, "hash-object", "-w", "--stdin"], { env, input: merged });
    if (!hashed.ok) denyGitModelFailure(where, hashed);
    return { mode: s["2"].mode, sha: hashed.stdout.trim() };
  } finally {
    remove();
    process.removeListener("exit", remove);
  }
}
// Which paths with modelled worktree content a `git add` stages: those under its pathspecs (all of
// them for `-A`/`-u` with none), only tracked ones for `-u`, no removals for --no-all, nothing for a
// dry run or -N. Pathspecs are compared as full paths; magic or a pathspec file selects everything,
// which only ever stages more modelled content, never less.
// `git add`'s options, read once for both consumers below. addedWorktreePaths and copySelections each
// had their own copy and they drifted: --no-all/--ignore-removal were known to one, -f/--force to the
// other, and both counted `add -N` as a dry run although intent-to-add does put the path in the index,
// where a later `commit -a` stages its content. Reported by review. -n/--dry-run stages nothing;
// -N/--intent-to-add records the path with no content (so it overlays no blob, but a copy onto it is
// selected); a `:`-magic pathspec or --pathspec-from-file selects what cannot be listed here.
function parseAddArgs(args) {
  const out = { dryRun: false, intentToAdd: false, update: false, all: false, keepRemoved: false,
    force: false, everything: false, words: [] };
  let dashDash = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!dashDash && a === "--") { dashDash = true; continue; }
    if (!dashDash && a.startsWith("--")) {
      const base = a.split("=")[0];
      if (base === "--dry-run") out.dryRun = true;
      else if (base === "--intent-to-add") out.intentToAdd = true;
      else if (base === "--update") out.update = true;
      else if (base === "--all" || base === "--no-ignore-removal") out.all = true;
      else if (base === "--no-all" || base === "--ignore-removal") out.keepRemoved = true;
      else if (base === "--force") out.force = true;
      else if (base === "--pathspec-from-file") { out.everything = true; if (!a.includes("=")) i++; }
      else if (base === "--chmod" && !a.includes("=")) i++;
      continue;
    }
    if (!dashDash && a.startsWith("-") && a.length > 1) {
      if (a.includes("n")) out.dryRun = true;
      if (a.includes("N")) out.intentToAdd = true;
      if (a.includes("u")) out.update = true;
      if (a.includes("A")) out.all = true;
      if (a.includes("f")) out.force = true;
      continue;
    }
    if (a.startsWith(":")) out.everything = true;
    out.words.push(a);
  }
  return out;
}
function addedWorktreePaths(intent, content, env) {
  const { dryRun, intentToAdd, update, all, keepRemoved, everything, words } = parseAddArgs(intent.args);
  if (dryRun || intentToAdd || !content.size) return new Map();
  const prefix = repoPrefix(intent.globalArgs);
  const full = words.map((w) => path.posix.normalize(path.posix.join(prefix, w)).replace(/\/+$/, "").replace(/^\.$/, ""));
  let selected = [...content.keys()].filter((f) => everything
    || (words.length ? full.some((p) => p === "" || f === p || f.startsWith(p + "/")) : update || all));
  if (update && selected.length) {
    const own = ownPathspecGit(intent.globalArgs, env);
    const tracked = gitResult([...own.args, "ls-files", "-z", "--full-name", "--",
      ...selected.map((f) => ":(top,literal)" + f)], own.options);
    if (!tracked.ok) denyGitModelFailure("git add", tracked);
    const set = new Set(tracked.stdout.split("\0").filter(Boolean));
    selected = selected.filter((f) => set.has(f));
  }
  const out = new Map();
  for (const f of selected) if (content.get(f) || !keepRemoved) out.set(f, content.get(f));
  return out;
}
function repoPrefix(globalArgs) {
  const prefix = gitResult([...globalArgs, "rev-parse", "--show-prefix"]);
  return prefix.ok ? prefix.stdout.trim() : "";
}
// Pathspecs as full paths from the top of the work tree, the way every modelled path is compared.
function fullPathspecs(globalArgs, pathspecs) {
  const prefix = repoPrefix(globalArgs);
  return pathspecs.map((p) => path.posix.normalize(path.posix.join(prefix, p)).replace(/\/+$/, "").replace(/^\.$/, ""));
}
// `git add` of a path that does not exist yet: the command line creates it before git runs
// (`echo x > new.txt && git add new.txt && git commit`). Replaying the add failed on the missing
// path and the whole command was denied as a Git model failure — including the allowlist case,
// where the write itself should have been the question. Such a path is dropped from the replay,
// because its content is whatever the earlier command writes, which is not on disk to read; that
// content is judged by inspectCreatedPaths instead. Returns the dropped words; a word git would
// match against the index is kept.
function pathsCreatedByTheLine(intent, env) {
  const root = gitResult([...intent.globalArgs, "rev-parse", "--show-toplevel"]);
  const prefix = gitResult([...intent.globalArgs, "rev-parse", "--show-prefix"]);
  if (!root.ok || !prefix.ok) return [];
  const cwd = path.resolve(root.stdout.trim(), prefix.stdout.trim());
  const candidates = [];
  let dashDash = false;
  for (let i = 0; i < intent.args.length; i++) {
    const a = intent.args[i];
    if (!dashDash && a === "--") { dashDash = true; continue; }
    if (!dashDash && a.startsWith("-")) {
      if (a === "--chmod" || a === "--pathspec-from-file") i++;
      continue;
    }
    if (!a || a.startsWith(":")) continue;
    candidates.push(a);
  }
  // One git process per word ran past the host's 60 s timeout, which fails open: `git add` with 6,000
  // words (12 KB) and a commit had no verdict after 120 s, where main denied at once. Reported by review.
  // The words are asked about together first; only when some word matches the index is each asked
  // alone, and that loop stops at the step deadline. A word git refuses (`../x`, outside the repository)
  // fails the whole query, and the add with it, so it denies at once rather than after thousands of calls.
  const unseen = [...new Set(candidates)].filter((word) => {
    try { fs.lstatSync(path.resolve(cwd, word)); return false; } catch (e) { return true; }
  });
  if (!unseen.length) return [];
  const anyTracked = gitResult([...intent.globalArgs, "ls-files", "-z", "--", ...unseen], { env });
  if (!anyTracked.ok) denyGitModelFailure("git " + intent.subcommand, anyTracked);
  if (!anyTracked.stdout) return unseen;
  const missing = [];
  for (const word of unseen) {
    denyPastStepDeadline("stages");
    const tracked = gitResult([...intent.globalArgs, "ls-files", "-z", "--", word], { env });
    if (tracked.ok && tracked.stdout) continue;
    missing.push(word);
  }
  return missing;
}
// The command line's simple commands in order, each with the directory it runs in (a `cd` carried
// forward as gitCommands does; null once a directory cannot be resolved), its quote-removed words
// and its raw text. Heredoc bodies are removed first, as everywhere else; their text is in the
// command and the inline scan reads it.
function lineCommands(command) {
  const out = [];
  let cwd = process.cwd(), unresolved = false;
  let previous = null;
  // Comments removed as gitCommands removes them: a `# note` line was a segment whose command `#`
  // read as an unknown writer. Reported by review.
  for (const { text, separator } of shellCommandSegmentsTagged(stripHeredocBodies(shellLineText(command)))) {
    if (separator === "&" || separator === "||") { cwd = process.cwd(); unresolved = false; }
    const parsed = shellSegments(text);
    const words = parsed.length ? parsed[0].filter((w) => w !== "") : [];
    if (!words.length) continue;
    const change = parseChdir(words);
    if (change) {
      if (change.modelError) unresolved = true;
      else cwd = path.resolve(cwd, homeExpanded(change.dir));
      previous = null;
      continue;
    }
    // `empty`: the word list drops an empty argument (`''`), which echo and printf do print as one.
    const entry = { cwd: unresolved ? null : cwd, words, text, piped: separator === "|" ? previous : null,
      empty: parsed.length > 0 && parsed[0].some((w) => w === "") };
    out.push(entry);
    previous = entry;
  }
  return out;
}
function homeExpanded(word) {
  if (word === "~" || word.startsWith("~/")) return path.join(os.homedir(), word.slice(1));
  return word.replace(/^\$(?:HOME|\{HOME\})(?=\/|$)/, os.homedir());
}
// A simple command's words from its command word on: past reserved words, assignments and the
// wrappers that exec what follows. Wrappers were not stripped, so `sudo cp …` and `command cp …` read
// as commands named sudo and command, their copy was never modelled, and `command cp
// ../ext/Leaky.swift App/Config.swift && git commit -am x` was allowed where the bare cp denied.
// Reported by review. A wrapper that changes the directory (`sudo -D`, `env -C`) or splits a string
// into the command (`env -S`) is kept, so what follows is not resolved against the wrong directory;
// one whose option makes it run nothing (`command -v cp`) yields no command at all, and one that
// runs a shell string (`script -c`, `flock -c`) yields that shell.
function commandWords(words) {
  let k = 0;
  for (;;) {
    while (k < words.length && (SHELL_CONTROL_PREFIXES.has(words[k]) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[k]))) k++;
    if (k >= words.length) return [];
    const base = commandBase(words[k]);
    if (EXEC_WRAPPERS.has(base)) {
      const start = wrapperCommandStart(words, k);
      if (start.metadata) return [];
      if (start.chdirs.length) return words.slice(k);
      if (start.body !== null) return ["sh", "-c", start.body];
      k = start.next;
      continue;
    }
    if (base === "env") {
      let j = k + 1;
      while (j < words.length && words[j].startsWith("-") && words[j] !== "--") {
        if (/^(-C|--chdir|-S|--split-string)/.test(words[j])) return words.slice(k);
        if (words[j] === "-u" || words[j] === "--unset") j++;
        j++;
      }
      if (words[j] === "--") j++;
      k = j;
      continue;
    }
    return words.slice(k);
  }
}
// The raw text of every simple command in the line that is not git, for "does anything else here
// name this path" — a check that only ever keeps the older, replayed answer.
function otherCommandText(command) {
  return lineCommands(command).filter((c) => commandBase(commandWords(c.words)[0] || "") !== "git")
    .map((c) => c.text).join("\n");
}
// A path resolved the way the file system will see it: the deepest existing ancestor through
// realpath (so /tmp and /private/tmp agree), the rest appended.
function canonicalPath(p) {
  let head = path.resolve(p);
  const tail = [];
  for (;;) {
    try { return path.join(fs.realpathSync(head), ...tail); } catch (e) { /* not there yet */ }
    const parent = path.dirname(head);
    if (parent === head) return path.resolve(p);
    tail.unshift(path.basename(head));
    head = parent;
  }
}
const UNRESOLVED_PATH_RE = /[$`*?[{~]/;
const COPY_WRITERS = new Set(["cp", "gcp", "install", "ginstall", "ditto", "ln", "gln", "mv", "gmv"]);
const LITERAL_PRODUCERS = new Set(["echo", "printf", ":", "true", "false"]);
// rsync options whose value is the next word. An unknown one leaves its value among the operands,
// where it reads as a source that does not exist — refused, never skipped.
const RSYNC_VALUE_OPTIONS = new Set(["--rsh", "--filter", "--exclude", "--include", "--exclude-from",
  "--include-from", "--files-from", "--temp-dir", "--partial-dir", "--backup-dir", "--suffix", "--chmod",
  "--chown", "--compare-dest", "--copy-dest", "--link-dest", "--log-file", "--log-file-format",
  "--out-format", "--password-file", "--remote-option", "--usermap", "--groupmap", "--max-size",
  "--min-size", "--timeout", "--contimeout", "--bwlimit", "--port", "--sockopts", "--protocol", "--iconv",
  "--checksum-choice", "--compress-choice", "--compress-level", "--info", "--debug", "--skip-compress",
  "--modify-window", "--block-size", "--rsync-path", "--max-delete", "--max-alloc", "--outbuf",
  "--stop-after", "--stop-at", "--write-batch", "--only-write-batch", "--read-batch", "--address"]);
// What one simple command writes, as { dest, kind, source, why, copying }: kind "text" (the content is in the
// command text, or empty), "dir" (an empty directory), "copy" (the content of `source`, a path on
// disk) or "unknown" (anything else: a download, a generator, stderr, an expansion). dest is null
// when the command writes a path that cannot be resolved before it runs. `copying` marks content
// taken from a file — resolvable ("copy") or not ("unknown") — which inspectCopiesIntoCommit follows
// into a commit however the path gets staged.
// A simple command's words split into what the command receives and what the shell redirects:
// output targets with their descriptor, input files, and whether a heredoc or here-string feeds it.
function splitRedirections(words) {
  const argv = [], targets = [], inputs = [];
  let heredoc = false, herestring = false;
  for (let k = 0; k < words.length; k++) {
    const w = words[k];
    let m;
    if ((m = /^(\d*|&)(>>?[|!]?)$/.exec(w))) { if (k + 1 < words.length) targets.push({ fd: m[1] || "1", word: words[++k], append: m[2].startsWith(">>") }); continue; }
    if ((m = /^(\d*|&)(>>?[|!]?)([^&].*)$/.exec(w))) { targets.push({ fd: m[1] || "1", word: m[3], append: m[2].startsWith(">>") }); continue; }
    if (/^\d*>&/.test(w)) continue;
    if (w === "<<<") { herestring = true; k++; continue; }
    if (w.startsWith("<<<")) { herestring = true; continue; }
    if (w === "<<" || w === "<<-") { heredoc = true; k++; continue; }
    if (w.startsWith("<<")) { heredoc = true; continue; }
    if (w === "<") { if (k + 1 < words.length) inputs.push(words[++k]); continue; }
    if (/^<[^<(]/.test(w)) { inputs.push(w.slice(1)); continue; }
    argv.push(w);
  }
  return { argv, targets, inputs, heredoc, herestring };
}
// Programs whose standard output is made from the files they are given (or their standard input),
// so a redirect or tee of that output copies those files. Only `cat f >` with one file was known;
// `cat header.swift Leaky.swift > App/Config.swift`, `sed 's/a/b/' Leaky.swift > App/Config.swift`,
// `head -n 50 Leaky.swift > …` and `cat Leaky.swift | tee App/Config.swift` were 'unknown' content,
// which the commit inspection skipped, and each committed the token. Reported by review. Every file
// operand is classified as a source of the written path. Per program:
// - values:  options whose value is the next word (never a file operand);
// - script:  the first operand is a program or pattern (sed, awk, grep) unless one of `scriptOptions`
//            supplied it;
// - stdinOnly: operands are never input files (tee writes them, tr takes none);
// - maxInputs: operands past this many are not inputs (`uniq in out` writes `out`).
// A transformation (sed, tr, sort) may change the text; the source is classified as it is on disk,
// which is where a credential it carries is visible.
const STREAM_READERS = new Map(Object.entries({
  cat: {}, tac: {}, rev: {},
  tee: { values: [], stdinOnly: true },
  tr: { stdinOnly: true },
  head: { values: ["-n", "-c", "--lines", "--bytes"] },
  tail: { values: ["-n", "-c", "--lines", "--bytes", "-s", "--sleep-interval", "--pid"] },
  sed: { values: ["-e", "--expression", "-f", "--file", "-l", "--line-length"], script: true, scriptOptions: ["-e", "--expression", "-f", "--file"] },
  gsed: { values: ["-e", "--expression", "-f", "--file", "-l", "--line-length"], script: true, scriptOptions: ["-e", "--expression", "-f", "--file"] },
  awk: { values: ["-F", "-v", "-f", "--field-separator", "--assign", "--file"], script: true, scriptOptions: ["-f", "--file"] },
  gawk: { values: ["-F", "-v", "-f", "--field-separator", "--assign", "--file"], script: true, scriptOptions: ["-f", "--file"] },
  mawk: { values: ["-F", "-v", "-f"], script: true, scriptOptions: ["-f"] },
  nawk: { values: ["-F", "-v", "-f"], script: true, scriptOptions: ["-f"] },
  sort: { values: ["-k", "--key", "-t", "--field-separator", "-o", "--output", "-S", "--buffer-size", "-T",
    "--temporary-directory", "--parallel", "--batch-size"] },
  cut: { values: ["-d", "--delimiter", "-f", "--fields", "-c", "--characters", "-b", "--bytes", "--output-delimiter"] },
  uniq: { values: ["-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"], maxInputs: 1 },
  nl: { values: ["-b", "-d", "-f", "-h", "-i", "-l", "-n", "-s", "-v", "-w"] },
  fold: { values: ["-w", "--width"] },
  expand: { values: ["-t", "--tabs"] },
  unexpand: { values: ["-t", "--tabs"] },
  paste: { values: ["-d", "--delimiters"] },
  grep: { values: ["-e", "-f", "-m", "-A", "-B", "-C", "--regexp", "--file", "--max-count", "--context",
    "--after-context", "--before-context", "--include", "--exclude", "--label"], script: true, scriptOptions: ["-e", "-f", "--regexp", "--file"] },
  egrep: { values: ["-e", "-f", "-m", "-A", "-B", "-C"], script: true, scriptOptions: ["-e", "-f"] },
  fgrep: { values: ["-e", "-f", "-m", "-A", "-B", "-C"], script: true, scriptOptions: ["-e", "-f"] },
  // `jq '.version="1.1.0"' package.json > tmp.json`, for the temp-file edit followed in
  // inspectCopiesIntoCommit. The two-word options (--arg name value) skip only the name, so the
  // value reads as an input file and a missing one refuses; --slurpfile/--rawfile's file is read.
  jq: { values: ["--indent", "-L", "--arg", "--argjson", "--slurpfile", "--rawfile"], script: true, scriptOptions: ["-f", "--from-file"] },
}));
const MAX_PIPE_DEPTH = 16;
// What a simple command prints on its standard output: { kind: "text" } (text in the command, or
// nothing), { kind: "files", files, exact } (made from those files, as written in the command; exact
// when it is the bytes of that one file) or { kind: "unknown", why }. A reader with no file operand
// reads its standard input: a redirected file, a literal heredoc or here-string, or the previous stage
// of a pipeline, followed back.
// What echo or printf prints, for the exact subset this guard can reproduce byte for byte: null when
// the command prints nothing to model (`:`, `true`, `printf -v`), the text when it is in the subset,
// and undefined for anything else, which commandStream reads as unknown content. A decoder for the
// rest (escapes, brace lists, flags, widths, numeric conversions, `%b`, `%c`) always differed from the
// shell somewhere: `%02d` of 7 prints "07", `'' AK IA…` is a key whose empty argument a filter dropped,
// `\x25s` is a literal `%s`, `\x80` is one byte, a brace list multiplies 2^40 words, and an escape
// past U+10FFFF threw out of the hook. Reported by review. The subset:
// - the command word is the bare builtin name, not a path (`/usr/bin/printf` has other escapes), and no
//   argument is empty (the word list kept it only as a marker: entry.empty);
// - no backslash the shell consumed (a count that differs from the raw text), no brace and no quote
//   in any argument word, and no backslash in one either, bar printf's `\n` in its format;
// - echo with at most the option `-n`;
// - printf with only `%s`, `%%` and `%.Ns` (a plain decimal N, on an ASCII argument: bash counts bytes)
//   in its format, every argument consumed within the repetition cap;
// - no unquoted `*`, `?`, `[` or extended-glob opener in the command: the shell prints the names on disk
//   it matches instead (`printf '%s\n' AKIA????????????????` prints a file's name, and the pattern is
//   clean). A quoted pattern is text.
// A clean write that used an escape, a brace list or a numeric format is unknown now, as on main.
function producedText(word, args, entry) {
  const name = commandBase(word);
  if (name !== "echo" && name !== "printf") return null;
  if (word !== name || entry.empty) return undefined;
  if (/[*?[]|[+@!]\(/.test(entry.text.replace(/'[^']*'|"(?:[^"\\]|\\.)*"/g, ""))) return undefined;
  const count = (text) => (text.match(/\\/g) || []).length;
  if (count(entry.text) !== count(entry.words.join(""))) return undefined;
  if (args.some((w) => /[{}'"]/.test(w))) return undefined;
  if (name === "echo") {
    if (args.some((w) => w.includes("\\"))) return undefined;
    let k = 0;
    while (args[k] === "-n") k++;
    // Another option (`-e`, `-nE`, `-nn`) changes what is printed.
    if (/^-[neE]+$/.test(args[k] || "")) return undefined;
    return args.slice(k).join(" ");
  }
  const rest = args[0] === "--" ? args.slice(1) : args.slice();
  if (!rest.length || rest[0] === "-v") return null;
  const format = rest.shift();
  if (format.startsWith("-") || rest.some((w) => w.includes("\\"))) return undefined;
  // One tokenisation for the check, the count and the output: whatever it leaves is a `%` or a
  // backslash this guard does not reproduce.
  const TOKEN = /\\n|%%|%s|%\.(\d+)s/g;
  if (/[%\\]/.test(format.replace(TOKEN, ""))) return undefined;
  let conversions = 0;
  format.replace(TOKEN, (m) => { if (m[1] === "s" || m[1] === ".") conversions++; return ""; });
  let out = "", guard = 0, bad = false;
  do {
    out += format.replace(TOKEN, (m, precision) => {
      if (m === "\\n") return "\n";
      if (m === "%%") return "%";
      const value = rest.length ? rest.shift() : "";
      if (precision === undefined) return value;
      if (/[^\x00-\x7f]/.test(value)) bad = true;
      return value.slice(0, parseInt(precision, 10));
    });
  } while (rest.length && conversions && ++guard < 64);
  // An argument left over (a format with no conversion, or past the cap) is not modelled.
  return bad || rest.length ? undefined : out;
}
// `literal` marks the text a created path may be judged from (inspectCreatedPaths): what the exact
// printf/echo subset prints, nothing at all, or a plain `cat` of a literal heredoc. Any other text
// (`tr` on a here-string, a pipe, `tee`) is text the command line shows but the shell may rewrite.
function commandStream(entry, command, depth) {
  const { argv, inputs, heredoc, herestring } = splitRedirections(commandWords(entry.words));
  if (!argv.length) return { kind: "text", literal: true };
  const name = commandBase(argv[0]);
  const expands = /[$`]/.test(entry.text);
  if (LITERAL_PRODUCERS.has(name)) {
    if (expands) return { kind: "unknown", why: name + " expands a variable or substitution" };
    // printf fills its format: `printf '%s%s' AKIA12345678 90123456` printed a key the command text never
    // shows. What they print is modelled for the exact subset producedText reproduces and classified;
    // anything else (an escape, a brace list, a flag, a width, a numeric conversion) is unknown, so it
    // is never replaced by a smaller or safer text. Reported by review.
    // A generic literal the model reveals counts too: the inline scan read only the command text, so a
    // format that assembles `password = "…"` committed it with no ask. Reported by review.
    const printed = producedText(argv[0], argv.slice(1), entry);
    if (printed === undefined) return { kind: "unknown", why: name + " writes text this guard does not reproduce exactly" };
    const printedVerdict = printed === null ? "" : classifySelfIssued(printed).verdict;
    if (printedVerdict && !classify(printed).verdict) {
      return { kind: "unknown", why: name + " writes its own secret-guard:ignore marker, which exempts nothing" };
    }
    if (printedVerdict === "deny" || (printedVerdict && !classify(entry.text).verdict)) {
      return { kind: "unknown", why: name + " prints a credential its escapes or format assemble" };
    }
    return { kind: "text", literal: true };
  }
  const reader = STREAM_READERS.get(name);
  if (!reader) return { kind: "unknown", why: name + " produces it" };
  const values = reader.values || [];
  let files = [], scriptGiven = false, dashDash = false;
  for (let k = 1; k < argv.length; k++) {
    const a = argv[k];
    if (!dashDash && a === "--") { dashDash = true; continue; }
    if (!dashDash && a.startsWith("-") && a.length > 1) {
      const long = a.startsWith("--");
      const option = long && a.includes("=") ? a.slice(0, a.indexOf("=")) : a;
      if ((reader.scriptOptions || []).some((o) => o === option || (!long && o.length === 2 && a.startsWith(o)))) scriptGiven = true;
      if (!long && name.endsWith("sed") && /^-[A-Za-z]*[ef]/.test(a)) scriptGiven = true;
      if (option === a && values.includes(a)) k++;
      continue;
    }
    files.push(a);
  }
  if (reader.script && !scriptGiven) files.shift();
  if (reader.stdinOnly) files = [];
  if (reader.maxInputs) files = files.slice(0, reader.maxInputs);
  const out = files.filter((f) => f !== "-");
  if (!files.length || files.includes("-")) {
    const literalHeredoc = heredoc && heredocIsLiteral(command, entry.text);
    if (inputs.length > 1) return { kind: "unknown", why: name + " reads more than one redirected input" };
    if (inputs.length === 1) out.push(inputs[0]);
    else if (heredoc || herestring) {
      if (heredoc && heredocSelfMarked(command, entry.text)) {
        return { kind: "unknown", why: name + " writes a heredoc with its own secret-guard:ignore marker, which exempts nothing" };
      }
      if (!(literalHeredoc || (herestring && !expands))) return { kind: "unknown", why: name + " reads an expanded heredoc" };
    } else if (entry.piped) {
      if (depth >= MAX_PIPE_DEPTH) return { kind: "unknown", why: "the pipeline is too long to follow" };
      const upstream = commandStream(entry.piped, command, depth + 1);
      if (upstream.kind === "unknown") return upstream;
      if (upstream.kind === "files") out.push(...upstream.files);
    } else {
      return { kind: "unknown", why: name + " reads its standard input" };
    }
  }
  if (out.length) return { kind: "files", files: out };
  return { kind: "text", literal: name === "cat" && argv.length === 1 && heredoc && !herestring && !entry.piped };
}
// Whether the heredoc(s) a simple command reads are literal text: a quoted delimiter always is, an
// unquoted one only when its OWN body holds no `$` or backtick. The test used to run on the whole
// command, so `cat > Model.swift <<EOF … EOF` followed by the standard `git commit -m "$(cat <<'MSG'
// … MSG)"` read as unknown content — the message's substitution, not the file's body, carried the
// `$` — and a clean new file was refused. Reported by review. The bodies are found in the original
// command by the opener line that holds this command's text; every match counts, so two identical
// commands with different bodies are judged by the less literal one, and no match at all falls back
// to the old whole-command test.
const heredocBodyCache = { command: null, bodies: [] };
function heredocBodies(command) {
  if (heredocBodyCache.command === command) return heredocBodyCache.bodies;
  const lines = command.split("\n");
  const bodies = [];
  for (let i = 0; i < lines.length; i++) {
    const openers = heredocOpeners(lines[i]);
    if (!openers.length) continue;
    const line = lines[i];
    for (const opener of openers) {
      let j = i + 1;
      let expands = false;
      const body = [];
      for (; j < lines.length; j++) {
        const candidate = opener.dash ? lines[j].replace(/^\t+/, "") : lines[j];
        if (candidate === opener.tag) break;
        if (/[$`]/.test(lines[j])) expands = true;
        body.push(lines[j]);
      }
      // An unquoted body also loses each backslash-newline: a key split as `…12345678\` and
      // `90123456` is written whole while the command text shows it in two. The joined body is
      // classified, and one that holds a credential is not literal. Reported by review.
      // Any verdict counts, not only a deny: `pass\` and `word = "…"` joined is a generic literal (an
      // ask, or a deny in strict mode), and the body was still taken for literal text, so the file it
      // wrote was committed with no ask. Reported by review.
      if (!opener.quoted && !expands && body.some((l) => /\\$/.test(l))) {
        const joined = body.join("\n").replace(/\\\n/g, "");
        if (classify(joined).verdict) expands = true;
      }
      // A marker in the body is written by this command, so it exempts nothing (classifySelfIssued). An
      // unquoted body is judged as written, its backslash-newlines joined: a token split by one beside its
      // own marker was committed. Reported by review.
      const text = opener.quoted ? body.join("\n") : body.join("\n").replace(/\\\n/g, "");
      const selfMarked = text.includes("secret-guard:ignore") && classifySelfIssued(text).verdict !== classify(text).verdict;
      bodies.push({ line, literal: opener.quoted || !expands, selfMarked });
      i = Math.min(j, lines.length - 1);
    }
  }
  heredocBodyCache.command = command;
  heredocBodyCache.bodies = bodies;
  return bodies;
}
function heredocIsLiteral(command, entryText) {
  const mine = heredocBodies(command).filter((b) => b.line.includes(entryText));
  if (!mine.length) return /<<-?\s*(['"]|\\)/.test(entryText) || !/[$`]/.test(command);
  return mine.every((b) => b.literal);
}
// Whether a heredoc this simple command reads exempts a hit by a marker it carries itself.
function heredocSelfMarked(command, entryText) {
  return heredocBodies(command).some((b) => b.line.includes(entryText) && b.selfMarked);
}
function commandWrites(entry, command) {
  const writes = [];
  const words = commandWords(entry.words);
  const resolve = (w) => {
    const expanded = homeExpanded(w);
    if (entry.cwd === null || UNRESOLVED_PATH_RE.test(expanded)) return null;
    return canonicalPath(path.resolve(entry.cwd, expanded));
  };
  const { argv, targets } = splitRedirections(words);
  const name = commandBase(argv[0] || "");
  const operands = argv.slice(1).filter((a) => !a.startsWith("-") || a === "-");
  // One write per file the content comes from, each classified from that file. `append` marks `>>` and
  // `tee -a`, `literal` text that is exact (commandStream).
  const writeStream = (dest, made, append) => {
    if (made.kind !== "files") {
      writes.push({ dest, kind: made.kind, why: made.why || "", copying: false, append, literal: made.literal === true });
      return;
    }
    for (const file of made.files) {
      const source = resolve(file);
      writes.push({ dest, kind: source ? "copy" : "unknown", source,
        why: source ? "" : "its source '" + file + "' cannot be resolved", copying: true, append });
    }
  };
  for (const t of targets) {
    writeStream(resolve(t.word), t.fd === "1" || t.fd === "&" ? commandStream(entry, command, 0)
      : { kind: argv.length ? "unknown" : "text", why: "it receives an error stream" }, t.append);
  }
  if (name === "tee") {
    // `tee f < src` writes src's content to f like `cat src > f`; it read as unknown.
    const made = commandStream(entry, command, 0);
    const append = argv.some((a, k) => k > 0 && (a === "--append" || /^-[A-Za-z]*a/.test(a)));
    for (const o of operands) writeStream(resolve(o), made, append);
  } else if (name === "touch") {
    for (let k = 1; k < argv.length; k++) {
      if (/^-[rtdA]$/.test(argv[k])) { k++; continue; }
      if (!argv[k].startsWith("-")) writes.push({ dest: resolve(argv[k]), kind: "text", literal: true });
    }
  } else if (name === "mkdir") {
    for (let k = 1; k < argv.length; k++) {
      if (argv[k] === "-m") { k++; continue; }
      if (!argv[k].startsWith("-")) writes.push({ dest: resolve(argv[k]), kind: "dir" });
    }
  } else if (COPY_WRITERS.has(name) || name === "rsync") {
    const rsync = name === "rsync";
    // rsync reads a host:path operand over the network; nothing local says what it holds.
    const remote = (w) => rsync && /^[^/]*:/.test(w);
    const positional = [];
    let target = null, symbolic = false, dashDash = false;
    for (let k = 1; k < argv.length; k++) {
      const a = argv[k];
      if (!dashDash && a === "--") { dashDash = true; continue; }
      if (!dashDash && a.startsWith("-") && a.length > 1) {
        if (rsync) {
          if (RSYNC_VALUE_OPTIONS.has(a) || /^-[A-Za-z]*[efTMB]$/.test(a)) k++;
          continue;
        }
        if (a === "-t" || a === "--target-directory") { target = argv[++k] || ""; continue; }
        if (a.startsWith("--target-directory=")) { target = a.slice(a.indexOf("=") + 1); continue; }
        if (COPY_VALUE_OPTIONS.has(a)) { k++; continue; }
        if (a === "--symbolic" || (/^-[A-Za-z]+$/.test(a) && a.includes("s") && name.endsWith("ln"))) symbolic = true;
        continue;
      }
      positional.push(a);
    }
    if (target === null) target = positional.length > 1 ? positional.pop() : null;
    if (target !== null) {
      const destination = remote(target) ? null : resolve(target);
      let directory = positional.length > 1 || target.endsWith("/");
      if (!directory && destination) { try { directory = fs.statSync(destination).isDirectory(); } catch (e) { /* new path */ } }
      for (const s of positional) {
        const source = remote(s) ? null : resolve(s);
        // ditto copies a directory's CONTENTS into the destination; a file goes inside it. So do
        // rsync and BSD cp given `dir/`, and every cp given `dir/.`.
        let merge = false;
        const contents = name === "ditto" || ((rsync || /^g?cp$/.test(name)) && /\/\.?$/.test(s));
        if (contents && source) { try { merge = fs.statSync(source).isDirectory(); } catch (e) { /* missing */ } }
        const dest = destination && (directory && !merge ? path.join(destination, path.basename(source || s)) : destination);
        // A directory's tree is not followed: classifying a large one past the host's timeout, which fails
        // open, let a line with a staged credential through where main denied it at once; the source is
        // unresolved, so a staging step that selects the destination denies. Reported by review.
        let tree = false;
        if (source && !symbolic) { try { tree = fs.statSync(source).isDirectory(); } catch (e) { /* missing */ } }
        if (symbolic) writes.push({ dest, kind: "text" });
        else if (tree) writes.push({ dest, kind: "unknown", source: null, why: "a directory copy is not followed", copying: true });
        else writes.push({ dest, kind: source ? "copy" : "unknown", source, why: source ? "" : "its source '" + s + "' cannot be resolved", copying: true });
      }
    }
  }
  return writes;
}
// A `git add` of a path that does not exist before the command runs: the line creates it first.
// The ask this replaced never looked at the content, so `cp ~/Downloads/GoogleService-Info.plist
// App-Info.plist && git add App-Info.plist && git commit -m 'Add config'` — denied before the
// simulation rewrite — only asked, with no word about the key in the plist. Reported by review.
// Every command in the line that writes the path (or a directory holding it, or a file under it) is
// found and judged by where its content comes from:
// - text in the command that is exact and written once: an `echo`/`printf` from the subset producedText
//   reproduces, or a plain `cat` of a literal heredoc, redirected into it (and `touch`, `mkdir`): the
//   inline scan of the command already read it;
// - anything else — a copy, move or link (`cp`/`install`/`ditto`/`ln`/`mv`/`rsync`), `cat`/`tee`/a pipe/
//   stdin/a here-string, any transformation, an append, a second write to the same path, `curl -o`,
//   `wget -O`, a generator, a path nothing in the line visibly writes, or a command that names it in a
//   way this does not parse — has content this cannot reproduce before the command runs, and denies
//   as origin/main does. A copy was judged from its source as it is on disk, which an earlier step in
//   the line can rewrite (`printf B >> src && cp src new`), and the streams that feed a write (`tr`,
//   `cat - f`, a FIFO, a here-string's quotes) each had a way to make it differ from the text shown.
//   Never an ask that skips the scan. Reported by review.
const MAX_COPIED_FILES = 2000;
function inspectCreatedPaths(intent, words, command) {
  const root = gitResult([...intent.globalArgs, "rev-parse", "--show-toplevel"]);
  if (!root.ok) denyGitModelFailure("git " + intent.subcommand, root);
  const top = canonicalPath(root.stdout.trim());
  const cwd = path.resolve(top, repoPrefix(intent.globalArgs));
  const entries = lineCommands(command);
  const writes = entries.map((e) => ({ entry: e, writes: commandWrites(e, command) }));
  const commitAt = lastCommittingCommand(entries, command);
  const cannot = (word, why) => deny("git " + intent.subcommand + " stages '" + word + "', which "
    + why + ", so its content cannot be inspected before the command runs. Create the file first, "
    + "then commit it in a separate command");
  // The files the line writes under the paths, relative to the top, for the caller's content-filter check.
  const files = [];
  // Paths are compared folded: `>> K.TXT` and an NFD spelling of an NFC name reach the same file on a
  // case-insensitive or normalising file system, and a second write under either spelling was not seen.
  // Reported by review. Each path is folded once: folding every write again for every word made `touch`
  // of 5,300 paths and a `git add` of them take 60 s, past the host's timeout, which fails open. Reported
  // by review. The loop also stops at the step deadline.
  const folded = new Map();
  const fold = (p) => {
    if (!folded.has(p)) folded.set(p, p.normalize("NFC").toLowerCase());
    return folded.get(p);
  };
  const under = (a, b) => fold(a) === fold(b) || fold(a).startsWith(fold(b) + path.sep);
  const lineWrites = writes.flatMap(({ writes: list }) => list).filter((w) => w.dest !== null);
  withAllowlistRoot(top, () => {
    for (const word of words) {
      denyPastStepDeadline("stages");
      const target = canonicalPath(path.resolve(cwd, homeExpanded(word)));
      // A file the line writes more than once, or by an append, holds the pieces joined: `printf A > k &&
      // printf B >> k` is a key and each write is clean alone. Reported by review.
      const touching = lineWrites.filter((w) => under(w.dest, target) || under(target, w.dest));
      if (touching.some((w) => w.append)) {
        cannot(word, "is appended to in this command (the pieces are joined)");
      }
      for (const w of touching) {
        const relative = w.kind === "dir" ? "" : path.relative(top, w.dest).split(path.sep).join("/");
        if (relative && !relative.startsWith("..")) files.push(relative);
      }
      if (touching.some((w) => w.kind !== "dir" && touching.some((o) => o !== w && fold(o.dest) === fold(w.dest)))) {
        cannot(word, "is written more than once in this command (the pieces are joined)");
      }
      let found = false;
      for (const { entry, writes: list } of writes) {
        const first = commandWords(entry.words)[0] || "";
        const relevant = list.filter((w) => w.dest === null || under(w.dest, target) || under(target, w.dest));
        if (!relevant.length) {
          // A command that names the path without a write this parses (`curl -o cfg.plist`, a
          // nested shell, `dd of=…`) may be what creates it. git itself is judged by the model.
          if (commandBase(first) !== "git" && entry.text.includes(path.basename(target))) {
            cannot(word, "'" + commandBase(first) + "' writes in a way that cannot be followed");
          }
          continue;
        }
        for (const w of relevant) {
          if (w.dest === null) cannot(word, "'" + commandBase(first) + "' writes a path that cannot be resolved first");
          if (w.kind === "unknown") cannot(word, "'" + commandBase(first) + "' creates it (" + (w.why || "unreadable content") + ")");
          found = true;
          // Only exact literal text is modelled; a copy, a link, a stream or a transformation is not.
          if (w.kind === "copy" || (w.kind === "text" && !w.literal)) {
            cannot(word, "'" + commandBase(first) + "' writes it from something other than literal text this guard reproduces exactly");
          }
        }
      }
      if (!found) cannot(word, "does not exist and nothing in this command visibly creates it");
      // A program whose writes are not visible here (`./gen.sh`, `npm run build`, `python x.py`)
      // may overwrite the path after the command that visibly creates it — but only one that runs
      // before the commit, and only one that can write files at all. Every command in the line
      // counted, so `echo '# Docs' > Docs/README.md && git add Docs && git commit -m docs && swift
      // build` and `rm -f old.md && echo x > new.md && git add new.md && git commit -m x` were
      // refused. Reported by review. The line's last command that can commit bounds it
      // (lastCommittingCommand), as in inspectCopiesIntoCommit.
      writes.forEach(({ entry }, index) => {
        if (index >= commitAt) return;
        const rawFirst = commandWords(entry.words)[0] || "";
        const first = commandBase(rawFirst);
        // A command named by a path is not the tool its basename says: `./x/true > fresh.txt` trusted as
        // `true`, and so did `touch` and `cat`. Reported by review. `git` is judged by its subcommand below.
        if (rawFirst && rawFirst !== first && first !== "git") {
          cannot(word, "may be written by '" + first + "', which is named by a path, so it may not be that program");
        }
        const gitWriter = first === "git" ? gitFileWriter(commandWords(entry.words)) : "";
        if (gitWriter) cannot(word, "may be written by '" + gitWriter + "', which runs in the same command");
        if (first && !TRANSPARENT_COMMANDS.has(first) && !NON_WRITING_COMMANDS.has(first)) {
          cannot(word, "may be written by '" + first + "', which runs in the same command");
        }
      });
    }
  });
  return files;
}
// `git config -f/--file` (git takes any unambiguous prefix, and an attached value) names a file to write.
const CONFIG_FILE_OPTION_RE = /^(?:-[A-Za-z]*f|--f(?:i(?:le?)?)?(?:=|$))/;
// The `git` step in a line that writes a file of its own choosing, which commandWrites does not model: `git
// apply` patches the worktree (not with --cached or --check) and `git config --file` rewrites any file, so a
// path a literal write created earlier holds something else by the commit. Reported by review.
function gitFileWriter(words) {
  const parsed = parseGitCommand(words);
  if (!parsed) return "";
  if (parsed.subcommand === "apply" && !parsed.args.some((a) => a === "--cached" || a === "--check")) return "git apply";
  if (parsed.subcommand === "config" && parsed.args.some((a) => CONFIG_FILE_OPTION_RE.test(a))) return "git config --file";
  return "";
}
// Commands whose every write commandWrites models, or that write nothing.
const TRANSPARENT_COMMANDS = new Set([...COPY_WRITERS, ...LITERAL_PRODUCERS, "touch", "mkdir", "cat", "tee",
  "ls", "test", "[", "pwd", "chmod", "git", "head", "tail", "cut", "tr", "rev", "tac", "nl", "fold", "expand",
  "unexpand", "paste", "grep", "egrep", "fgrep", "wc"]);
// Commands that delete, wait or print but never write a file's content: removing a path cannot put a
// credential in it (a removed path the add then names fails the add).
const NON_WRITING_COMMANDS = new Set(["rm", "rmdir", "unlink", "sleep", "wait", "date", "which", "whoami",
  "uname", "basename", "dirname", "realpath", "stat", "du", "df", "file", "cmp", "shasum", "sha1sum",
  "sha256sum", "md5", "md5sum",
  // Shell builtins that write no file: `set -e` before `echo x > new.txt && git add && git commit`
  // read as an unknown writer and denied a clean commit. Reported by review. Not `alias` and `trap`:
  // an alias stands in for the next line's `echo` (`alias echo='cat parts.txt'`), and a DEBUG trap runs
  // before every command after it, so each can write the path.
  "set", "export", "unset", "shopt", "unalias", "readonly", "declare", "local", "typeset",
  "umask", ":", "true", "false"]);
// Content a copy in the line writes into the repository, wherever a staging step picks it up. The
// created-path inspection above only covers a missing path named explicitly in `git add`, and the
// simulation replays each add against the worktree as it is BEFORE the command, so a copy that
// lands on a path staged any other way was never read: `cp $EXT/Leaky.swift App/Leaky.swift && git
// add -A && git commit`, `cp $EXT/Leaky.swift App/Config.swift && git commit -am x` (an existing
// tracked file overwritten), `cp $EXT/Leaky.swift App/ && git add App && git commit`, `cp -R
// $EXT/dir/. App/ && git add -A && git commit` were all allowed with a token in the source.
// Reported by review. For every write whose content comes from a file (cp, install, ditto, ln, mv,
// rsync, `cat f >`, `tee f < src`), the paths it writes that a staging step before or at this commit
// would stage — an add's pathspecs, directory, `.`, `-A`, or `-u`/`commit -a`/a commit pathspec for
// tracked paths — are classified from the SOURCE: every file under a copied directory (bounded as
// above), ignored paths skipped unless the add forces them. A source that cannot be resolved
// before the command runs (`cp "$EXT/x" App/`) denies, as does a copy whose destination cannot be
// resolved and whose source cannot either. Copies after the last command that can commit are not
// judged: no commit in the line holds them.
function copySelections(stagers, intent, commit) {
  const selections = [];
  const selection = (globalArgs, words, trackedOnly, everything, force) => {
    if (!everything && words.some((w) => /[*?[]/.test(w) || w.startsWith(":"))) everything = true;
    selections.push({ trackedOnly, everything, force, paths: everything ? [] : fullPathspecs(globalArgs, words) });
  };
  for (const s of stagers) {
    const { dryRun, update, all, force, everything, words } = parseAddArgs(s.args);
    if (dryRun) continue;
    if (words.length || everything) selection(s.globalArgs, words, update, everything, force);
    else if (update || all) selection(s.globalArgs, [], update, true, force);
  }
  if (commit.pathspecs.length) selection(intent.globalArgs, commit.pathspecs, true, false, false);
  else if (commit.all) selection(intent.globalArgs, [], true, true, false);
  return selections;
}
function inspectCopiesIntoCommit(stagers, intent, commit, command, env) {
  const selections = copySelections(stagers, intent, commit);
  if (!selections.length) return;
  // Copies anywhere in the line, and writes whose content is unknown (a program's output, an
  // expanded echo) before the commit. An unknown write was skipped, so a path a later add or
  // `commit -a` staged went in unread; it now denies as "cannot be inspected" unless nothing stages
  // it or git ignores it. Reported by review. Only writes before the line's last command that can
  // commit count (lastCommittingCommand): after it, `git commit -am x && swift test 2>&1 | tee
  // test.log` writes a file no commit in the line holds.
  const copies = [];
  const entries = lineCommands(command);
  const commitAt = lastCommittingCommand(entries, command);
  // Copies count only up to the last command that can commit — any git, or any program whose
  // writes are not modelled (a wrapper, a shell, xargs, a script). Every copy counted, so `git add
  // -A && git commit -m x && swift build -c release && cp .build/release/tool bin/` and `git commit
  // -am wip && mv /tmp/new.txt App/` were denied for a file no commit in the line holds. Reported by
  // review. The LAST such command bounds it, not the first: `git commit -am x && cp Leaky.swift
  // App/Config.swift && git commit -am y` commits the copy in the second commit. A command that
  // names git or runs a substitution anywhere (`echo "$(git commit -am x)"`) counts, and a line
  // where none is found counts every copy, as before.
  let lastCommitter = -1;
  entries.forEach((entry, index) => {
    const first = commandBase(commandWords(entry.words)[0] || "");
    if (/(?:^|[^\w.-])git(?:[^\w.-]|$)|\$\(|`/.test(entry.text)
        || (first && !TRANSPARENT_COMMANDS.has(first) && !NON_WRITING_COMMANDS.has(first))) lastCommitter = index;
  });
  if (lastCommitter < 0) lastCommitter = entries.length;
  const lineWrites = entries.map((entry) => commandWrites(entry, command));
  entries.forEach((entry, index) => {
    for (const w of lineWrites[index]) {
      if ((w.copying && index <= lastCommitter) || (w.kind === "unknown" && w.dest !== null && index < commitAt)) copies.push({ entry, w, index });
    }
  });
  if (!copies.length) return;
  const root = gitResult([...intent.globalArgs, "rev-parse", "--show-toplevel"]);
  if (!root.ok) denyGitModelFailure("the prospective commit", root);
  const shownTop = root.stdout.trim();
  const top = canonicalPath(shownTop);
  const under = (a, b) => a === b || a.startsWith(b + path.sep);
  const cannot = (dest, first, why) => deny("git commit would stage '" + dest + "', which '" + first
    + "' writes in this command, but " + why + ", so its content cannot be inspected before the command "
    + "runs. Write the file first, then commit it in a separate command");
  const covered = (rel, trackedSet) => selections.some((s) => (!s.trackedOnly || trackedSet.has(rel))
    && (s.everything || s.paths.some((p) => p === "" || rel === p || rel.startsWith(p + "/"))));
  withAllowlistRoot(top, () => {
    // What a copy's source holds when the copy runs: the file on disk, plus what every earlier
    // command in the line wrote to it, followed back to the files that content came from. A source
    // that did not exist yet was refused outright, so the everyday temp-file edit `jq
    // '.version="1.1.0"' package.json > tmp.json && mv tmp.json package.json && git commit -am Bump`
    // (and the sed and awk forms) was denied though its content is package.json's. Reported by
    // review. Text in the command adds nothing (the inline scan read it); a write whose content is
    // unknown (`curl … > t.tmp`) still refuses, as does a source nothing earlier writes and that does
    // not exist.
    const followed = new Set();
    const followSource = (source, before, shownDest, first) => {
      const key = before + "\0" + source;
      if (followed.has(key)) return [];
      followed.add(key);
      let exists = true;
      try { fs.statSync(source); } catch (e) { exists = false; }
      const out = exists ? [source] : [];
      let written = false;
      for (let k = before - 1; k >= 0; k--) {
        for (const e of lineWrites[k]) {
          if (e.dest === null || !(e.dest === source || under(source, e.dest))) continue;
          written = true;
          if (e.kind === "text" || e.kind === "dir") continue;
          if (e.kind !== "copy") cannot(shownDest, first, "its source '" + source + "' is written earlier in the line and "
            + (e.why || "its content is produced when the command runs"));
          const from = e.dest === source ? e.source : path.join(e.source, path.relative(e.dest, source));
          out.push(...followSource(from, k, shownDest, first));
        }
      }
      if (!exists && !written) cannot(shownDest, first, "its source '" + source + "' does not exist yet");
      return out;
    };
    for (const { entry, w, index } of copies) {
      followed.clear();
      const first = commandBase(commandWords(entry.words)[0] || "");
      if (w.dest !== null && !under(w.dest, top)) continue;
      const shownDest = w.dest === null ? "a path it cannot resolve" : path.relative(top, w.dest).split(path.sep).join("/") || ".";
      const rel = w.dest === null ? null : path.relative(top, w.dest).split(path.sep).join("/");
      // Tracked paths at or under the destination, for the tracked-only selections.
      let tracked = new Set();
      if (rel !== null && selections.some((s) => s.trackedOnly)) {
        const own = ownPathspecGit(intent.globalArgs, env);
        const listed = gitResult([...own.args, "ls-files", "-z", "--full-name", "--", ":(top,literal)" + (rel || ".")],
          own.options);
        if (!listed.ok) denyGitModelFailure("the prospective commit", listed);
        tracked = new Set(listed.stdout.split("\0").filter(Boolean));
      }
      const touches = rel === null || rel === "" || [...tracked].some((f) => f === rel || f.startsWith(rel + "/"))
        || selections.some((s) => !s.trackedOnly && (s.everything
          || s.paths.some((p) => p === "" || rel === p || rel.startsWith(p + "/") || p.startsWith(rel + "/"))));
      if (!touches) continue;
      if (!w.copying) {
        // A program's output into a path: denied only when a staging step selects it and git does
        // not ignore it (`npm test > test.log` with test.log ignored stays allowed).
        if (!covered(rel, tracked)) continue;
        if (!tracked.has(rel) && !selections.every((s) => s.force)) {
          const ignored = gitResult([...intent.globalArgs, "check-ignore", "-q", "--", path.join(shownTop, rel)]);
          if (ignored.ok) continue;
          if (!isExpectedGitAbsence(ignored)) denyGitModelFailure("the prospective commit", ignored);
        }
        cannot(shownDest, first, w.why || "its content is produced when the command runs");
      }
      if (w.kind !== "copy") {
        if (w.source === undefined || w.source === null) cannot(shownDest, first, w.why || "its source cannot be resolved");
        continue;
      }
      // The files the copy writes: the source itself, or every file under a copied directory.
      const pairs = [];
      const visit = (source, dest) => {
        let stat;
        try { stat = fs.statSync(source); } catch (e) { cannot(shownDest, first, "its source '" + source + "' does not exist yet"); }
        if (stat.isDirectory()) {
          let names;
          try { names = fs.readdirSync(source); } catch (e) { cannot(shownDest, first, "its source '" + source + "' cannot be read"); }
          for (const name of names) if (name !== ".git") visit(path.join(source, name), dest === null ? null : path.join(dest, name));
          return;
        }
        if (pairs.length >= MAX_COPIED_FILES) cannot(shownDest, first, "its source is a tree too large to read here");
        pairs.push({ source, dest, stat });
      };
      for (const source of followSource(w.source, index, shownDest, first)) visit(source, w.dest);
      let selected = pairs.map((p) => ({ ...p, rel: p.dest === null ? null : path.relative(top, p.dest).split(path.sep).join("/") }))
        .filter((p) => p.rel === null || covered(p.rel, tracked));
      // An ignored path is not staged by an add without --force; a tracked one is never ignored.
      const unforced = selected.filter((p) => p.rel !== null && !tracked.has(p.rel));
      if (unforced.length && !selections.every((s) => s.force)) {
        const ignored = gitResult([...intent.globalArgs, "check-ignore", "-z", "--stdin"],
          { input: unforced.map((p) => path.join(shownTop, p.rel)).join("\0") + "\0" });
        if (!ignored.ok && !isExpectedGitAbsence(ignored)) denyGitModelFailure("the prospective commit", ignored);
        const skip = new Set(ignored.ok ? ignored.stdout.split("\0").filter(Boolean).map((f) => path.relative(shownTop, path.resolve(shownTop, f)).split(path.sep).join("/")) : []);
        selected = selected.filter((p) => p.rel === null || tracked.has(p.rel) || !skip.has(p.rel));
      }
      for (const p of selected) {
        const shown = p.rel === null ? p.source : p.rel;
        if ((p.rel !== null && isProtectedPath(p.rel)) || isProtectedPath(p.source)) {
          deny("'" + shown + "' would hold the credential file '" + p.source + "' and be committed. "
            + "Keep it out of the repository and add it to .gitignore.");
        }
        if (!p.stat.isFile()) continue;
        if (p.stat.size > MAX_GIT_OUTPUT) cannot(shown, first, "its source is too large to read here");
        let buf;
        try { buf = readTextFile(p.source); } catch (e) { cannot(shown, first, "its source '" + p.source + "' cannot be read"); }
        if (buf && buf.length) {
          verdictOrContinue(classifyWindowed(buf), "'" + shown + "', which this command copies from '" + p.source + "' and commits");
        }
      }
    }
  });
}
// Read-only, or writing only refs and metadata; never the index or the worktree. Deliberately
// short: a subcommand missing here keeps the old answer (an expansion makes a later commit refuse).
const INDEX_NEUTRAL_SUBCOMMANDS = new Set(("log show diff status ls-files ls-tree ls-remote branch tag "
  + "rev-parse rev-list blame annotate grep shortlog describe cat-file diff-files diff-index diff-tree "
  + "show-ref for-each-ref name-rev merge-base whatchanged check-ignore check-attr count-objects "
  + "cherry range-diff help version var").split(" "));
// Git steps that never record content in a commit: those above, the ones that only talk to a remote or
// the configuration, and the ones that only move the index, the worktree or HEAD. A trailing `git checkout
// -b next`, `git switch`, `git add -A` or `git stash list` after a build was refused for a write no
// commit in the line holds. Reported by review. `pull` brings in commits but never records the worktree:
// it refuses local changes it would overwrite, and `--rebase` needs a clean worktree. `merge`, `rebase`,
// `cherry-pick`, `revert` and `am` are not here: their `--continue` commits the index.
const NON_COMMITTING_SUBCOMMANDS = new Set([...INDEX_NEUTRAL_SUBCOMMANDS, "push", "fetch", "pull", "remote",
  "config", "checkout", "switch", "reset", "restore", "clean", "add", "stage", "rm", "mv", "worktree", "gc",
  "prune", "fsck", "reflog", "sparse-checkout", "maintenance", "init", "clone"]);
// Whether a parsed git step records content in a commit itself (see NON_COMMITTING_SUBCOMMANDS).
function gitStepRecords(parsed) {
  return !NON_COMMITTING_SUBCOMMANDS.has(parsed.subcommand)
    && !(parsed.subcommand === "stash" && /^(list|show)$/.test(parsed.args[0] || ""));
}
// The index of the `)` that closes a `$(` whose body starts at `start`, or -1 when none does. Quotes, escapes
// and heredoc bodies inside it are skipped: an apostrophe in a quoted heredoc (`$(cat <<'EOF'` … `it's`) read as
// an opening quote, the `)` was never found, and a commit later in the command was skipped. Reported by review.
function substitutionEnd(text, start) {
  let depth = 1, quote = "", lineStart = start;
  for (let j = start; j < text.length; j++) {
    const c = text[j];
    if (quote) {
      if (c === quote) quote = "";
      else if (c === "\\" && quote === "\"") j++;
      continue;
    }
    if (c === "\n") {
      let k = j + 1;
      for (const opener of heredocOpeners(text.slice(lineStart, j))) {
        for (;;) {
          const newline = text.indexOf("\n", k);
          const line = text.slice(k, newline < 0 ? text.length : newline);
          k = newline < 0 ? text.length : newline + 1;
          if ((opener.dash ? line.replace(/^\t+/, "") : line) === opener.tag || newline < 0) break;
        }
      }
      j = k - 1;
      lineStart = k;
      continue;
    }
    if (c === "'" || c === "\"") quote = c;
    else if (c === "\\") j++;
    else if (c === "(") depth++;
    else if (c === ")" && --depth === 0) return j;
  }
  return -1;
}
// A command's text split for the commit check: what lies outside its `$(…)` and backtick substitutions, the
// `$(…)` bodies as written (quotes kept, so a heredoc in one is still a heredoc), and the bodies of the
// backtick ones not inside single quotes (a `$(…)` body is read on its own, heredoc included). Scanning the
// whole text read a backticked `git rebase` in a quoted heredoc commit message as a command. Reported by
// review. A `$(` that never closes takes the rest of the text as its body. `literalQuotes` reads text as an
// unquoted heredoc's body is read, where a quote is an ordinary character.
function substitutionParts(text, literalQuotes) {
  let outside = "", quote = "";
  const backticks = [], substitutions = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (!literalQuotes) {
      if (quote === "'") { if (ch === "'") quote = ""; outside += ch; continue; }
      if (ch === "'" && !quote) { quote = "'"; outside += ch; continue; }
      if (ch === "\"") { quote = quote ? "" : "\""; outside += ch; continue; }
    }
    if (ch === "\\" && i + 1 < text.length) { outside += ch + text[++i]; continue; }
    if (ch === "$" && text[i + 1] === "(") {
      const end = substitutionEnd(text, i + 2);
      substitutions.push(text.slice(i + 2, end < 0 ? text.length : end));
      if (end < 0) break;
      i = end;
      continue;
    }
    if (ch === "`") {
      let body = "", j = i + 1;
      for (; j < text.length && text[j] !== "`"; j++) {
        if (text[j] === "\\" && j + 1 < text.length) body += text[j++];
        body += text[j];
      }
      backticks.push(body);
      i = j;
      continue;
    }
    outside += ch;
  }
  return { outside, backticks, substitutions };
}
// The bodies of the unquoted heredocs a command text opens. The shell expands `$(…)` and backticks in them
// when the heredoc is read, so a commit there runs: `echo "$(cat <<EOF` … `\`git commit …\`` … `EOF)"`.
// Reported by review.
function unquotedHeredocBodies(text) {
  if (!text.includes("<<")) return [];
  const lines = text.split("\n"), out = [];
  for (let i = 0; i < lines.length; i++) {
    for (const opener of heredocOpeners(lines[i])) {
      let j = i + 1;
      const body = [];
      for (; j < lines.length; j++) {
        if ((opener.dash ? lines[j].replace(/^\t+/, "") : lines[j]) === opener.tag) break;
        body.push(lines[j]);
      }
      if (!opener.quoted) out.push(body.join("\n"));
      i = Math.min(j, lines.length - 1);
    }
  }
  return out;
}
// Whether an unquoted heredoc in the text runs a substitution that can commit.
function heredocCanCommit(text, depth) {
  return unquotedHeredocBodies(text).some((body) => {
    const parts = substitutionParts(body, true);
    return [...parts.substitutions, ...parts.backticks].some((inner) => textCanCommit(inner, depth));
  });
}
// Whether command-line text holds a command that can commit, read as the shell reads it (quotes removed).
// Each text is read once per hook run: every nesting level re-read the same `$(…)` bodies through several
// paths, so 22 nested substitutions took 57 s, past the host's timeout, which fails open. Reported by
// review. Past the depth limit or the work budget the answer is "can commit", which counts every write.
const textCommits = new Map();
let commitCheckBudget = 5000;
function textCanCommit(text, depth) {
  if (textCommits.has(text)) return textCommits.get(text);
  const answer = depth >= MAX_SHELL_DEPTH || --commitCheckBudget < 0
    || lineCommands(text).some((inner) => commandCanCommit(inner, depth + 1))
    || heredocCanCommit(text, depth + 1);
  textCommits.set(text, answer);
  return answer;
}
// Whether one of a command's `$(…)` or backtick substitutions, or a `( … )` group in it, can commit: a
// commit in a group inside a substitution (`"$( (sleep 1; git commit …) & )"`) was not seen. Reported by review.
// The bodies are taken as written: commandSubstitutions drops a closing quote, so `<<'EOF'` in one lost its
// heredoc and a backticked `git rebase` in the message read as a command. Reported by review.
function substitutionCanCommit(entry, depth) {
  const parts = substitutionParts(entry.text);
  return parts.substitutions.some((body) => textCanCommit(body, depth))
    || parts.backticks.some((body) => textCanCommit(body, depth))
    || parenthesizedCommands(entry.text).some((body) => textCanCommit(body, depth));
}
// Whether a simple command can make a commit: a git step that records one (an alias included: `git -c
// alias.ci=commit ci`), a command with a substitution that can (`git status "$(git add f && git commit -m
// b)"` commits first), or another command that runs git. That is one that names git outside its
// substitutions (an interpreter's string: `python3 -c '…git commit…'`, `env -S'git …'`), has git itself as
// a word (a launcher: `setsid -f git commit`), or has a word that is a command line of its own (`sh -c
// '…'`, `eval '…'`), read with its quotes removed (`sh -c 'g""it commit'`). A name inside a substitution
// counts only if the substitution commits: `echo "$(git rev-parse HEAD)"` does not. Reported by review.
function commandCanCommit(entry, depth) {
  const words = commandWords(entry.words);
  if (commandBase(words[0] || "") !== "git") {
    // In any case: `GIT` is git on a case-insensitive file system. Reported by review. Narrowing this to
    // command positions, exempting paths and `cd`, or requiring arguments after a git word each let a commit
    // through (`cd . "$(git commit …)"`, `subprocess.run(["/usr/bin/git", …])`), so a mention anywhere outside
    // a substitution counts, and `git` in a path is refused as well. Reported by review.
    return /(?:^|[^\w.-])git(?:[^\w.-]|$)/i.test(substitutionParts(entry.text).outside)
      || words.slice(1).some((w) => commandBase(w) === "git"
        || (/\s/.test(w) && w.trim() !== entry.text.trim() && textCanCommit(w, depth)))
      || substitutionCanCommit(entry, depth);
  }
  const parsed = parseGitCommand(words);
  return !parsed || gitStepRecords(parsed) || substitutionCanCommit(entry, depth);
}
// Words that start a command whose parts do not run where they are written: a compound command or loop,
// a coprocess, a trap, an eval'd string, an alias or a sourced file.
const UNORDERED_COMMAND_WORDS = new Set(["for", "case", "select", "function", "coproc", "trap", "eval", "alias",
  "source", "."]);
// Whether the line's commands run one after another in the order they are written, so that a write after
// its last command that can commit is in no commit. Only a line of simple commands joined by `&&`, `||`,
// `;` and newlines is, with each pipeline free of a command that can commit. A function's body runs where
// it is called, a job sent to the background or a process substitution beside what follows, a loop again
// after a later write, and a commit run by something other than a direct git step (`sh -c`, a launcher)
// whenever that runs: listing those one by one missed `f(){ … }`, `(…) &` before a newline, `(git commit) |
// write`, `coproc` and `eval`. Reported by review. Any other line counts every write.
function lineRunsInWrittenOrder(command) {
  if (heredocCanCommit(shellLineText(command), 0)) return false;
  const segments = shellCommandSegmentsTagged(stripHeredocBodies(shellLineText(command)));
  return segments.every(({ text, separator }, index) => {
    if (separator === "&") return false;
    // Syntax only, not text a string holds: `git commit -m "Fix parse() crash"` was read as a function
    // definition. Reported by review.
    const syntax = quotedSpansBlanked(text);
    if (/[<>]\(/.test(syntax) || /(?:^|[\s;&|{(])[A-Za-z_][\w.:-]*\s*\(\s*\)/.test(syntax)) return false;
    const words = (shellSegments(text)[0] || []).filter((w) => w !== "");
    const first = words[0] || "";
    if (SHELL_CONTROL_PREFIXES.has(first) || UNORDERED_COMMAND_WORDS.has(first) || first.startsWith("(")) return false;
    const entry = { words, text };
    if (!commandCanCommit(entry, 0)) return true;
    // A commit in a substitution can be sent to the background inside it (`git status "$( (…; git commit) &
    // )"`), so only a direct git step that commits itself keeps its place. Reported by review.
    const piped = separator === "|" || (segments[index + 1] || {}).separator === "|";
    return !piped && commandBase(commandWords(words)[0] || "") === "git" && !substitutionCanCommit(entry, 0);
  });
}
// A command's text with the inside of each quoted span blanked, so syntax tests do not read a string's text.
function quotedSpansBlanked(text) {
  let out = "", quote = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) { quote = ""; out += ch; }
      else if (quote === "\"" && ch === "\\" && i + 1 < text.length) { out += "  "; i++; }
      else out += " ";
      continue;
    }
    if (ch === "\\" && i + 1 < text.length) { out += "  "; i++; continue; }
    if (ch === "'" || ch === "\"") quote = ch;
    out += ch;
  }
  return out;
}
// The index of the line's last command that can make a commit (the line's length when there is none, or
// when the line does not run in its written order): a write before it can be in what some commit in the
// line records. The first `commit` bounded the writes that count, so `git commit --allow-empty -m a &&
// python3 gen.py && git add new.txt && git commit -m b` committed what gen.py wrote with no ask, and `git
// commit --allow-empty -m a && python3 gen.py > tracked.txt && git commit -am b` likewise. Reported by
// review. Order matters: `f() { git commit -qam b; }; python3 gen.py > tracked.txt; f` and `(sleep 1; git
// commit -qam b) & python3 gen.py > tracked.txt` commit after the write. Reported by review.
const committingBounds = new Map();
function lastCommittingCommand(entries, command) {
  if (committingBounds.has(command)) return committingBounds.get(command);
  let last = -1;
  if (lineRunsInWrittenOrder(command)) entries.forEach((entry, index) => { if (commandCanCommit(entry, 0)) last = index; });
  const bound = last < 0 ? entries.length : last;
  committingBounds.set(command, bound);
  return bound;
}
function indexMutation(intent) {
  // A commit is inspected by checkProspectiveCommits itself, and commitIntent decides which of its
  // expanded words matter. Returning "unsafe" here made the loop `continue` past the commit — the
  // standard `git commit -m "$(cat <<'EOF' … EOF)"` was never inspected at all. Reported by review.
  if (intent.subcommand === "commit") return null;
  // A subcommand that never writes the index or worktree changes nothing a later commit reads, so
  // an expansion in its arguments leaves nothing unmodelled. It was refused like any other, and
  // with the repository check below `git -C "$REPO" log --oneline "$BASE"..HEAD` and `git -C "$REPO"
  // ls-files '*.swift'` were denied outright. Reported by review.
  if (INDEX_NEUTRAL_SUBCOMMANDS.has(intent.subcommand)) return null;
  // Checked before every branch below: a simulation built from unexpanded argv is meaningless
  // whichever subcommand it is, and the actionable message beats a bare exit-128 deny.
  if (hasUnexpandedArgument(intent.args)) {
    return { unsafe: "its arguments still contain a shell variable, substitution or glob, so the "
      + "staged result cannot be modeled before the command runs" };
  }
  if (intent.subcommand === "add" || intent.subcommand === "stage") {
    // Interactive selection is checked BEFORE the simulation, not after: the branch below returned
    // { simulate: true } first, so the interactive guard further down was unreachable and
    // `git add -p file && git commit` replayed with stdin ignored. The simulated index stayed clean
    // while the real command staged the chosen hunk, and the commit was allowed.
    if (intent.args.some((a) => /^(--patch|--interactive|--edit)$/.test(a)
        || (/^-[A-Za-z]+$/.test(a) && /[pie]/.test(a.slice(1))))) {
      return { unsafe: "git add selects hunks interactively, so the staged result cannot be modeled "
        + "before the command runs" };
    }
    const source = addPathspecSource(intent.args);
    if (source.error) return { error: source.error };
    return { simulate: true };
  }
  if (intent.subcommand === "mv") {
    return { unsafe: "git mv changes both the worktree and index" };
  }
  if (intent.subcommand === "apply") {
    const options = intent.args.filter((arg) => arg !== "--");
    if (options.includes("--index")) {
      return { unsafe: "git apply --index changes both the worktree and index" };
    }
    if (!options.includes("--cached")) return null;
    // The replay must write nothing but the simulated index and objects. --build-fake-ancestor
    // writes an index file of its own choosing and --reject writes .rej files beside the patched
    // paths; git accepts any unambiguous prefix of either.
    if (options.some((arg) => /^--(bu|rej)/.test(arg))) {
      return { unsafe: "git apply writes files outside the index with these options" };
    }
    const patchFiles = intent.args.filter((arg) => arg === "-"
      || (!arg.startsWith("-") && arg !== "--"));
    if (!patchFiles.length || patchFiles.includes("-")) {
      return { unsafe: "git apply --cached reads patch data from stdin" };
    }
    return { simulate: true };
  }
  if (intent.subcommand === "update-index") {
    if (intent.args.some((arg) => arg === "--stdin" || arg === "--index-info")) {
      return { unsafe: "git update-index reads index changes from stdin" };
    }
    // Flags that only flip index bits — skip-worktree, assume-unchanged, the mode bit — never
    // move blob content, so no new content can reach a commit through them and there is nothing
    // for the scanner to read. Simulating them costs a temp index and, when the command carries
    // an unexpanded variable, produces a confusing exit-128 deny instead of a useful verdict.
    // Content-bearing flags (--add, --cacheinfo, --remove, --force-remove) still simulate.
    if (!intent.args.some((arg) => INDEX_CONTENT_FLAG_RE.test(arg))) return null;
    // These write outside the index: a split index puts its shared half in the real git
    // directory, and --test-untracked-cache creates directories in the worktree. Prefixes count.
    if (intent.args.some((arg) => /^--(no-)?(sp|unt|te|force-u|fsm)/.test(arg))) {
      return { unsafe: "git update-index changes repository settings or files with these options" };
    }
    return { simulate: true };
  }
  if (intent.subcommand === "rm" && intent.args.includes("--cached")) {
    return { simulate: true };
  }
  // checkout/restore/reset write a blob from history into the index, the worktree or both. The
  // content never passes the Write tier and the commit tier saw an index built before it landed, so
  // `git checkout <rev> -- f && git commit` published content nothing had scanned. They are modelled
  // with index plumbing, never replayed: the replay rewrote the real worktree (see
  // createTemporaryIndex).
  if (intent.subcommand === "checkout" || intent.subcommand === "restore" || intent.subcommand === "reset") {
    return treeCopyPlan(intent);
  }
  // `git switch` changes branches: it never copies a path, and replaying it would move HEAD.
  if (intent.subcommand === "switch") return null;
  if (intent.subcommand === "stash" && /^(apply|pop)$/.test(intent.args[0] || "")) {
    return { unsafe: "git stash " + intent.args[0] + " restores content the index simulation cannot model" };
  }
  // A merge, pick, revert or rebase writes another commit's content into the index and worktree:
  // `git merge --squash feature/leaky && git commit -m x`, `git cherry-pick -n feature/leaky && git
  // commit`, or a conflicted merge finished by the commit after `;`. The simulation starts from the
  // index as it is before the line, so the commit was inspected without that content and allowed.
  // Found while fixing the push-side model of the same steps. A pull from a configured remote brings
  // only what that remote already publishes, and the ordinary `git pull && git add -A && git commit`
  // stays inspectable; one from a path or URL is refused like a merge.
  if (/^(merge|cherry-pick|revert|rebase|am)$/.test(intent.subcommand)) {
    return { unsafe: "git " + intent.subcommand + " writes content from other commits into the index and worktree" };
  }
  if (intent.subcommand === "pull") {
    const positionals = splitGitArgs(intent.args, new Set(["-s", "--strategy", "-X", "--strategy-option", "--depth",
      "--deepen", "--shallow-since", "--shallow-exclude", "--upload-pack", "-o", "--server-option", "-j", "--jobs"])).positionals;
    if (positionals.length && !configuredRemotes(intent.globalArgs).includes(positionals[0])) {
      return { unsafe: "git pull from '" + positionals[0] + "' writes content from another repository into the index and worktree" };
    }
  }
  return null;
}
// The revision whose message a commit would inherit, or "" when it writes a fresh one. --amend with
// no new message reuses HEAD's; -C/-c/--reuse-message/--reedit-message name a revision outright;
// --squash/--fixup build on one.
const INHERIT_LONG_OPTIONS = ["amend", "message", "file", "reuse-message", "reedit-message", "squash", "fixup",
  "template", "trailer", "author", "date", "cleanup", "reset-author", "all", "allow-empty", "allow-empty-message",
  "no-verify", "no-edit", "edit", "signoff", "include", "only", "patch", "interactive", "quiet", "verbose", "dry-run"];
function inheritedMessageSource(args) {
  let amend = false, fresh = false, named = "";
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    // A long option by any prefix git accepts: `--reuse-m=<rev>` reused a message unread. Reported by
    // review.
    const long = a.startsWith("--") && a !== "--" ? resolveLongOption(a, INHERIT_LONG_OPTIONS) : null;
    if (long && long.name) {
      if (long.name === "amend") amend = true;
      else if (long.name === "message" || long.name === "file") { fresh = true; if (long.value === null) i++; }
      else if (/^(reuse-message|reedit-message|squash|fixup)$/.test(long.name)) {
        named = long.value !== null ? long.value : (args[++i] || "HEAD");
      } else if (long.value === null && /^(template|trailer|author|date|cleanup)$/.test(long.name)) i++;
      continue;
    }
    if (a === "--amend") { amend = true; continue; }
    if (a === "-m" || a === "--message" || a === "-F" || a === "--file") { fresh = true; i++; continue; }
    if (/^(-m|--message=|--file=)/.test(a)) { fresh = true; continue; }
    if (a === "-C" || a === "--reuse-message" || a === "-c" || a === "--reedit-message"
        || a === "--squash" || a === "--fixup") { named = args[i + 1] || "HEAD"; i++; continue; }
    // git accepts the value attached: `git commit -CHEAD` and `-cHEAD` are the same as the
    // separated forms, and only the separated ones were recognised.
    const attached = /^-([Cc])(.+)$/.exec(a);
    if (attached) { named = attached[2]; continue; }
    const m = /^(?:--reuse-message=|--reedit-message=|--squash=|--fixup=)(.+)$/.exec(a);
    if (m) { named = m[1]; continue; }
  }
  if (named) return named;
  if (amend && !fresh) return "HEAD";
  return "";
}
// The repository a set of global args points at, or "" when it cannot be resolved. Unlike
// repositoryKey this never denies: failing to resolve a root is not a modeling failure, it only
// means the session's own allowlist is the best available answer.
function resolvedRoot(globalArgs) {
  const top = gitResult([...(globalArgs || []), "rev-parse", "--show-toplevel"]);
  return top.ok ? top.stdout.trim() : "";
}
// The repository an intent operates on, as a stable key. -C, --git-dir/--work-tree and a `cd`
// threaded in by gitCommands all resolve to the same toplevel, which is what makes it safe to
// share one simulated index between intents. A bare or work-tree-less repository has no toplevel;
// its git dir serves instead. Nothing resolvable fails closed, as every other inspection does.
function repositoryKey(globalArgs, what) {
  const top = gitResult([...globalArgs, "rev-parse", "--show-toplevel"]);
  if (top.ok && top.stdout.trim()) return top.stdout.trim();
  const dir = gitResult([...globalArgs, "rev-parse", "--absolute-git-dir"]);
  if (dir.ok && dir.stdout.trim()) return dir.stdout.trim();
  denyGitModelFailure(what, top.ok ? dir : top);
}
function checkProspectiveCommits(command) {
  const commands = gitCommands(command);
  // One simulated index per repository, not one for the whole command. The single shared index
  // was created from the FIRST index-mutating intent and then reused for every later commit
  // regardless of which repository that commit targeted, so `git -C ../other add . && git commit`
  // simulated ../other's index and read it in place of the committing repository's — whose
  // staged credential was never scanned. A vendor or submodule bump is enough to hit it.
  const simulations = new Map();
  const simulationFor = (globalArgs, what) => {
    const key = repositoryKey(globalArgs, what);
    if (!simulations.has(key)) {
      const temporary = createTemporaryIndex(globalArgs);
      if (!temporary) denyGitModelFailure(what, { status: 1 });
      simulations.set(key, temporary);
    }
    return simulations.get(key);
  };
  // A commit whose repository was never simulated must read the real index, not another
  // repository's copy.
  const existingSimulation = (globalArgs, what) => simulations.get(repositoryKey(globalArgs, what)) || null;
  let unsafeMutation = "";
  // Every `git add` in the line with its repository, for inspectCopiesIntoCommit.
  const stagers = [];
  // Content a checkout/restore wrote to the worktree from history, per repository. The plumbing
  // never writes it, so a later `git add` replay reads the old file; the content itself is scanned
  // at the commit once anything could have carried it from the worktree into the commit.
  const restored = [];
  // What the worktree holds, per repository, for paths an earlier checkout/restore in this line
  // rewrote: full path -> { mode, sha } of the blob it wrote, or null for a path it removed. The
  // plumbing never writes the worktree, so a replayed `git add` reads the file as it is before the
  // command; the modelled blob is written over what the replay staged for every path the add
  // selects (addedWorktreePaths). A path some other command in the line also names keeps the
  // replayed content, since that command may write it after the checkout.
  const worktrees = new Map();
  const worktreeFor = (key) => {
    if (!worktrees.has(key)) worktrees.set(key, new Map());
    return worktrees.get(key);
  };
  let lineWords = null;
  const namedElsewhere = (f) => {
    if (lineWords === null) lineWords = otherCommandText(command);
    return lineWords.includes(path.posix.basename(f));
  };
  // Refuses a restored path that staging would pass through a content filter (filteredRestoredPath).
  const refuseFiltered = (globalArgs, env, entries, where) => {
    const filtered = filteredRestoredPath(globalArgs, env, [...entries].filter(([, e]) => e).map(([f]) => f));
    if (filtered) denyFilteredRestore(filtered, where);
  };
  const overlay = (key, selected, globalArgs, env, where) => {
    refuseFiltered(globalArgs, env, selected, where);
    const out = new Map();
    for (const [f, e] of selected) if (!namedElsewhere(f)) out.set(f, e);
    return out;
  };
  try {
    for (let intent of commands) {
      denyPastStepDeadline("commits");
      // Arguments xargs appends from stdin are unknown. For `git add` they are paths, and staging
      // every modified and untracked non-ignored path (`git add -A`) stages a superset of any list
      // it could be handed, so the content is scanned and a clean `git ls-files -m | xargs git add
      // && git commit` stays allowed. `git rm` only removes. A commit whose paths or message come
      // from stdin, and any other index change with unknown paths, cannot be modelled. Reported by
      // review.
      // `git add -A && git rebase --continue` (or merge/cherry-pick/revert/am --continue) commits the
      // index exactly as `git commit` would, and was inspected as nothing at all. Found while fixing
      // the push-side model of these steps. It is inspected as a commit with no options.
      if (/^(merge|rebase|cherry-pick|revert|am)$/.test(intent.subcommand) && intent.args.includes("--continue")) {
        intent = { ...intent, subcommand: "commit", args: [] };
      }
      if (intent.viaXargs) {
        if (intent.subcommand === "commit") {
          deny("git commit run by xargs takes its paths or message from standard input, so what it commits cannot "
            + "be inspected before the command runs. Stage the paths first, then run git commit directly.");
        }
        if (intent.subcommand === "rm") continue;
        if (intent.subcommand === "add" || intent.subcommand === "stage") {
          const flags = intent.args.filter((a) => a.startsWith("-") && a !== "--" && !/^(-u|--update|--pathspec-from-file(=.*)?)$/.test(a));
          intent = { ...intent, args: [...flags, "-A"] };
        } else if (indexMutation(intent)) {
          unsafeMutation = "git " + intent.subcommand + " run by xargs takes its paths from standard input";
          continue;
        }
      }
      // From here on, content the line models from history may be read through a stand-in.
      if (!replaceRefStep) replaceRefStep = replaceRefChange(intent);
      const mutation = indexMutation(intent);
      if (intent.subcommand === "commit") denyUnresolvedRepository(intent);
      if (mutation) {
        if (mutation.error) {
          deny("cannot safely model git " + intent.subcommand + ": " + mutation.error
            + ". Use a readable pathspec file or pass pathspecs directly.");
        }
        if (mutation.unsafe) {
          unsafeMutation = mutation.unsafe;
          continue;
        }
        // An index change in a repository named by an expansion cannot be simulated, but only a
        // later commit depends on it: that commit refuses. Denying the step itself refused `git -C
        // "$REPO" checkout -- "$F"` with nothing to commit. Reported by review.
        const unresolved = unresolvedRepositoryWord(intent.globalArgs);
        if (unresolved) {
          unsafeMutation = "git " + intent.subcommand + " runs in a repository given by a shell expansion ("
            + stripQuotes(unresolved) + "), so the staged result cannot be modeled before the command runs";
          continue;
        }
        const where = "git " + intent.subcommand;
        const temporary = simulationFor(intent.globalArgs, where);
        const key = repositoryKey(intent.globalArgs, where);
        if (mutation.worktree) {
          const why = worktreeFromIndex(intent.globalArgs, temporary.env, mutation.worktree, where, worktreeFor(key));
          if (why) unsafeMutation = why + ", so the staged result cannot be modeled before the command runs";
          continue;
        }
        if (mutation.tree) {
          const plan = { ...mutation.tree };
          if (plan.verify) {
            const verified = gitResult([...intent.globalArgs, "rev-parse", "--verify", "--quiet",
              plan.source + "^{tree}"], { env: temporary.env });
            if (!verified.ok) {
              // Not a revision: `git checkout a b` restores both from the index, and `git reset a b`
              // unstages both, i.e. takes them from HEAD.
              if (!plan.resetFallback) {
                worktreeFromIndex(intent.globalArgs, temporary.env,
                  { pathspecs: [plan.source, ...plan.pathspecs], version: "index" }, where, worktreeFor(key));
                continue;
              }
              plan.pathspecs = [plan.source, ...plan.pathspecs];
              plan.source = "HEAD";
            } else if (!plan.pathspecs.length) {
              continue; // `git reset <rev>`: HEAD moves; no path is copied
            }
          }
          const content = plan.stage ? stageTreeIntoIndex(intent.globalArgs, temporary.env, plan, where)
            : plan.materialize ? treeContent(intent.globalArgs, temporary.env, plan, where) : null;
          if (plan.materialize) {
            // The restore's own global args and pathspecs, as full paths: the scan used the
            // COMMIT's global args, so `git -C sub restore --source=HEAD~1 c.txt && git commit -am x`
            // looked for c.txt at the top and missed the token restored into sub/c.txt. Reported by
            // review.
            restored.push({ key, globalArgs: intent.globalArgs, source: plan.source,
              pathspecs: plan.pathspecs, full: fullPathspecs(intent.globalArgs, plan.pathspecs), carried: false });
            const tree = worktreeFor(key);
            for (const [f, e] of content) tree.set(f, e);
          }
          continue;
        }
        let args = intent.args;
        const own = restored.filter((r) => r.key === key);
        for (const r of own) r.carried = true;
        if (intent.subcommand === "add" || intent.subcommand === "stage") {
          stagers.push({ key, globalArgs: intent.globalArgs, args: intent.args });
          const created = pathsCreatedByTheLine(intent, temporary.env);
          // A path an earlier checkout/restore in this line brings back from history is not
          // unknown: that content is modelled and scanned at the commit (checkRestoredContent).
          const tree = worktreeFor(key);
          const createdFull = fullPathspecs(intent.globalArgs, created);
          const underRestored = (i) => tree.has(createdFull[i]) || own.some((r) => r.full.some((a) =>
            a === "" || createdFull[i] === a || createdFull[i].startsWith(a + "/")));
          const unknown = created.filter((word, i) => !underRestored(i));
          const vetted = unknown.length ? inspectCreatedPaths(intent, unknown, command) : [];
          // The add of a path the line creates is not replayed, but real git stages it through a content filter
          // as it does any path: a clean filter that turns the literal text into a credential committed it with
          // no ask, as for a restored path. The path itself and the files the line writes under it (`mkdir d &&
          // printf x > d/new.txt && git add d`) are refused alike. Reported by review.
          const createdFiltered = filteredRestoredPath(intent.globalArgs, temporary.env, [...createdFull, ...vetted]);
          if (createdFiltered) {
            deny("cannot safely model " + where + ": '" + createdFiltered + "' is created earlier in the same command and "
              + "staged through a content filter, which can change what is committed. Create the file first, then stage "
              + "and commit it in a separate command.");
          }
          let replay = true;
          if (created.length) {
            args = args.filter((a) => !created.includes(a));
            // Every path it named is dropped: `git add -A new.txt` without its path is `git add -A`.
            if (!args.some((a) => !a.startsWith("-"))) replay = false;
          }
          if (replay) {
            const simulated = gitResult([...intent.globalArgs, intent.subcommand, ...args], { env: temporary.env });
            if (!simulated.ok) denyGitModelFailure(where, simulated);
          }
          writeIndexEntries(intent.globalArgs, temporary.env,
            overlay(key, addedWorktreePaths(intent, tree, temporary.env), intent.globalArgs, temporary.env, where), where);
          continue;
        }
        // apply --cached, update-index and rm --cached write only the index and objects, and
        // both are private here, so these are replayed as the agent wrote them. apply builds the patched
        // blob from the index's own, which a stand-in would replace.
        if (intent.subcommand === "apply") denyReplaceStandIns(intent.globalArgs, where);
        const simulated = gitResult([...intent.globalArgs, intent.subcommand, ...args], { env: temporary.env });
        if (!simulated.ok) denyGitModelFailure(where, simulated);
        continue;
      }
      if (intent.subcommand !== "commit") continue;
      if (intent.carrier) {
        deny("cannot safely inspect git commit run by `" + intent.carrier + "`, which may run git in another environment "
          + "or directory. Run git commit directly.");
      }
      {
        const runtimeMessage = runtimeCommitMessage(intent.args) || runtimeCommitIdentity(intent.globalArgs);
        checkCommitIdentity(intent.globalArgs);
        if (runtimeMessage) {
          deny("cannot safely inspect git commit: its message or author (" + mask(runtimeMessage.slice(0, 60)) + ") is only "
            + "known when the command runs. Write it literally, the message with `-m \"$(cat <<'EOF' … EOF)\"` or -F <file>.");
        }
      }
      if (intent.envChange) {
        deny("cannot safely inspect git commit after `" + intent.envChange + "` earlier in the line, which changes the "
          + "environment git runs in (its index, repository or the git program itself). Run the commit as a separate command.");
      }
      if (unsafeMutation) {
        deny("cannot safely inspect a compound commit after " + unsafeMutation
          + ". Run the index-changing command separately, then retry the commit.");
      }
      const commit = commitIntent(intent);
      if (restored.length) {
        const key = repositoryKey(intent.globalArgs, "the prospective commit");
        const readsWorktree = commit.all || commit.pathspecs.length > 0;
        for (const r of restored) {
          if (r.key === key && (r.carried || readsWorktree)) checkRestoredContent(r.globalArgs, r);
        }
        // A pathspec commit stages the paths it names from the worktree, through their filters too.
        if (commit.pathspecs.length && worktrees.has(key)) {
          const existing = existingSimulation(intent.globalArgs, "the prospective pathspec commit");
          refuseFiltered(intent.globalArgs, existing ? existing.env : null, worktrees.get(key), "the prospective pathspec commit");
        }
      }
      // A message inherited from an existing commit is published by this one. --amend without an
      // editor, -C/--reuse-message and --squash/--fixup all carry it forward, and neither the index
      // nor the command text holds it, so nothing else in this tier would ever see it.
      // `--fixup=amend:<rev>`/`reword:<rev>` name the revision after the prefix.
      const inherited = inheritedMessageSource(intent.args).replace(/^(amend|reword):/, "");
      // A revision the shell expands, or one the lookup cannot read, left the inherited message
      // unclassified: `git commit -C "$REV"` reused a credential-bearing message unread. Reported by
      // review.
      if (inherited && RUNTIME_EXPANSION_RE.test(inherited)) {
        deny("cannot safely inspect git commit: the commit it reuses the message of ('" + inherited + "') is only known "
          + "when the command runs. Name the commit directly.");
      }
      // A revision beginning with "-" reached `git log` as an OPTION: `git commit -C --output=f`
      // made the hook itself write f with log output before anyone approved the command, and f could
      // be the allowlist. No revision starts with "-", and git commit rejects the command anyway, so
      // there is no message to read.
      if (inherited && !inherited.startsWith("-")) {
        // The real commit reads the message through a `git replace` stand-in, and the hook's own git reads the
        // original: a clean message here, the stand-in's credential-bearing one in the commit. Read as the
        // user's shell would (userGitEnv). Reported by review.
        const userEnv = { env: userGitEnv() };
        // The author too: -C and --amend carry it forward into the new commit's header. Reported by review.
        const converted = gitResult([...intent.globalArgs, "-c", "i18n.logOutputEncoding=UTF-8", "log", "-1", "--format=%an <%ae>%n%B", inherited], userEnv);
        // The raw bytes as well, as historyChanges reads them (a false `encoding` header).
        const rawSource = gitResult([...intent.globalArgs, "log", "-1", "--encoding=none", "--format=%an <%ae>%n%B", inherited], userEnv);
        const source = converted.ok && rawSource.ok && rawSource.stdout !== converted.stdout
          ? { ok: true, stdout: converted.stdout + "\n" + rawSource.stdout } : converted;
        if (!source.ok) denyGitModelFailure("the commit message inherited from '" + inherited + "'", source);
        if (source.stdout.trim()) {
          verdictOrContinue(classify(source.stdout), "the commit message inherited from " + inherited);
        }
      }
      if (commit.interactive) {
        deny("git commit --patch/--interactive stages content after inspection. "
          + "Stage the intended changes first, then run a non-interactive git commit.");
      }
      if (commit.modelError) {
        deny("cannot safely model git commit: " + commit.modelError
          + ". Use a readable pathspec file or pass pathspecs directly.");
      }
      {
        const key = repositoryKey(intent.globalArgs, "the prospective commit");
        const existing = simulations.get(key);
        inspectCopiesIntoCommit(stagers.filter((s) => s.key === key), intent, commit, command, existing ? existing.env : null);
      }
      if (commit.pathspecs.length) {
        if (commit.include && !commit.only) {
          const temporary = simulationFor(intent.globalArgs, "the prospective include commit");
          const included = gitResult(
            [...intent.globalArgs, "add", "-u", "--", ...commit.pathspecs],
            { env: temporary.env }
          );
          if (!included.ok) denyGitModelFailure("the prospective include commit", included);
          checkIndex(intent.globalArgs, temporary.env, "prospective staged changes");
        } else {
          const existing = existingSimulation(intent.globalArgs, "the prospective pathspec commit");
          checkCommitPaths(intent, commit.pathspecs, existing ? existing.env : null);
        }
        continue;
      }
      if (commit.all) {
        const temporary = simulationFor(intent.globalArgs, "the prospective all-files commit");
        const added = gitResult([...intent.globalArgs, "add", "-u"], { env: temporary.env });
        if (!added.ok) denyGitModelFailure("the prospective all-files commit", added);
        const key = repositoryKey(intent.globalArgs, "the prospective all-files commit");
        if (worktrees.has(key)) {
          writeIndexEntries(intent.globalArgs, temporary.env, overlay(key, addedWorktreePaths(
            { globalArgs: intent.globalArgs, args: ["-u"] }, worktrees.get(key), temporary.env),
            intent.globalArgs, temporary.env, "the prospective all-files commit"),
          "the prospective all-files commit");
        }
      }
      const existing = existingSimulation(intent.globalArgs, "the prospective commit");
      if (existing) checkIndex(intent.globalArgs, existing.env, "prospective staged changes");
      else checkIndex(intent.globalArgs, null, "staged changes");
    }
  } finally {
    for (const temporary of simulations.values()) temporary.remove();
  }
}
function checkStaged(all) {
  if (!all) { checkIndex([], null, "staged changes"); return; }
  const temporary = createTemporaryIndex([]);
  if (!temporary) denyGitModelFailure("the prospective all-files commit", { status: 1 });
  try {
    const added = gitResult(["add", "-u"], { env: temporary.env });
    if (!added.ok) denyGitModelFailure("the prospective all-files commit", added);
    checkIndex([], temporary.env, "prospective staged changes");
  } finally {
    temporary.remove();
  }
}
function refsMatching(globalArgs, prefix) {
  const result = gitResult([...globalArgs, "for-each-ref", "--format=%(refname)", prefix]);
  if (!result.ok) denyGitModelFailure("push refs under " + prefix, result);
  return result.stdout.split("\n").map((s) => s.trim()).filter(Boolean);
}
function matchingPushSources(globalArgs) {
  return refsMatching(globalArgs, "refs/heads");
}
function canonicalPushSource(globalArgs, source) {
  const verified = gitResult([...globalArgs, "rev-parse", "--verify", "--quiet", source + "^{commit}"]);
  if (!verified.ok) denyGitModelFailure("push source '" + source + "'", verified);
  const symbolic = gitResult([...globalArgs, "rev-parse", "--symbolic-full-name", source]);
  if (!symbolic.ok) denyGitModelFailure("push source name '" + source + "'", symbolic);
  return { revision: source, ref: symbolic.stdout.trim() };
}
function requireSingleWildcard(value, label) {
  const pieces = value.split("*");
  if (pieces.length !== 2) {
    deny("cannot safely inspect " + label + " with more than one wildcard. "
      + "Push an explicit refspec and retry.");
  }
  return pieces;
}
// Substitution is structural rather than a replace(): the value is already known to hold exactly one
// wildcard, so splicing the captured segment between the two halves is both provably correct and
// free of replace()'s first-occurrence-only behaviour, which silently left a literal '*' in a ref
// name when a second wildcard slipped through.
function expandWildcard(value, captured, label) {
  const [prefix, suffix] = requireSingleWildcard(value, label);
  return prefix + captured + suffix;
}
function wildcardPattern(value, label) {
  const pieces = requireSingleWildcard(value, label);
  return new RegExp("^"
    + pieces.map((piece) => piece.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("(.*)")
    + "$");
}
function destinationRef(sourceRef, destination) {
  if (!destination) {
    return /^refs\/(heads|tags)\//.test(sourceRef) ? sourceRef : "";
  }
  if (destination.startsWith("refs/")) return destination;
  if (sourceRef.startsWith("refs/heads/")) return "refs/heads/" + destination;
  if (sourceRef.startsWith("refs/tags/")) return "refs/tags/" + destination;
  return "";
}
// git push's long options, for resolving the prefixes git accepts: `--mir` is --mirror, and an
// exact-spelling match let it widen a push the model kept to the current branch. Reported by review.
const PUSH_LONG_OPTIONS = ["all", "branches", "tags", "follow-tags", "mirror", "force", "force-with-lease",
  "force-if-includes", "delete", "repo", "receive-pack", "exec", "push-option", "dry-run", "porcelain", "prune",
  "verbose", "quiet", "progress", "set-upstream", "thin", "atomic", "signed", "verify", "ipv4", "ipv6",
  "recurse-submodules"];
function parsePushArgs(args) {
  args = args.map((a) => {
    if (!a.startsWith("--") || a === "--") return a;
    const r = resolveLongOption(a, PUSH_LONG_OPTIONS);
    return r.name ? "--" + (r.negated ? "no-" : "") + r.name + (r.value !== null ? "=" + r.value : "") : a;
  });
  const result = {
    all: false, branches: false, tags: false, mirror: false, deleteMode: false,
    followTags: false, force: false, repository: "", refspecs: [],
  };
  const positionals = [];
  const valueOptions = new Set(["--repo", "--receive-pack", "--exec", "--push-option", "-o"]);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--") { positionals.push(...args.slice(i + 1)); break; }
    if (arg === "--all") { result.all = true; continue; }
    if (arg === "--branches") { result.branches = true; continue; }
    if (arg === "--tags") { result.tags = true; continue; }
    // --follow-tags pushes annotated tags reachable from the refs being pushed, in addition to the
    // branch selection. Unparsed, it fell through to the "current branch" path and every tag it
    // publishes — message included — went out unscanned.
    if (arg === "--follow-tags") { result.followTags = true; result.noFollowTags = false; continue; }
    if (arg === "--no-follow-tags") { result.followTags = false; result.noFollowTags = true; continue; }
    if (arg === "--mirror") { result.mirror = true; continue; }
    // A force push publishes history the remote does not have, which is exactly when a local
    // tracking ref is least trustworthy as a record of what is already published.
    if (arg === "-f" || arg === "--force" || arg === "--force-with-lease"
        || arg.startsWith("--force-with-lease=") || arg === "--force-if-includes") {
      result.force = true;
      continue;
    }
    if (arg === "--delete" || arg === "-d") { result.deleteMode = true; continue; }
    if (arg.startsWith("--repo=")) { result.repository = arg.slice("--repo=".length); continue; }
    // The program run on the remote end; it can publish anywhere (see resolvePushSelections).
    if (/^--(?:receive-pack|exec)(?:=|$)/.test(arg)) result.receivePack = true;
    if (arg.startsWith("-")) {
      const base = arg.split("=")[0];
      if (valueOptions.has(base) && !arg.includes("=") && i + 1 < args.length) {
        const value = args[++i];
        if (base === "--repo") result.repository = value;
      }
      continue;
    }
    positionals.push(arg);
  }
  if (!result.repository && positionals.length) result.repository = positionals.shift();
  result.refspecs = positionals;
  return result;
}
function configValue(globalArgs, key) {
  const result = gitResult([...globalArgs, "config", "--get", key]);
  if (result.ok) return result.stdout.trim();
  if (isExpectedGitAbsence(result)) return "";
  denyGitModelFailure("push configuration '" + key + "'", result);
}
function currentBranch(globalArgs) {
  const result = gitResult([...globalArgs, "symbolic-ref", "--quiet", "--short", "HEAD"]);
  if (result.ok) return result.stdout.trim();
  if (isExpectedGitAbsence(result)) return "";
  denyGitModelFailure("the current push branch", result);
}
function defaultPushRemote(globalArgs, branch) {
  return configValue(globalArgs, "branch." + branch + ".pushRemote")
    || configValue(globalArgs, "remote.pushDefault")
    || configValue(globalArgs, "branch." + branch + ".remote")
    || "origin";
}
function configuredRemotes(globalArgs) {
  const result = gitResult([...globalArgs, "remote"]);
  if (!result.ok) denyGitModelFailure("configured push remotes", result);
  return result.stdout.split("\n").map((s) => s.trim()).filter(Boolean);
}
// What a named remote really holds, asked of the remote itself: its refs from `git ls-remote` on the
// URL the push goes to, as { tips: Map of ref -> object id, base: the ids this repository has }. A
// remote-tracking ref is only a local cache, and one forged in an earlier command (`git update-ref
// refs/remotes/origin/main HEAD`) made the push subtract the very commits it published. Reported by
// review. The push needs the network anyway, so a remote that cannot be read denies. Nothing may
// prompt: the call runs in its own session with no terminal, and the whole process group is killed
// when it outlives LS_REMOTE_TIMEOUT_MS. Cached per remote.
const LS_REMOTE_TIMEOUT_MS = 10000;
// Every ls-remote of one hook run ends by this point, so slow remotes cannot add up past the host's
// 60 s timeout, which fails open: eight pushes to an 8 s remote in one line reached their verdict
// after 68 s. Reported by review.
const LS_REMOTE_DEADLINE_MS = 30000;
// The per-step loops (the staging simulation and the push-source model) spawn several git processes per
// step, so a line of hundreds of steps ran past the same 60 s with no verdict, which fails open: 900 `git
// pull;` steps and a push took 74 s. They deny past this one deadline, measured from the start of the hook
// run. Reported by review.
function denyPastStepDeadline(what) {
  if (Date.now() - HOOK_STARTED > LS_REMOTE_DEADLINE_MS) {
    deny("this line has more git steps than can be modelled within the host's timeout, so what it " + what
      + " cannot be inspected. Split it into separate commands.");
  }
}
// A transport setting's key for a reason: the fixed keys as they are, the repository's own part of a
// scoped one (a URL, a remote's name) not at all, and any other through mask().
function transportKey(name) {
  if (/^(credential\.helper|core\.(sshcommand|gitproxy))$/i.test(name)) return name;
  if (/^credential\..+\.helper$/i.test(name)) return "credential.<url>.helper";
  const pack = /^remote\..+\.(uploadpack|vcs)$/i.exec(name);
  return pack ? "remote.<name>." + pack[1].toLowerCase() : mask(name);
}
// A URL's userinfo, host, path, query and fragment can each hold a credential (a hostname label is a
// credential too: `https://<token>.example.com/`), and git's error text repeats them: a deny reason says only
// what kind of URL it is, cut by structure rather than matched for credential shapes (a punctuation-heavy
// token slips past any pattern, and masking prints the first characters of a long one and all of a short
// one). `https://<user>:<secret>@<host>:<port>/<path>?<query>#<fragment>` is "a URL over https", an scp-like
// `<user>@<host>:<path>` is "a URL over ssh (scp-like)", a local path or a file URL is "a local path", and git's own text is never printed (a
// status or a controlled code instead). Reported by review. A remote helper's name (`name::…`, or a
// `name://` that is none of git's own schemes) is chosen by whoever set the URL and can be a credential: it
// is not printed either.
function urlPlace(url) {
  const text = String(url).trim();
  if (/^[A-Za-z][A-Za-z0-9+.-]*::/.test(text)) return "a remote helper URL";
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(text);
  if (scheme) {
    if (/^file$/i.test(scheme[1])) return "a local path";
    if (!/^(https?|ssh|git|ftps?|git\+ssh|ssh\+git)$/i.test(scheme[1])) return "a remote helper URL";
    return "a URL over " + scheme[1].toLowerCase();
  }
  // scp-like as git reads it: a `:` before the first `/`.
  const head = text.slice(0, text.indexOf("/") < 0 ? text.length : text.indexOf("/"));
  if (/^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._~%-]{1,100}):/.test(head.slice(head.lastIndexOf("@") + 1))) return "a URL over ssh (scp-like)";
  if (head.includes(":")) return "a URL";
  return "a local path";
}
const remoteStates = new Map();
function remoteState(globalArgs, remote) {
  // The repository selection, and only the command-line settings that shape the connection and run
  // nothing (`-c http.extraHeader=…`, `-c http.sslVerify=false`, `-c protocol.version=2`, literal
  // values only): any other `-c` or `--config-env` (`-c credential.helper='!…'`) would run its program
  // in the hook, before any verdict. Reported by review.
  // Of the rest only where the repository is: `--exec-path` ran the command's own git-remote-http.
  // Reported by review.
  const locator = [];
  for (let i = 0; i < globalArgs.length; i++) {
    const a = globalArgs[i];
    if ((a === "-C" || a === "--git-dir" || a === "--work-tree") && i + 1 < globalArgs.length) {
      locator.push(a, globalArgs[++i]);
      continue;
    }
    if (/^--(git-dir|work-tree)=/.test(a)) { locator.push(a); continue; }
    if (a === "--config-env" || a === "--namespace" || a === "--exec-path") { i++; continue; }
    if (globalArgs[i] === "-c") {
      // The shell's quotes removed (`http.extraHeader="Authorization: Bearer …"`).
      const setting = (globalArgs[++i] || "").replace(/'([^']*)'|"((?:[^"\\]|\\.)*)"/g, "$1$2");
      // `http.saveCookies` writes a file (bare `-c key` is true too); `protocol.ext.allow` would let an
      // `ext::` URL run its command.
      // Nor a proxy or a TLS setting: either lets something the command names answer for the remote
      // and forge the refs it reports. Reported by review.
      // A proxy, TLS or resolve setting changes where the real push connects, and the preflight would
      // read another host: refused rather than dropped. Reported by review.
      // TLS settings (a corporate CA, sslVerify) and an empty proxy are passed through, so the preflight
      // connects as the push does; a non-empty proxy or a resolve override is refused. Reported by review.
      if (/^http\.([^=]*\.)?curloptresolve(=|$)/i.test(setting)
          || (/^http\.([^=]*\.)?proxy[^=]*(=|$)/i.test(setting) && !/^[^=]*=$/.test(setting))) {
        deny("git push with -c " + mask(setting.split("=")[0]) + " connects through settings the push check cannot reproduce, so "
          + "what the remote holds cannot be read reliably. Put the setting in the repository's configuration instead.");
      }
      // A URL-scoped cookie setting is passed only when it turns saving off: it outranks the plain
      // override the preflight adds (`http.saveCookies=false` below), so a scoped `true` is never passed,
      // and a scoped `false` the command gives wins over a configured `true` as in the real push.
      if (/^http\.[^=]*\.savecookies=(false|no|off|0)$/i.test(setting) && !RUNTIME_EXPANSION_RE.test(globalArgs[i] || "")) {
        locator.push("-c", setting);
        continue;
      }
      if (/^(http\.|protocol\.(version|(https?|ftps?|ssh|git|file)\.allow)=)/i.test(setting)
          && !/^http\.([^=]*\.)?savecookies(=|$)/i.test(setting)
          && !/^http\.([^=]*\.)?proxy[^=]*=./i.test(setting)
          && !RUNTIME_EXPANSION_RE.test(globalArgs[i] || "")) {
        locator.push("-c", setting);
      }
      continue;
    }
  }
  // Cached on that selection and the remote, not on every `-c` of the command.
  const key = locator.join("\0") + "\0" + remote;
  if (remoteStates.has(key)) return remoteStates.get(key);
  // `remote.<name>.vcs` makes the push run git-remote-<vcs> for the remote whatever its URL says, and
  // that program decides what is published: refused. Keyed by the remote's name, not its URL, so the
  // URL check below never saw it. Reported by review.
  const vcs = gitResult([...locator, "config", "--get", "remote." + remote + ".vcs"]);
  if (vcs.ok && vcs.stdout.trim()) {
    deny("git push to '" + mask(remote) + "' runs the remote helper set in remote." + mask(remote) + ".vcs, which decides what is "
      + "published, so the push cannot be inspected. Remove the setting.");
  }
  // `remote.<name>.proxy` sends the push through that proxy, and the read below is given only the URL, so it
  // connects without one: it can reach another server than the push does and report what that one holds. An
  // empty value counts too (it resets a proxy the read would use). Reported by review.
  const proxy = gitResult([...locator, "config", "--get", "remote." + remote + ".proxy"]);
  if (proxy.ok) {
    deny("git push to this remote connects through its remote.<name>.proxy setting, which the read of its URL does not "
      + "use, so what the remote holds cannot be read reliably. Remove the setting.");
  }
  if (!isExpectedGitAbsence(proxy)) denyGitModelFailure("the proxy setting of the push's remote", proxy);
  // A line break in a configured URL cannot be framed by the line-based read below: a trailing one is dropped
  // by `filter(Boolean)` (`<pub>` plus a line feed read as `<pub>`, another repository) and one inside splits
  // the URL in two. Every URL setting is read NUL-separated, and a value holding CR or LF denies. Reported by
  // review.
  const rawUrls = gitResult([...locator, "config", "-z", "--get-regexp",
    "^(remote\\..*\\.(push)?url|url\\..*\\.(push)?insteadof)$"]);
  if (!rawUrls.ok && !isExpectedGitAbsence(rawUrls)) denyGitModelFailure("the URL settings of the push's remote", rawUrls);
  if (rawUrls.ok && rawUrls.stdout.split("\0").some((record) => /[\r\n]/.test(record.slice(record.indexOf("\n") + 1)))) {
    deny("git push to this remote goes to a URL with a line break in it, which the line-based read of the push URLs "
      + "cannot frame, so what the remote holds cannot be read. Fix the URL.");
  }
  // Every push URL: git pushes to each, so only what all of them hold is published. Reported by review.
  const urls = gitResult([...locator, "remote", "get-url", "--push", "--all", remote]);
  if (!urls.ok) denyGitModelFailure("the push URLs of remote '" + mask(remote) + "'", urls);
  // Not trimmed: a space at either end of the URL is part of the path the push goes to, and a trimmed URL
  // read another repository (`/x/pub.git ` against `/x/pub.git`). Reported by review.
  const listed = urls.stdout.split("\n").filter(Boolean);
  if (!listed.length) denyGitModelFailure("the push URLs of remote '" + mask(remote) + "'", urls);
  // The transport programs the configuration names run in the hook, before any verdict, so only the
  // usual ones are allowed: a credential helper git ships or a known one (osxkeychain, the Git
  // Credential Manager, store, cache, libsecret, wincred, `gh`/`glab auth git-credential`), a plain
  // `ssh` command, no `core.gitProxy`. `core.askPass` is turned off, `ext::`/`fd::` refused, and a
  // URL that needs a remote helper program (`x::…`, an unknown scheme) denies. Reported by review.
  const transport = gitResult([...locator, "config", "-z", "--get-regexp",
    "^(credential\\.(.*\\.)?helper|core\\.(sshcommand|gitproxy)|remote\\..*\\.(uploadpack|vcs))$"]);
  if (!transport.ok && !isExpectedGitAbsence(transport)) denyGitModelFailure("the transport settings of remote '" + mask(remote) + "'", transport);
  const transports = (transport.ok ? transport.stdout : "").split("\0").filter(Boolean).map((record) => {
    const nl = record.indexOf("\n");
    // Not trimmed: a line break at either end of the value is a command boundary for the `sh` git runs
    // it with (`ssh -i<LF>/x/helper`), and trimming hid it from knownTransport. An empty value stays a
    // reset. Reported by review.
    return { name: nl < 0 ? record : record.slice(0, nl), value: nl < 0 ? "" : record.slice(nl + 1) };
  });
  // An ssh or proxy program in the hook's own environment runs in that read too: judged like
  // core.sshCommand, and a proxy command refused. Reported by review.
  const env = { ...process.env, GIT_TERMINAL_PROMPT: "0", GCM_INTERACTIVE: "never", SSH_ASKPASS_REQUIRE: "never",
    GIT_ASKPASS: "", SSH_ASKPASS: "" };
  // `http.saveCookies` makes the transport write a cookie file (`http.cookieFile`) as the user's own
  // push does not need: off here. A URL-scoped setting outranks this plain one, so each URL is asked
  // below. Reported by review.
  const safety = ["-c", "core.askPass=", "-c", "protocol.ext.allow=never", "-c", "protocol.fd.allow=never",
    "-c", "http.saveCookies=false"];
  let tips = null;
  let common = null;
  for (const url of listed) {
    // `get-url --push` has applied pushInsteadOf already; ls-remote applies insteadOf to what it is
    // given, so a URL that rewrites again would be read in another repository than the push writes.
    const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(url);
    if (/^[A-Za-z][A-Za-z0-9+.-]*::/.test(url) || (scheme && !/^(https?|ssh|git|file|ftps?|git\+ssh|ssh\+git)$/i.test(scheme[1]))) {
      deny("git push to '" + mask(remote) + "' goes through a remote helper program (" + urlPlace(url) + "), which would run "
        + "before the push is approved, so what that remote holds cannot be read. Push over https, ssh or a path.");
    }
    // The hook's own environment counts like configuration: GIT_SSH_COMMAND/GIT_SSH for an ssh URL as
    // core.sshCommand, GIT_PROXY_COMMAND for git:// as core.gitProxy. Reported by review.
    for (const name of ["GIT_SSH_COMMAND", "GIT_SSH", "GIT_PROXY_COMMAND"]) {
      const value = process.env[name];
      const key = name === "GIT_PROXY_COMMAND" ? "core.gitproxy" : "core.sshcommand";
      if (value && transportApplies(key, url) && !knownTransport(key, value)) {
        deny("git push to '" + mask(remote) + "' is judged against what that remote holds, which means running the program "
          + "in " + name + " before the push is approved. Use a plain ssh command, or unset it.");
      }
    }
    // Only the settings git uses for this URL: a helper for its host, an ssh command for ssh, a
    // proxy for git://. A CodeCommit helper scoped to another host denied every push. Reported by review.
    for (const { name, value } of transports) {
      if (!value || !transportApplies(name, url) || knownTransport(name, value)) continue;
      deny("git push to '" + mask(remote) + "' is judged against what that remote holds, which means running the program set in "
        + transportKey(name) + " before the push is approved. Use a standard credential helper or ssh "
        + "command, or remove the setting.");
    }
    const reread = gitResult([...locator, "ls-remote", "--get-url", "--", url]);
    if (!reread.ok || reread.stdout.replace(/\n$/, "") !== url) {
      deny("git push to '" + mask(remote) + "' goes to a URL that the configuration rewrites again (" + urlPlace(url)
        + "), so what that remote holds cannot be read reliably. Push to the final URL directly.");
    }
    // The transport writes a cookie file when `http.saveCookies` is true, and a URL-scoped true outranks
    // the plain `false` in `safety`: asked for this URL with the same options. True, or a query that
    // fails other than by finding nothing, denies. Reported by review.
    if (/^(https?|ftps?):\/\//i.test(url)) {
      const cookies = gitResult([...locator, ...safety, "config", "--type=bool", "--get-urlmatch", "http.saveCookies", url], { env });
      if ((cookies.ok && cookies.stdout.trim() !== "false") || (!cookies.ok && !isExpectedGitAbsence(cookies))) {
        deny("git push to '" + mask(remote) + "' is judged against what that remote holds, and reading it would write a cookie file "
          + "(http.saveCookies is on for " + urlPlace(url) + ", or cannot be read) before the push is approved. Turn the setting off "
          + "for that URL, then retry.");
      }
    }
    const left = LS_REMOTE_DEADLINE_MS - (Date.now() - HOOK_STARTED);
    if (left <= 0) {
      deny("git push to '" + mask(remote) + "' is judged against what that remote holds, and this hook run has passed the "
        + LS_REMOTE_DEADLINE_MS / 1000 + " s by which its remote reads must finish (it keeps the whole check under the "
        + "host's timeout), so there is no trustworthy baseline for it. Run the push, or fewer steps, in a separate command.");
    }
    const run = spawnSync("git", [...locator, ...safety, "ls-remote", "--", url], {
      encoding: "utf8", env, detached: true, stdio: ["ignore", "pipe", "pipe"],
      timeout: Math.min(LS_REMOTE_TIMEOUT_MS, left), killSignal: "SIGKILL", maxBuffer: MAX_GIT_OUTPUT,
    });
    if (run.pid && (run.error || run.signal)) { try { process.kill(-run.pid, "SIGKILL"); } catch (e) { /* gone */ } }
    if (run.error || run.signal || run.status !== 0) {
      deny("git push to '" + mask(remote) + "' is judged against what that remote holds, and it could not be read without a prompt ("
        // A timeout only when the read timed out; another error (ENOBUFS, a spawn failure) is named by its
        // code, and git's own text, which repeats the URL, is not printed: only its exit status. Reported
        // by review.
        + (run.signal || (run.error && run.error.code === "ETIMEDOUT") ? (left < LS_REMOTE_TIMEOUT_MS ? "the hook run's " + LS_REMOTE_DEADLINE_MS / 1000 + " s for remote reads ran out"
          : "no answer within " + LS_REMOTE_TIMEOUT_MS / 1000 + " s")
          : run.error ? "the read failed: " + String(run.error.code || "error").replace(/[^A-Za-z0-9_]/g, "").slice(0, 20)
          : "git exited " + run.status)
        + "), so there is no trustworthy baseline for what the push would publish. Make the remote reachable without a "
        + "prompt (a credential helper or ssh agent), then retry.");
    }
    const these = new Map();
    for (const line of run.stdout.split("\n")) {
      const m = /^([0-9a-f]{40,64})\t(\S+)$/.exec(line);
      if (m && !m[2].endsWith("^{}")) these.set(m[2], m[1]);
    }
    // A ref counts only where every URL reports the same object; an object only where every URL has it.
    if (tips === null) {
      tips = these;
      common = new Set(these.values());
    } else {
      for (const [ref, id] of tips) if (these.get(ref) !== id) tips.delete(ref);
      const ids = new Set(these.values());
      for (const id of common) if (!ids.has(id)) common.delete(id);
    }
  }
  const ids = [...common];
  const have = ids.length ? gitResult([...locator, "cat-file", "--batch-check=%(objectname) %(objecttype)"],
    { input: ids.join("\n") + "\n" }) : { ok: true, stdout: "" };
  if (!have.ok) denyGitModelFailure("the objects the push's remote holds", have);
  const base = have.stdout.split("\n").map((l) => l.split(" ")).filter((f) => f[1] === "commit" || f[1] === "tag").map((f) => f[0]);
  const state = { tips, base };
  remoteStates.set(key, state);
  return state;
}
// Whether a configured credential helper or ssh command is one of the usual ones, by its exact
// spelling: a bare name, or a program in a standard install directory.
const KNOWN_HELPERS = new Set(["osxkeychain", "store", "cache", "manager", "manager-core", "libsecret", "wincred",
  "gnome-keyring", "git-credential-osxkeychain", "git-credential-store", "git-credential-cache",
  "git-credential-manager", "git-credential-manager-core", "git-credential-libsecret", "git-credential-wincred"]);
// Not `ControlMaster`/`ControlPath`/`ControlPersist` (a master process and a socket that outlive the hook's
// read) nor `AddKeysToAgent` (a key loaded into the user's agent): the read would leave them behind before the
// push is approved. `UserKnownHostsFile` and `StrictHostKeyChecking` are judged by their values in
// knownTransport. Reported by review.
const SAFE_SSH_OPTIONS = new Set(["identitiesonly", "identityfile", "identityagent", "stricthostkeychecking",
  "userknownhostsfile", "port", "user", "serveraliveinterval", "connecttimeout", "batchmode", "hostkeyalias",
  "loglevel", "globalknownhostsfile", "passwordauthentication", "preferredauthentications", "hostkeyalgorithms",
  "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "serveralivecountmax", "compression"]);
// The files `git credential-store` itself defaults to: a helper pointed at either writes where the bare one does.
const DEFAULT_STORE_FILES = new Set(["~/.git-credentials", "~/.config/git/credentials"]);
// Whether git uses this setting for this URL: a credential helper for http(s) and ftp(s), scoped by
// protocol and host; an ssh command for ssh (`ssh://`, `host:path`); a proxy for git://.
function transportApplies(name, url) {
  const key = name.toLowerCase();
  // git's curl transport serves ftp:// and ftps:// too, and asks the credential helper for them: a
  // helper that ran in the hook's ls-remote for `ftp://127.0.0.1/x` was never judged. Reported by review.
  const http = /^(https?|ftps?):\/\//i.test(url);
  // scp-like as git reads it: no `://`, and a `:` before the first `/` (`h:x.git`, `[::1]:x.git`).
  const colon = url.indexOf(":"), slash = url.indexOf("/");
  if (key === "core.sshcommand") {
    return /^(ssh|git\+ssh|ssh\+git):\/\//i.test(url) || (!/:\/\//.test(url) && colon > 0 && (slash < 0 || colon < slash));
  }
  if (key === "core.gitproxy") return /^git:\/\//i.test(url);
  // `remote.<url>.uploadpack` is what ls-remote of that URL runs, and an upload-pack can fake the refs
  // the remote reports. Reported by review.
  const pack = /^remote\.(.+)\.(uploadpack|vcs)$/i.exec(name);
  if (pack) return pack[1] === url;
  if (!http) return false;
  const scope = /^credential\.(.+)\.helper$/i.exec(name);
  if (!scope) return true;
  // A scope that names a protocol applies to that protocol only, whatever its host: an https-scoped
  // helper is not judged for an ftp URL on the same host. Checked before the wildcard and the host.
  const named = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(scope[1]);
  if (named && named[1].toLowerCase() !== /^([A-Za-z]+):/.exec(url)[1].toLowerCase()) return false;
  // git's urlmatch takes `*` in a host (`credential.https://*.corp.example.helper`), which an exact
  // hostname comparison never matched: such a scope is judged as applying. Reported by review.
  if (scope[1].includes("*")) return true;
  try {
    const want = new URL(url), have = new URL(named ? scope[1] : want.protocol + "//" + scope[1]);
    return want.protocol === have.protocol && want.hostname.toLowerCase() === have.hostname.toLowerCase();
  } catch (e) { return true; }
}
// Whether a configured credential helper or ssh command is one of the usual ones, by its exact
// spelling: a bare name, or a program in a standard install directory, with ordinary options only.
function knownTransport(name, value) {
  if (/^core\.gitproxy$/i.test(name) || /^remote\..+\.(uploadpack|vcs)$/i.test(name)) return false;
  // git runs the value with `sh`, where a line break (or any control character) starts a second command:
  // `ssh -i<LF>/x/helper` read here as ssh with an identity file, and the hook's own ls-remote ran
  // /x/helper. Also the GIT_SSH_COMMAND / GIT_SSH check, which calls this. Reported by review.
  if (/[\x00-\x1f\x7f]/.test(value)) return false;
  const words = (value.match(/"[^"]*"|'[^']*'|\S+/g) || []).map(stripQuotes);
  if (words.some((w) => /[;|&`$()<>]/.test(w) && w !== "$@")) return false;
  if (/^core\.sshcommand$/i.test(name)) {
    if (!knownProgram(words[0] || "", new Set(["ssh"]), [""])) return false;
    // ssh records the host key it accepts in UserKnownHostsFile, the user's default file when none is given,
    // and the hook's own ls-remote would write it (to a path the configuration picks) before the push is
    // approved: only /dev/null records nothing, and a check that accepts a new key needs it. Reported by review.
    let toDevNull = false, acceptsNew = false;
    for (let i = 1; i < words.length; i++) {
      const w = words[i];
      if (/^-[46ACTqvx]+$/.test(w)) continue;
      if (/^-[ip]$/.test(w) && i + 1 < words.length) { i++; continue; }
      if (/^-[ip]./.test(w)) continue;
      if (w === "-F" && words[i + 1] === "/dev/null") { i++; continue; }
      const option = w === "-o" ? words[++i] || "" : w.startsWith("-o") ? w.slice(2) : null;
      if (option === null) return false;
      const eq = option.indexOf("=");
      const key = (eq < 0 ? option : option.slice(0, eq)).toLowerCase(), val = eq < 0 ? "" : option.slice(eq + 1).toLowerCase();
      if (!SAFE_SSH_OPTIONS.has(key)) return false;
      if (key === "userknownhostsfile") {
        if (val !== "/dev/null") return false;
        toDevNull = true;
      } else if (key === "stricthostkeychecking" && !/^(yes|true|on|ask)$/.test(val)) {
        acceptsNew = true;
      }
    }
    return toDevNull || !acceptsNew;
  }
  if (value.startsWith("!")) {
    const rest = (value.slice(1).match(/"[^"]*"|'[^']*'|\S+/g) || []).map(stripQuotes);
    if (rest.slice(1).join(" ") === "auth git-credential") return knownProgram(rest[0] || "", new Set(["gh", "glab"]), [""], HELPER_PROGRAM_DIRS);
    if (rest.slice(1).join(" ") === "codecommit credential-helper $@") return knownProgram(rest[0] || "", new Set(["aws"]), [""], HELPER_PROGRAM_DIRS);
    return false;
  }
  // After any authenticated read git hands the credential to every configured helper to store, the hook's own
  // ls-remote included: a `--file` the configuration picks writes it there, and a `--socket` starts a daemon
  // there. Only the paths the helpers default to are theirs. Reported by review.
  for (let i = 1; i < words.length; i++) {
    const m = /^--(file|timeout|socket)(?:=(.*))?$/.exec(words[i]);
    if (!m) return false;
    const given = m[2] !== undefined ? m[2] : i + 1 < words.length ? words[++i] : null;
    if (given === null || m[1] === "socket" || (m[1] === "file" && !DEFAULT_STORE_FILES.has(given))) return false;
  }
  return knownProgram(words[0] || "", KNOWN_HELPERS, [""], HELPER_PROGRAM_DIRS);
}
// The destination's commit on the remote when this repository has it, or "".
function remoteBaseline(globalArgs, remote, destination) {
  if (!remote || !destination) return "";
  const state = remoteState(globalArgs, remote);
  const id = state.tips.get(destination);
  return id && state.base.includes(id) ? id : "";
}
// `state` is what earlier Git steps in the same line did to this repository's refs (lineRefState):
// the current branch and every ref they moved, in terms of revisions that resolve BEFORE the line
// runs. A selection whose source ref was moved scans those revisions instead of the ref; one whose
// move cannot be followed denies. Without a state (or with nothing moved) this is the old model.
function resolvePushSelections(intent, state) {
  state = state || newRepoRefState(intent.globalArgs);
  if (state.allUnknown) denyMovedPushSource("what it selects", state.allUnknown);
  const push = parsePushArgs(intent.args);
  const selections = [];
  const head = modelledBranch(state);
  // The current branch only matters to the selections that follow HEAD; one this line moved in a way
  // that cannot be followed denies there, not for an explicit refspec that never looks at HEAD.
  const branch = head.name || "";
  const requireHead = () => {
    if (head.unknown) denyMovedPushSource("the current branch", head.unknown);
  };
  const remote = push.repository || (branch ? defaultPushRemote(intent.globalArgs, branch) : "");
  const remotes = configuredRemotes(intent.globalArgs);
  const namedRemote = remotes.includes(remote) ? remote : "";
  // The program git runs on the receiving end, from `--receive-pack`/`--exec` or the remote's
  // `receivepack`, can publish to any repository, so the remote's tracking refs say nothing about
  // what it already holds. Reported by review.
  const receivePack = push.receivePack ? "--receive-pack"
    : namedRemote && gitResult([...intent.globalArgs, "config", "--get", "remote." + namedRemote + ".receivepack"]).ok
      ? "remote.<name>.receivepack" : "";
  if (receivePack) {
    deny("git push with " + receivePack + " runs a program of its own on the receiving end, which can publish "
      + "anywhere, so what it would publish cannot be inspected. Push without it.");
  }
  // A fetch or pull earlier in the line brings commits that do not exist yet, and a push to another
  // remote than the one fetched from publishes them: `git fetch origin && git rebase origin/main &&
  // git push backup main` sent backup a credential that only origin had. Reported by review. A push
  // to the same remote publishes nothing that remote does not already hold.
  for (const fetched of state.fetched || []) {
    if (fetched !== namedRemote) {
      denyMovedPushSource("commits fetched from " + (fetched === "*" ? "every remote" : "another remote")
        + " to " + (namedRemote ? "this remote" : "another destination"),
        "`git fetch`/`git pull`, which brings in commits that do not exist yet,");
    }
  }
  // Refs under a prefix as the push will see them: those that exist now plus those an earlier step
  // in the line creates. A bulk selection (--all, --tags, matching, a wildcard) otherwise skipped a
  // branch or tag the line itself made (`git tag -f v9 leaky && git push --tags`).
  const refsWithChanges = (prefix) => {
    const out = refsMatching(intent.globalArgs, prefix);
    for (const ref of state.refs.keys()) {
      if ((ref === prefix || ref.startsWith(prefix + "/")) && !out.includes(ref)) out.push(ref);
    }
    return out;
  };
  let forcing = false;
  const add = (source, destination) => {
    selections.push({
      source,
      remote,
      destination,
      baseline: namedRemote && !push.force && !forcing ? remoteBaseline(intent.globalArgs, namedRemote, destination) : "",
      remoteBase: namedRemote && !push.force && !forcing ? remoteState(intent.globalArgs, namedRemote).base : [],
      // Only a configured remote has local tracking refs that reliably say what
      // it already holds; a bare URL does not, so it never gets the fallback.
      remoteTrusted: !!namedRemote,
      // Both the baseline and the tracking-ref fallback assume the local record of the remote is
      // accurate. A force push is the case where it is not: it rewrites what the remote holds, and
      // a stale or forged tracking ref would subtract exactly the history being published. The
      // whole selected source history is scanned instead.
      force: push.force,
    });
  };
  const addRef = (sourceRef, destination) => {
    const moved = movedPushSource(state, sourceRef);
    if (moved) {
      add(moved.ref || sourceRef, destinationRef(moved.ref, destination));
      selections[selections.length - 1].entry = moved.entry;
      return;
    }
    const source = canonicalPushSource(intent.globalArgs, sourceRef);
    // The canonical ref, not the short name the user typed: annotatedTagMessages selects on a
    // refs/tags/ prefix, so `git push origin v1` skipped the tag object's message entirely while
    // `git push origin refs/tags/v1` scanned it. The short name stays as the fallback for a
    // revision that is not a ref at all (a SHA, HEAD~2).
    add(source.ref || source.revision, destinationRef(source.ref, destination));
  };
  const addMatching = () => {
    for (const source of refsWithChanges("refs/heads")) add(source, source);
  };
  // A refspec's leading `+` forces it as `--force` does: dropped, `git push origin +main:main` still
  // trusted and subtracted origin/main, which a forged or stale tracking ref turned into an empty
  // scan. Reported by review. Every selection it expands to is marked forced.
  const addRefspec = (raw) => {
    if (raw.startsWith("+")) {
      const before = selections.length;
      // Forced before the selections are made, so no remote read runs for them, as with --force:
      // an unreadable remote refused `+main:main` but not `--force`. Reported by review.
      forcing = true;
      addRefspecUnforced(raw.slice(1));
      forcing = false;
      for (let k = before; k < selections.length; k++) selections[k].force = true;
      return;
    }
    addRefspecUnforced(raw);
  };
  const addRefspecUnforced = (raw) => {
    const refspec = raw;
    if (!push.deleteMode && refspec === ":") {
      addMatching();
      return;
    }
    if (push.deleteMode || refspec.startsWith(":")) return;
    const colon = refspec.indexOf(":");
    const sourceSpec = colon >= 0 ? refspec.slice(0, colon) : refspec;
    const destinationSpec = colon >= 0 ? refspec.slice(colon + 1) : "";
    if (sourceSpec.includes("*") || destinationSpec.includes("*")) {
      if (!sourceSpec.includes("*") || !destinationSpec.includes("*")) {
        deny("cannot safely inspect push refspec '" + raw
          + "' because only one side has a wildcard. Push an explicit refspec and retry.");
      }
      requireSingleWildcard(destinationSpec, "push destination refspec");
      const sourcePattern = wildcardPattern(sourceSpec, "push source refspec");
      for (const source of refsWithChanges("refs")) {
        const match = sourcePattern.exec(source);
        if (match) add(source, expandWildcard(destinationSpec, match[1], "push destination refspec"));
      }
      return;
    }
    addRef(sourceSpec, destinationSpec);
  };
  // The settings that widen a push as the options do, read from the effective configuration (a
  // command-line `-c` included): only the literal `--follow-tags` and `--mirror` were read, so with
  // `push.followTags` or `remote.<name>.mirror` set, a plain push published a tag or a ref it never
  // scanned. Reported by review.
  const configuredTrue = (key) => {
    const value = gitResult([...intent.globalArgs, "config", "--type=bool", "--get", key]);
    if (value.ok) return value.stdout.trim() === "true";
    if (isExpectedGitAbsence(value)) return false;
    denyGitModelFailure("the push setting " + key, value);
  };
  if (!push.mirror && namedRemote && configuredTrue("remote." + namedRemote + ".mirror")) push.mirror = true;
  if (!push.followTags && !push.noFollowTags && configuredTrue("push.followTags")) push.followTags = true;
  // A selection by namespace reads the refs as they are before the line, so a tag the line makes as a
  // new object (see the `tag` step) would go out with `--tags`, `--follow-tags` or `--mirror` unread.
  if (push.tags || push.followTags || push.mirror) {
    for (const [ref, entry] of state.refs) {
      if (entry && entry.unknown && (push.mirror || ref.startsWith("refs/tags/"))) denyMovedPushSource("'" + ref + "'", entry.unknown);
    }
  }
  // --mirror publishes everything under refs/, not just heads and tags: a credential committed on
  // refs/notes/* or any custom namespace was published without being scanned.
  if (push.mirror) {
    for (const source of refsWithChanges("refs")) add(source, source);
  } else {
    if (push.all || push.branches) {
      for (const source of refsWithChanges("refs/heads")) add(source, source);
    }
    if (push.tags) {
      for (const source of refsWithChanges("refs/tags")) add(source, source);
    }
    // --follow-tags adds annotated tags on top of whatever branch selection applies. Which of them
    // git considers reachable depends on what the remote already has, so every annotated tag is
    // selected: over-selecting costs an extra scan, under-selecting publishes an unscanned message.
    if (push.followTags && !push.tags) {
      for (const source of refsWithChanges("refs/tags")) add(source, source);
    }
  }
  if (push.refspecs.length) {
    for (const refspec of push.refspecs) addRefspec(refspec);
  } else if (!push.all && !push.branches && !push.tags && !push.mirror) {
    // A bare push publishes the current branch (or what remote.<name>.push maps it to).
    requireHead();
    let configured = { ok: false, stdout: "" };
    if (namedRemote) {
      configured = gitResult([...intent.globalArgs, "config", "--get-all", "remote." + remote + ".push"]);
      if (!configured.ok && !isExpectedGitAbsence(configured)) {
        denyGitModelFailure("configured push refspecs for the push's remote", configured);
      }
    }
    if (configured.ok && configured.stdout.trim()) {
      for (const spec of configured.stdout.split("\n").filter(Boolean)) {
        addRefspec(spec);
      }
    } else {
      const mode = configValue(intent.globalArgs, "push.default") || "simple";
      if (mode === "matching") {
        addMatching();
      } else if (mode !== "nothing" && branch) {
        let destination = "";
        if (mode === "current") {
          destination = "refs/heads/" + branch;
        } else if (mode === "upstream" || mode === "tracking" || mode === "simple") {
          const merge = configValue(intent.globalArgs, "branch." + branch + ".merge");
          if (merge && (mode !== "simple" || path.basename(merge) === branch)) {
            destination = merge;
          }
        }
        add("refs/heads/" + branch, destination);
      }
    }
  }
  // A source ref an earlier step moved is scanned as the revisions it now holds, each against the
  // destination's baseline. A remote-tracking ref of the pushed remote is left out: it is, by this
  // model's own definition, already on that remote (a merge or rebase of origin/main adds nothing).
  const expanded = [];
  for (const selection of selections) {
    const entry = selection.entry || state.refs.get(selection.source);
    if (!entry) { expanded.push(selection); continue; }
    if (entry.unknown) denyMovedPushSource("'" + selection.source + "'", entry.unknown);
    for (const revision of entry.sources) {
      if (revision.startsWith("-")) denyMovedPushSource("'" + selection.source + "'", "a step whose revision reads as an option");
      const verified = gitResult([...intent.globalArgs, "rev-parse", "--verify", "--quiet", revision + "^{commit}"]);
      if (!verified.ok) {
        denyMovedPushSource("'" + selection.source + "'", "a step whose revision '" + revision + "' cannot be resolved beforehand");
      }
      expanded.push({ ...selection, source: revision, entry: undefined });
    }
  }
  const seen = new Set();
  return expanded.filter((selection) => {
    const key = [selection.source, selection.remote, selection.destination,
      selection.baseline, selection.remoteTrusted ? "1" : "0"].join("\0");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
function historyChanges(globalArgs, revisions) {
  if (!revisions.length) return { ok: true, names: [], diff: "", allowlistDiff: "", messages: "", renamed: [], binaries: [] };
  // A remote with many refs subtracts thousands of ids (remoteState): they go on standard input, as
  // an argument list that long overran the system's limit.
  const viaStdin = revisions.length > 256;
  const revs = viaStdin ? ["--stdin"] : revisions;
  const input = viaStdin ? { input: revisions.join("\n") + "\n" } : undefined;
  const common = [...globalArgs, ...HOOK_DIFF_CONFIG, "log", "--root", "-m", "--format=",
    "--no-ext-diff", "--no-textconv", ...revs];
  const names = gitResult([...common, "--name-status", "-z", "--find-renames", "--diff-filter=ACMRT"], input);
  // --raw carries the destination blob's object id beside the status, which is what makes a rename
  // inspectable at all: resolving `<final revision>:<path>` fails once the file is renamed again or
  // deleted later in the same range, and the failure was silent. An object id is always resolvable.
  const raw = gitResult([...common, "--raw", "-z", "--find-renames", "--diff-filter=ACMRT"], input);
  // Rename and copy destinations carry their blob without producing an added line, so the patch
  // below says nothing about them. checkIndexIn already reads those blobs for a prospective commit;
  // the same is needed here or a credential store renamed in an earlier commit reaches the remote
  // with the push tier reporting clean.
  const diff = gitResult([...common, "-p", "-U0", ...HOOK_DIFF_PREFIXES, "--no-color", "--diff-filter=ACMRT"], input);
  // `--format=` above strips subjects and bodies, so a credential pasted into a commit MESSAGE was
  // absent from every patch this function returns and the push check, --scan and secret-review all
  // reported clean on it. A message is published with the commit exactly as a diff line is, so it
  // gets its own pass. Separate invocation rather than a combined format: the patch walk needs
  // --diff-filter and -U0, which would also filter the messages of commits that touch nothing.
  // A log output encoding (`i18n.logOutputEncoding=UTF-16LE`) re-encoded the messages before the
  // classifier read them, so a credential in one passed. Reported by review.
  // The author and committer too: they are published with the message, and `%B` carried neither,
  // so a credential in an author name reached the remote. Reported by review. Not the raw headers: a
  // signature is a kilobyte a commit, and a large signed history overran the output cap; a signer's
  // output is checked where the commit is made (see checkPushedSources).
  // And the raw bytes too (`--encoding=none`): git converts a message from the encoding its commit
  // header claims, so a commit labelled UTF-16LE whose bytes are ASCII came out garbled and its key
  // unread. Both readings are classified, so neither a false header nor a real one hides it. Reported
  // by review.
  const converted = gitResult([...globalArgs, "-c", "i18n.logOutputEncoding=UTF-8", "log", "--root", "--no-color",
    "--format=commit %H%nauthor %an <%ae>%ncommitter %cn <%ce>%n%B", ...revs], input);
  const rawMessages = gitResult([...globalArgs, "log", "--root", "--no-color", "--encoding=none",
    "--format=commit %H%nauthor %an <%ae>%ncommitter %cn <%ce>%n%B", ...revs], input);
  // Added only where it differs, so a message git left alone is not reported twice.
  const messages = !converted.ok ? converted : !rawMessages.ok ? rawMessages
    : { ok: true, stdout: converted.stdout + (rawMessages.stdout !== converted.stdout ? "\n" + rawMessages.stdout : "") };
  if (!names.ok) return { ok: false, error: names };
  if (!raw.ok) return { ok: false, error: raw };
  if (!diff.ok) return { ok: false, error: diff };
  if (!messages.ok) return { ok: false, error: messages };
  const changed = changedDestinations(names.stdout);
  let binaries = [];
  if (patchHasBinary(diff.stdout)) {
    const numstat = gitResult([...common, "--numstat", "-z", "--find-renames", "--diff-filter=ACMRT"], input);
    if (!numstat.ok) return { ok: false, error: numstat };
    const paths = binaryReportedPaths(numstat.stdout);
    binaries = rawDestinations(raw.stdout).filter((e) => paths.has(e.path));
  }
  // The allowlist files' own added lines are returned apart, for the caller to classify with the
  // entries off: the push tier classified them with the allowlist on, and a credential committed
  // into .secret-guard-allow outside the hook matched itself as an entry and was published. Every
  // allowlist-named file counts, nested or in any letter case, as isAllowlistFile does. Found while
  // checking a review report.
  return {
    ok: true,
    names: changed,
    diff: addedLines(diff.stdout),
    allowlistDiff: allowlistAddedLines(diff.stdout),
    binaries,
    messages: messages.stdout,
    renamed: renamedBlobs(raw.stdout),
  };
}
function committedChanges(globalArgs, selections) {
  const combined = { ok: true, names: [], diff: "", allowlistDiff: "", messages: "", renamed: [], binaries: [] };
  for (const selection of selections) {
    const revisions = [selection.source];
    if (selection.baseline && !selection.force) {
      // The destination exists on the remote: everything reachable from it is
      // already published, so only what this push adds needs inspecting.
      revisions.push("--not", selection.baseline);
    } else if (selection.remoteTrusted && !selection.force) {
      // A named remote whose destination branch does not exist yet. Scanning the source's whole
      // history would re-flag every commit already published through some other branch of this
      // same remote, which makes the first push of any new branch unusable on a repo with any
      // historical finding. What the remote holds, as it reports it (remoteState), is published by
      // definition, so subtracting it leaves exactly what this push publishes for the first time.
      // Deliberately NOT applied to a bare URL destination: the full source history is scanned.
      // `^id` each: `--not` toggles, so a second `--not id` made that id a positive revision again.
      for (const id of selection.remoteBase) revisions.push("^" + id);
    }
    const changes = historyChanges(globalArgs, revisions);
    if (!changes.ok) return changes;
    combined.names.push(...changes.names);
    combined.diff += (combined.diff ? "\n" : "") + changes.diff;
    combined.allowlistDiff += (combined.allowlistDiff ? "\n" : "") + changes.allowlistDiff;
    combined.messages += (combined.messages ? "\n" : "") + changes.messages;
    combined.renamed.push(...(changes.renamed || []));
    combined.binaries.push(...(changes.binaries || []));
  }
  return combined;
}
function unpushedChanges(globalArgs, sources) {
  if (!sources.length) return { ok: true, names: [], diff: "", allowlistDiff: "", messages: "", renamed: [], binaries: [] };
  return historyChanges(globalArgs, [...sources, "--not", "--remotes"]);
}
// The most common way an agent pushes the branch it is on is `git push -u origin "$(git rev-parse
// --abbrev-ref HEAD)"` or `git push -u origin $(git branch --show-current)`, and both were denied:
// the substitution reached the push model as a literal source and the inspection failed (exit 1).
// Reported by review. A substitution whose whole command is one of these READ-ONLY queries of the
// current repository — they print a name, read no file content, run no configured program and change
// nothing — is evaluated here and its output substituted before the commit and push tiers model the
// line. Only when:
// - the query is spelled exactly as listed (no -C, no other options, optionally `2>/dev/null`);
// - nothing in the line changes directory, since the query runs in the shell's directory at that
//   point and this evaluates it in the hook's;
// - the answer is a plain ref name (no whitespace or shell characters, not starting with "-").
// Anything else stays as written and fails closed exactly as before.
const READ_ONLY_GIT_QUERIES = new Set([
  "rev-parse --abbrev-ref HEAD",
  "rev-parse --abbrev-ref --symbolic-full-name @{u}",
  "rev-parse --abbrev-ref --symbolic-full-name @{upstream}",
  "rev-parse --symbolic-full-name --abbrev-ref @{u}",
  "rev-parse --abbrev-ref @{u}",
  "rev-parse --abbrev-ref @{upstream}",
  "branch --show-current",
  "symbolic-ref --short HEAD",
  "symbolic-ref --short -q HEAD",
  "symbolic-ref -q --short HEAD",
]);
const QUERY_SUBSTITUTION_RE = /\$\(\s*([^()`$;&|<"'\\]*?)\s*\)|`\s*([^()`$;&|<"'\\]*?)\s*`/g;
const PLAIN_REF_NAME_RE = /^[A-Za-z0-9._\/@+][A-Za-z0-9._\/@+-]*$/;
// Each query answers for the branch checked out WHEN THE SHELL REACHES IT, not when the hook runs:
// `git checkout feature/leaky && git push -u origin "$(git branch --show-current)"` pushes
// feature/leaky, and substituting the branch checked out before the line ("main", clean) had the
// push tier scan main while the shell published the leaky branch. Reported by review. So the push
// tier asks for MARKERS instead (`markers` given): each query becomes a placeholder word that
// resolveQueryMarkers answers at the push, from the current branch as the earlier steps of the line
// left it (lineRefState) — the old answer when nothing moved HEAD, the modelled branch when a step
// such as `git checkout <branch>` moved it exactly, and a deny when it cannot be known. The commit
// tier keeps the plain substitution: there the answer only ever lands in a message.
const QUERY_MARKER_RE = /\u0001sgq(\d+)\u0001/g;
function resolveReadOnlyGitQueries(command, markers) {
  if (!/git/i.test(command) || /(^|[\s;&|(`])(cd|pushd|popd)(\s|$|[;&|)])/.test(command)) return command;
  const answers = new Map();
  return command.replace(QUERY_SUBSTITUTION_RE, (whole, a, b) => {
    const words = String(a !== undefined ? a : b).trim().split(/\s+/);
    if (words[words.length - 1] === "2>/dev/null") words.pop();
    if (commandBase(words[0]) !== "git" || !READ_ONLY_GIT_QUERIES.has(words.slice(1).join(" "))) return whole;
    const key = words.slice(1).join(" ");
    if (markers) {
      markers.push({ key, whole, upstream: /@\{u/.test(key) });
      return "\u0001sgq" + (markers.length - 1) + "\u0001";
    }
    if (!answers.has(key)) {
      const result = gitResult(words.slice(1));
      const value = result.ok ? result.stdout.trim() : "";
      answers.set(key, PLAIN_REF_NAME_RE.test(value) ? value : null);
    }
    const value = answers.get(key);
    return value === null ? whole : value;
  });
}
// A word with its query markers answered for `state`, or null when one cannot be: HEAD was moved in a
// way the state does not follow, or detached. An answer that is not a plain ref name puts the
// original substitution back, which the push tier then refuses as a shell expansion, as before.
function resolveQueryMarkers(word, state, markers) {
  if (!word.includes("\u0001")) return word;
  let failed = false;
  const out = word.replace(QUERY_MARKER_RE, (m, n) => {
    const query = markers[Number(n)];
    if (!query) { failed = true; return m; }
    let args = query.key.split(" ");
    if (headChanged(state)) {
      const head = modelledBranch(state);
      if (!head.name) { failed = true; return m; }
      if (!query.upstream) return head.name;
      args = ["rev-parse", "--abbrev-ref", head.name + "@{upstream}"];
    }
    const result = gitResult([...state.globalArgs, ...args]);
    const value = result.ok ? result.stdout.trim() : "";
    return PLAIN_REF_NAME_RE.test(value) ? value : query.whole;
  });
  return failed ? null : out;
}
// `git -C "$REPO" commit -qam x` was denied as "Git inspection failed (exit 128)": the hook ran git
// with the literal `$REPO` as the directory. The deny stays — the repository is unknown until the
// shell expands the word — but it now says why. Reported by review.
function unresolvedRepositoryWord(globalArgs) {
  for (let i = 0; i < globalArgs.length; i++) {
    const a = globalArgs[i];
    if ((a === "-C" || a === "--git-dir" || a === "--work-tree") && i + 1 < globalArgs.length
        && RUNTIME_EXPANSION_RE.test(globalArgs[i + 1])) return globalArgs[i + 1];
    const m = /^--(?:git-dir|work-tree)=(.*)$/.exec(a);
    if (m && RUNTIME_EXPANSION_RE.test(m[1])) return m[1];
  }
  return "";
}
// A command-line `-c` that changes where a push goes, or which remote a fetch updates. The push model
// subtracts what the configured remote's tracking refs say it already holds, so `git -c
// remote.origin.url=/other push origin main` published a credential already on origin, and so left
// out of the scan, to /other. Reported by review. An include that routes a push is refused where the
// include is read; `--config-env` is refused for any git step that stages or pushes.
// A transport program (`core.sshCommand`, `core.gitProxy`) routes a push too: it can send the
// configured host to any repository. Reported by review.
// A subsection matches any character, a line break or U+2028 included, which `.` does not: a remote or URL
// named with one was not read as a routing key.
const ROUTING_CONFIG_KEY_RE = /^(?:core\.sshcommand|core\.gitproxy|remote\.[\s\S]+\.(?:url|pushurl|push|mirror|fetch|receivepack|vcs)|url\.[\s\S]+\.(?:insteadof|pushinsteadof)|remote\.pushdefault|branch\.[\s\S]+\.(?:remote|pushremote|merge)|push\.default)$/i;
function routingOverride(globalArgs) {
  for (let i = 0; i < globalArgs.length; i++) {
    const w = globalArgs[i];
    // `--config-env=<key>=<var>` sets the key just as `-c` does, from a variable: `--config-env=
    // remote.origin.url=ALT push` rerouted a push the model judged against origin. Reported by review.
    const setting = w === "-c" || w === "--config-env" ? globalArgs[i + 1]
      : w.startsWith("--config-env=") ? w.slice("--config-env=".length)
      : (w.startsWith("-c") && w.length > 2 ? w.slice(2) : null);
    if (setting === null || setting === undefined) continue;
    const key = stripQuotes(setting).split("=")[0];
    // Named as the command spelled it, for the reason.
    if (ROUTING_CONFIG_KEY_RE.test(key)) return (w.startsWith("--config-env") ? "--config-env " : "-c ") + key;
  }
  return "";
}
function denyUnresolvedRepository(intent) {
  const word = unresolvedRepositoryWord(intent.globalArgs);
  if (!word) return;
  deny("git " + intent.subcommand + " uses a shell expansion (" + stripQuotes(word) + ") for its repository, which "
    + "this guard cannot resolve before the command runs, so what it would "
    + (intent.subcommand === "push" ? "publish" : "commit") + " cannot be inspected. Run it with a literal path.");
}
// ── Refs moved earlier in the same line ─────────────────────────────────────────
// The push tier resolves what a push selects — the current branch for a bare push, HEAD, @{u}, a
// named branch — from the repository as it is BEFORE the line runs. A Git step earlier in the line
// can change that: `git checkout feature/leaky && git push -u origin HEAD`, `git merge feature/leaky
// && git push`, `git cherry-pick feature/leaky && git push`, `git branch -f clean leaky && git push
// origin clean`, `git tag -f v9 leaky && git push --tags` all published the credential on the leaky
// branch while the push tier scanned the clean one. Reported by review.
//
// lineRefState walks the line's Git steps in order and records, per repository, the current branch
// and every ref a step creates or moves, as the revisions it then holds IN PRE-LINE TERMS — each
// one resolvable before the command runs, so the push tier can scan them:
// - `checkout`/`switch` to an existing local branch: that branch; `-b/-B/-c/-C <new> [<start>]`
//   and a remote branch checked out by name: the new branch at the start point; a revision:
//   detached HEAD at it;
// - `merge`, `rebase`, `cherry-pick`, `revert`, `pull` (bare, or from a configured remote): the
//   current branch holds its old revisions PLUS what the step brings in (the merged branch, the
//   rebase upstream, the picked commits, the upstream or the remote branch pulled) — an
//   over-approximation of the new history's content that is exact about everything local;
// - `reset <rev>`: the target, plus the old tip unless --hard/--keep/--merge discarded it from the
//   index and worktree (a --soft or --mixed reset leaves it there for the next commit);
// - `branch <new> [<start>]`, `branch -f`, `branch -m/-c`, `tag [-f] <name> [<commit>]`,
//   `update-ref <ref> <rev>`, `symbolic-ref HEAD refs/heads/<b>`, `worktree add -b/-B`, and `fetch
//   <remote> <src>:<dst>` into a local ref: the named ref at that revision;
// - `commit`: nothing — the commit tier inspects exactly what the new commit adds, so the push
//   scanning the old tip plus that inspection covers everything the push then publishes, and the
//   everyday `git add -A && git commit -m x && git push` stays one command.
// A step whose effect cannot be followed exactly — `checkout -`, `--orphan`, `rebase --exec`, a
// sequencer `--continue`, `am`, `pull` from a path, `update-ref --stdin`, a revision still holding a
// shell expansion — marks what it touched as unknown, and a later push that selects it denies with
// "run the push separately" rather than scanning the wrong history. An explicit refspec naming a
// branch no step touched (`git push origin feature/clean`) is resolved exactly as before.
// Configuration steps count too: `git config remote.origin.push …`, `push.default`, `branch.<b>.*` and
// `git remote set-url`/`rename` change what a bare push selects or where it goes, and deny a later push
// (`git remote add` does not: a remote the line adds has no tracking refs, so its push scans the full
// history anyway). `git stash branch` and `git bisect` move HEAD. A step that can change a branch's
// upstream (`branch -u`, `--track`, a branch copy or rename, a branch made from a remote-tracking
// branch, `fetch`/`pull --set-upstream`, and a `push -u` in the line) is not modelled either, and denies a
// later push whatever it names: `@{u}` and the remote a bare push goes to are no longer the pre-line ones.
const REF_EFFECT_SUBCOMMANDS = new Set(["checkout", "switch", "merge", "rebase", "cherry-pick", "revert",
  "reset", "am", "pull", "branch", "tag", "update-ref", "symbolic-ref", "worktree", "fetch", "stash", "bisect",
  "config", "remote"]);
function newRepoRefState(globalArgs) {
  return { globalArgs, branch: undefined, detached: null, why: "", refs: new Map(), allUnknown: "", pre: undefined };
}
function denyMovedPushSource(what, why) {
  deny("git push publishes " + what + " after " + (why || "an earlier step") + " changed it earlier in the same "
    + "command, so what it would publish cannot be modeled exactly before the command runs. Run the push as a "
    + "separate command.");
}
function preLineBranch(state) {
  if (state.pre === undefined) state.pre = currentBranch(state.globalArgs);
  return state.pre;
}
// { name } for a branch, { detached: entry } for a detached HEAD, { unknown: why } when lost.
function modelledBranch(state) {
  if (state.branch === null) return { unknown: state.why };
  if (state.branch === "") return { detached: state.detached };
  if (state.branch !== undefined) return { name: state.branch };
  const pre = preLineBranch(state);
  return pre ? { name: pre } : { detached: { sources: ["HEAD"] } };
}
function headChanged(state) {
  if (state.branch !== undefined) return true;
  if (!state.refs.size) return false;
  const pre = preLineBranch(state);
  return !!pre && state.refs.has("refs/heads/" + pre);
}
function refEntry(state, ref) {
  return state.refs.get(ref) || { sources: [ref] };
}
function headEntry(state) {
  const head = modelledBranch(state);
  if (head.unknown) return { unknown: head.unknown };
  if (head.detached) return head.detached;
  return refEntry(state, "refs/heads/" + head.name);
}
function unionEntries(entries) {
  const lost = entries.find((e) => e.unknown);
  if (lost) return lost;
  return { sources: [...new Set(entries.flatMap((e) => e.sources))] };
}
function setCurrentEntry(state, entry) {
  const head = modelledBranch(state);
  if (head.unknown) return;
  if (head.detached) { state.branch = ""; state.detached = entry; return; }
  state.refs.set("refs/heads/" + head.name, entry);
}
function loseHead(state, why) { state.branch = null; state.why = why; }
// The moved ref a name refers to, as git resolves a short name (a branch, a tag, a remote-tracking
// ref), or "" when no step in the line moved it.
function movedRefName(state, name) {
  if (!state.refs.size) return "";
  const candidates = name.startsWith("refs/") ? [name] : ["refs/heads/" + name, "refs/tags/" + name, "refs/remotes/" + name];
  return candidates.find((ref) => state.refs.has(ref)) || "";
}
const REVISION_SUFFIX_RE = /(?:[~^][0-9]*|@\{[^}]*\})+$/;
function splitRevision(word) {
  const m = REVISION_SUFFIX_RE.exec(word);
  const suffix = m ? m[0] : "";
  return { base: word.slice(0, word.length - suffix.length), suffix };
}
// A revision a step names, as the entry it stands for. Relative to a ref the line moved it cannot be
// resolved beforehand (`main~1` after main moved); relative to nothing moved it is itself.
function revisionEntry(state, word) {
  if (!word || word.startsWith("-") || RUNTIME_EXPANSION_RE.test(word) || word.includes("\u0001")) {
    return { unknown: "a step whose revision is only known when it runs" };
  }
  const { base, suffix } = splitRevision(word);
  const upstream = /^@\{(u|upstream|push)\}$/i.test(suffix);
  if (base === "" || base === "@" || base === "HEAD") {
    if (!headChanged(state)) return { sources: [word] };
    const head = modelledBranch(state);
    if (upstream && head.name) return { sources: [head.name + suffix] };
    if (!suffix) return headEntry(state);
    return { unknown: "a step that names a revision relative to the moved HEAD" };
  }
  const moved = movedRefName(state, base);
  if (!moved) return { sources: [word] };
  if (!suffix) return state.refs.get(moved);
  // A branch's upstream is configuration, not the moved tip.
  if (upstream && moved.startsWith("refs/heads/")) return { sources: [word] };
  return { unknown: "a step that names a revision relative to '" + base + "', which the line moved" };
}
// Pre-line lookups, cached per repository: a line may name the same branch many times.
function verifiesBeforeLine(state, revision) {
  if (revision.startsWith("-")) return false;
  if (!state.verified) state.verified = new Map();
  if (!state.verified.has(revision)) {
    state.verified.set(revision, gitResult([...state.globalArgs, "rev-parse", "--verify", "--quiet", revision]).ok);
  }
  return state.verified.get(revision);
}
function localBranchExists(state, name) {
  return state.refs.has("refs/heads/" + name) || verifiesBeforeLine(state, "refs/heads/" + name);
}
function resolvesToCommit(state, word) {
  return !!movedRefName(state, splitRevision(word).base) || verifiesBeforeLine(state, word + "^{commit}");
}
// `git checkout <name>` / `git switch <name>` with no such local branch creates one from the single
// remote-tracking branch of that name: its ref, "" when there is none, null when several remotes have it.
function remoteBranchFor(state, name) {
  const found = [];
  for (const remote of configuredRemotes(state.globalArgs)) {
    const ref = "refs/remotes/" + remote + "/" + name;
    if (gitResult([...state.globalArgs, "rev-parse", "--verify", "--quiet", ref]).ok) found.push(ref);
  }
  return found.length === 1 ? found[0] : (found.length ? null : "");
}
// Options (name -> value, or true), positionals, and the words after `--` (null without one).
function splitGitArgs(args, valueOptions) {
  const options = new Map();
  const positionals = [];
  let dashDash = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { dashDash = args.slice(i + 1); break; }
    if (a.startsWith("-") && a.length > 1) {
      const eq = a.startsWith("--") ? a.indexOf("=") : -1;
      if (eq > 0) { options.set(a.slice(0, eq), a.slice(eq + 1)); continue; }
      if (valueOptions.has(a)) { options.set(a, i + 1 < args.length ? args[++i] : true); continue; }
      if (!a.startsWith("--") && a.length > 2 && valueOptions.has(a.slice(0, 2))) { options.set(a.slice(0, 2), a.slice(2)); continue; }
      options.set(a, true);
      continue;
    }
    positionals.push(a);
  }
  return { options, positionals, dashDash };
}
function stringOption(options, ...names) {
  for (const n of names) if (typeof options.get(n) === "string") return options.get(n);
  return null;
}
const BRANCH_LISTING_RE = /^--(list|all|remotes|verbose|show-current|contains|no-contains|merged|no-merged|points-at|sort|format|column|no-column|color|no-color|ignore-case|abbrev|no-abbrev|edit-description|unset-upstream|set-upstream-to|set-upstream|delete)(=|$)/;
const TAG_NON_CREATING = ["-d", "--delete", "-l", "--list", "-v", "--verify", "--contains", "--no-contains",
  "--merged", "--no-merged", "--points-at", "--sort", "--format", "--column"];
// The remote a fetch or pull in the line reads from, by name: the one it names, the current branch's
// remote when it names none (`origin` without one), or "*" for `--all`/`--multiple` and for a URL.
function noteFetchedRemote(state, repository) {
  if (!state.fetched) state.fetched = new Set();
  let name = repository;
  if (!name) {
    const branch = modelledBranch(state).name || "";
    const configured = branch ? gitResult([...state.globalArgs, "config", "--get", "branch." + branch + ".remote"]) : null;
    name = configured && configured.ok && configured.stdout.trim() ? configured.stdout.trim() : "origin";
  }
  state.fetched.add(name === "*" || configuredRemotes(state.globalArgs).includes(name) ? name : "*");
}
// A step's arguments without its message values (`-m`/`--message`/`-F`/`--file`, attached, bundled or
// abbreviated), which name text rather than a revision.
function refArguments(args, sub) {
  // `checkout -m`/`switch -m` is --merge, not a message: `git checkout -m $(echo leaky)` hid its
  // target as -m's value. Reported by review.
  if (sub === "checkout" || sub === "switch") return args.slice();
  const out = [];
  const messageLong = (name) => name.length >= 2 && ("message".startsWith(name) || "file".startsWith(name));
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { out.push(...args.slice(i)); break; }
    const long = /^--([^=]+)(=)?/.exec(a);
    if (long && messageLong(long[1])) { if (!long[2]) i++; continue; }
    if (/^-[^-]*[mF]$/.test(a)) { i++; continue; }
    if (/^-[^-]*[mF]./.test(a)) continue;
    out.push(a);
  }
  return out;
}
// Whether `args` hold a flag git reads as one of the letters in `shorts` (alone or in a cluster of
// single-letter flags, which a letter in `valueLetters` ends, its value being the rest) or as the long
// option `long` (with or without `=value`, or any prefix of it of at least `min` characters, which git
// accepts when it is unambiguous).
function hasFlag(args, shorts, long, min, valueLetters) {
  for (const a of args) {
    if (a === "--") break;
    if (a.startsWith("--")) {
      const name = a.slice(2).split("=")[0];
      if (long && name.length >= min && long.startsWith(name)) return true;
      continue;
    }
    if (shorts && /^-[A-Za-z]/.test(a)) {
      for (const ch of a.slice(1)) {
        if (shorts.includes(ch)) return true;
        if ((valueLetters || "").includes(ch)) break;
      }
    }
  }
  return false;
}
// A start point that is a remote-tracking branch, from which a new branch tracks by default.
function remoteTrackingStart(state, word) {
  if (!word || word.startsWith("-")) return false;
  const { base } = splitRevision(word);
  if (base.startsWith("refs/remotes/")) return true;
  return verifiesBeforeLine(state, "refs/remotes/" + base) || (base.startsWith("remotes/") && verifiesBeforeLine(state, "refs/" + base));
}
// `branch.autoSetupMerge` of `always` or `inherit` makes a new branch track a local start point too.
function autoSetupTracksAll(globalArgs) {
  let value = null;
  for (let i = 0; i < globalArgs.length; i++) {
    if (globalArgs[i] !== "-c") continue;
    const m = /^["']?branch\.autosetupmerge(?:=(.*?))?["']?$/i.exec(globalArgs[i + 1] || "");
    if (m) value = m[1] === undefined ? "true" : m[1];
  }
  if (value === null) {
    const configured = gitResult([...globalArgs, "config", "--get", "branch.autoSetupMerge"]);
    value = configured.ok ? configured.stdout.trim() : "";
  }
  return /^(always|inherit)$/i.test(value);
}
// A push with -u / --set-upstream (a cluster such as -fu too) sets the pushed branch's upstream.
function pushSetsUpstream(args) {
  return hasFlag(args, "u", "set-upstream", 5, "o");
}
function noteRefEffect(state, intent) {
  const sub = intent.subcommand;
  const args = intent.args;
  const why = "`git " + sub + "`";
  const step = (extra) => "`git " + sub + " " + extra + "`";
  const withCurrent = (revisions) => setCurrentEntry(state,
    unionEntries([headEntry(state), ...revisions.map((r) => revisionEntry(state, r))]));
  // An argument the shell expands is split into words here that the shell keeps together: in `git
  // branch x $(git commit-tree -m m $(git write-tree))` the substitution's own `-m` switched the model
  // to a branch move. Reported by review. Its words cannot be read before the line runs, so what any
  // later push in this repository selects is unknown.
  // A message value is not a ref argument: `git merge feat -m "$(cat <<'EOF' … EOF)"` was refused.
  // Found by review. A run-time message has its own check (runtimeCommitMessage).
  if (sub !== "config" && sub !== "remote" && refArguments(args, sub).some((a) => RUNTIME_EXPANSION_RE.test(a))) {
    state.allUnknown = why + " with an argument the shell expands";
    return;
  }
  // A step that can change a branch's upstream changes `@{u}` and the remote a bare push goes to, for
  // every later push in the line whatever its arguments (`git branch -u other/main && git push origin
  // @{u}:proof` selected a source the model read from the old upstream): it is recorded, not modelled,
  // and a later push denies as for any step whose effect cannot be followed. `--no-track` and a branch
  // made from a local start point do not count. Reported by review.
  const upstreamMoved = (label) => {
    state.allUnknown = "`git " + sub + "` (" + label + "), which can change a branch's upstream,";
  };
  const noTrack = hasFlag(args, "", "no-track", 5);
  const tracks = !noTrack && hasFlag(args, "t", "track", 3, "bBcC");
  if (tracks && (/^(checkout|switch|branch)$/.test(sub) || (sub === "worktree" && args[0] === "add"))) upstreamMoved("--track");
  if (sub === "branch") {
    if (hasFlag(args, "u", "set-upstream-to", 5)) upstreamMoved("-u");
    if (hasFlag(args, "", "unset-upstream", 3)) upstreamMoved("--unset-upstream");
    if (hasFlag(args, "mM", "move", 3) || hasFlag(args, "cC", "copy", 3)) upstreamMoved("a branch copy or rename");
  }
  if ((sub === "fetch" || sub === "pull") && hasFlag(args, "", "set-upstream", 5)) upstreamMoved("--set-upstream");
  switch (sub) {
    case "checkout": case "switch": {
      const { options: o, positionals: p, dashDash } = splitGitArgs(args,
        new Set(["-b", "-B", "-c", "-C", "--create", "--force-create", "--orphan", "--conflict", "--pathspec-from-file"]));
      const has = (...names) => names.some((n) => o.has(n));
      // Path forms copy content into the index and worktree (the commit tier models those); HEAD stays.
      if (sub === "checkout" && ((dashDash && dashDash.length) || p.length > 1
          || has("-p", "--patch", "--pathspec-from-file", "--ours", "--theirs"))) return;
      if (has("--orphan")) return loseHead(state, step("--orphan"));
      let create = sub === "checkout" ? stringOption(o, "-b", "-B")
        : stringOption(o, "-c", "-C", "--create", "--force-create");
      // `git checkout -t origin/topic` creates topic from origin/topic.
      if (create === null && p.length === 1 && has("-t", "--track")) create = p[0].replace(/^(refs\/remotes\/)?[^/]+\//, "");
      if (create !== null) {
        if (!noTrack && ((p.length && remoteTrackingStart(state, p[0])) || autoSetupTracksAll(state.globalArgs))) {
          upstreamMoved("a branch made from a remote-tracking branch");
        }
        state.refs.set("refs/heads/" + create, p.length ? revisionEntry(state, p[0]) : headEntry(state));
        state.branch = create;
        return;
      }
      if (has("--detach") || (sub === "switch" && has("-d"))) {
        state.detached = p.length ? revisionEntry(state, p[0]) : headEntry(state);
        state.branch = "";
        return;
      }
      if (!p.length) return;
      const target = p[0];
      if (target === "-" || target.startsWith("@{-")) return loseHead(state, step(target));
      if (localBranchExists(state, target)) { state.branch = target; return; }
      if (resolvesToCommit(state, target)) {
        if (sub === "switch") return; // refused without --detach
        state.detached = revisionEntry(state, target);
        state.branch = "";
        return;
      }
      const remote = remoteBranchFor(state, target);
      if (remote === null) return loseHead(state, step(target));
      if (remote) {
        // A branch guessed from a remote one tracks it.
        if (!noTrack) upstreamMoved("a branch guessed from a remote branch");
        state.refs.set("refs/heads/" + target, { sources: [remote] });
        state.branch = target;
      }
      return; // otherwise a path (checkout restores it) or nothing git would switch to
    }
    case "merge": {
      const { options: o, positionals: p } = splitGitArgs(args, new Set(["-m", "-F", "-s", "-X", "--strategy",
        "--strategy-option", "--file", "--message", "--into-name", "--cleanup"]));
      // --squash and --no-commit leave HEAD where it is; the commit tier refuses what they stage.
      if (o.has("--abort") || o.has("--quit") || o.has("--squash") || o.has("--no-commit")) return;
      return withCurrent(o.has("--continue") ? ["MERGE_HEAD"] : (p.length ? p : ["@{upstream}"]));
    }
    case "rebase": {
      const { options: o, positionals: p } = splitGitArgs(args, new Set(["--onto", "-s", "--strategy", "-X",
        "--strategy-option", "-x", "--exec", "--empty"]));
      if (o.has("--show-current-patch")) return;
      if (["--abort", "--quit", "--continue", "--skip", "--edit-todo"].some((n) => o.has(n))) {
        return loseHead(state, why + " resuming or abandoning a rebase already in progress");
      }
      if (o.has("-x") || o.has("--exec")) return loseHead(state, step("--exec"));
      const root = o.has("--root");
      const upstream = root ? null : (p[0] || "@{upstream}");
      const branchName = root ? p[0] : p[1];
      if (branchName) {
        if (!localBranchExists(state, branchName)) return loseHead(state, step("… " + branchName));
        state.branch = branchName;
      }
      const onto = stringOption(o, "--onto");
      return withCurrent([upstream, onto].filter(Boolean));
    }
    case "cherry-pick": case "revert": {
      const { options: o, positionals: p } = splitGitArgs(args, new Set(["-m", "--mainline", "-X", "--strategy",
        "--strategy-option", "--cleanup"]));
      if (o.has("--abort") || o.has("--quit") || o.has("-n") || o.has("--no-commit")) return;
      if (o.has("--continue") || o.has("--skip") || o.has("--stdin")) {
        return loseHead(state, why + " resuming a sequence already in progress");
      }
      const revisions = [];
      for (const r of p) {
        if (r.startsWith("^")) continue;
        const range = /^(.*?)(\.\.\.?)(.*)$/.exec(r);
        if (!range) { revisions.push(r); continue; }
        if (range[2] === "..." && range[1]) revisions.push(range[1]);
        revisions.push(range[3] || "HEAD");
      }
      return withCurrent(revisions);
    }
    case "reset": {
      const { options: o, positionals: p, dashDash } = splitGitArgs(args, new Set(["--pathspec-from-file"]));
      if ((dashDash && dashDash.length) || p.length !== 1 || o.has("-p") || o.has("--patch")
          || o.has("--pathspec-from-file") || !resolvesToCommit(state, p[0])) return; // paths: HEAD stays
      const target = revisionEntry(state, p[0]);
      const discards = o.has("--hard") || o.has("--keep") || o.has("--merge");
      return setCurrentEntry(state, discards ? target : unionEntries([headEntry(state), target]));
    }
    case "am": return loseHead(state, why);
    case "pull": {
      const { options: o, positionals: p } = splitGitArgs(args, new Set(["-s", "--strategy", "-X",
        "--strategy-option", "--depth", "--deepen", "--shallow-since", "--shallow-exclude", "--upload-pack", "-o",
        "--server-option", "--negotiation-tip", "-j", "--jobs"]));
      noteFetchedRemote(state, o.has("--all") ? "*" : p[0]);
      if (o.has("--squash") || o.has("--no-commit")) return;
      if (!p.length) return withCurrent(["@{upstream}"]);
      const [repository, ...refspecs] = p;
      if (!configuredRemotes(state.globalArgs).includes(repository)) return loseHead(state, why + " from '" + repository + "'");
      if (!refspecs.length) return withCurrent(["@{upstream}"]);
      const revisions = [];
      for (const spec of refspecs) {
        const s = spec.replace(/^\+/, "");
        if (s.includes(":") || s.includes("*")) return loseHead(state, step(repository + " " + spec));
        revisions.push("refs/remotes/" + repository + "/" + s.replace(/^refs\/heads\//, ""));
      }
      return withCurrent(revisions);
    }
    case "branch": {
      let mode = "create";
      const p = [];
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--") { p.push(...args.slice(i + 1)); break; }
        if (BRANCH_LISTING_RE.test(a) || a === "-u") return;
        if (a === "--move") { mode = "move"; continue; }
        if (a === "--copy") { mode = "copy"; continue; }
        if (a.startsWith("--")) continue; // --force, --track, --no-track, --quiet, --create-reflog
        if (/^-[A-Za-z]+$/.test(a)) {
          if (/[dDlarvi]/.test(a.slice(1))) return; // delete or list
          if (/[mM]/.test(a)) mode = "move";
          else if (/[cC]/.test(a)) mode = "copy";
          continue;
        }
        p.push(a);
      }
      if (mode === "create") {
        if (p.length > 1 && !noTrack && (remoteTrackingStart(state, p[1]) || autoSetupTracksAll(state.globalArgs))) {
          upstreamMoved("a branch made from a remote-tracking branch");
        }
        if (p.length) state.refs.set("refs/heads/" + p[0], p.length > 1 ? revisionEntry(state, p[1]) : headEntry(state));
        return;
      }
      const head = modelledBranch(state);
      const from = p.length > 1 ? p[0] : (head.name || null);
      const to = p.length > 1 ? p[1] : p[0];
      if (!to) return;
      if (!from) { state.refs.set("refs/heads/" + to, { unknown: why + " of an unknown current branch" }); return; }
      state.refs.set("refs/heads/" + to, refEntry(state, "refs/heads/" + from));
      if (mode === "move") {
        state.refs.set("refs/heads/" + from, { sources: [] });
        if (head.name === from) state.branch = to;
      }
      return;
    }
    case "tag": {
      const { options: o, positionals: p } = splitGitArgs(args, new Set(["-m", "-F", "-u", "--local-user",
        "--message", "--file", "--trailer", "--cleanup"]));
      if (TAG_NON_CREATING.some((n) => o.has(n)) || [...o.keys()].some((k) => /^-n\d*$/.test(k)) || !p.length) return;
      // An annotated or signed tag made in the line is a new tag object with a message the model never
      // sees (`git tag -a v -m "$(cat msg.txt)" && git push origin v`), not just the commit it points to.
      // Reported by review. A later push of it is refused as unmodelled.
      // Git takes any unambiguous prefix of a long option (`--mess=`, `--fil=`), and only the full
      // names were matched. Reported by review. Any prefix of a tag-object option counts, and since an
      // abbreviation spelled with a space (`--mess "$(…)" v9`) also moves which word is the tag name,
      // every later push in this repository is refused rather than the one name.
      const TAG_OBJECT_LONG = ["annotate", "sign", "local-user", "message", "file"];
      const longKeys = [...o.keys()].filter((k) => { const m = /^--([^=]+)/.exec(k); return !!m && TAG_OBJECT_LONG.some((n) => n.startsWith(m[1])); });
      // An abbreviation without `=` leaves its value as a positional, so the tag's name is unknown;
      // a full name (`-m release`, `--message=…`) does not, and marks only that tag, so `git tag -a v1
      // -m release && git push origin main` stays modelled. Found by review.
      const FULL = new Set(["--annotate", "--sign", "--local-user", "--message", "--file"]);
      if (longKeys.some((k) => !FULL.has(k) && o.get(k) === true)) {
        state.allUnknown = step("-a " + (p[0] || "")) + ", which makes a tag object with its own message,";
        return;
      }
      if (longKeys.length || ["-a", "-s", "-u", "-m", "-F"].some((n) => o.has(n)) || [...o.keys()].some((k) => /^-[^-]*[asumF]/.test(k))) {
        state.refs.set("refs/tags/" + p[0], { unknown: step("-a " + p[0]) + ", which makes a tag object with its own message," });
        return;
      }
      state.refs.set("refs/tags/" + p[0], p.length > 1 ? revisionEntry(state, p[1]) : headEntry(state));
      return;
    }
    case "update-ref": {
      const { options: o, positionals: p } = splitGitArgs(args, new Set(["-m"]));
      if (o.has("--stdin")) { state.allUnknown = step("--stdin"); return; }
      if (o.has("-d") || p.length < 2) return;
      const target = revisionEntry(state, p[1]);
      if (p[0] === "HEAD") {
        if (o.has("--no-deref")) { state.branch = ""; state.detached = target; } else setCurrentEntry(state, target);
        return;
      }
      if (!p[0].startsWith("refs/")) { state.allUnknown = step(p[0] + " …"); return; }
      state.refs.set(p[0], target);
      return;
    }
    case "symbolic-ref": {
      const { options: o, positionals: p } = splitGitArgs(args, new Set(["-m"]));
      if ((o.has("-d") || o.has("--delete")) && p[0] === "HEAD") return loseHead(state, step("--delete HEAD"));
      if (p.length !== 2 || p[0] !== "HEAD") return;
      if (p[1].startsWith("refs/heads/")) state.branch = p[1].slice("refs/heads/".length);
      else loseHead(state, step("HEAD " + p[1]));
      return;
    }
    case "worktree": {
      if (args[0] !== "add") return;
      const { options: o, positionals: p } = splitGitArgs(args.slice(1), new Set(["-b", "-B", "--reason", "--orphan"]));
      if (o.has("--orphan") || o.has("--detach") || o.has("-d")) return;
      const created = stringOption(o, "-b", "-B");
      if (created !== null) {
        if (!noTrack && ((p.length > 1 && remoteTrackingStart(state, p[1])) || autoSetupTracksAll(state.globalArgs))) {
          upstreamMoved("a branch made from a remote-tracking branch");
        }
        state.refs.set("refs/heads/" + created, p.length > 1 ? revisionEntry(state, p[1]) : headEntry(state));
      } else if (p.length === 1) {
        // With no branch named, git creates one named after the directory, at HEAD, or guesses a remote
        // branch of that name and tracks it.
        const name = path.basename(p[0]);
        if (!localBranchExists(state, name)) {
          if (!noTrack && remoteBranchFor(state, name) !== "") upstreamMoved("a branch guessed from a remote branch");
          state.refs.set("refs/heads/" + name, headEntry(state));
        }
      } else if (p.length > 1 && !noTrack && !localBranchExists(state, p[1]) && remoteBranchFor(state, p[1]) !== "") {
        upstreamMoved("a branch guessed from a remote branch");
      }
      return;
    }
    case "fetch": {
      const { options: o, positionals: p } = splitGitArgs(args, new Set(["--depth", "--deepen", "--shallow-since",
        "--shallow-exclude", "-j", "--jobs", "--upload-pack", "-o", "--server-option", "--negotiation-tip", "--refmap"]));
      noteFetchedRemote(state, o.has("--all") || o.has("--multiple") ? "*" : p[0]);
      if (o.has("--all") || o.has("--multiple") || p.length < 2) return;
      const [repository, ...refspecs] = p;
      const named = configuredRemotes(state.globalArgs).includes(repository);
      for (const spec of refspecs) {
        const s = spec.replace(/^\+/, "");
        const colon = s.indexOf(":");
        if (colon < 0) continue;
        const src = s.slice(0, colon), dst = s.slice(colon + 1);
        if (!dst) continue;
        if (s.includes("*")) { state.allUnknown = step(repository + " " + spec); continue; }
        if (named && dst.startsWith("refs/remotes/" + repository + "/")) continue;
        const full = dst.startsWith("refs/") ? dst : (src.startsWith("refs/tags/") ? "refs/tags/" : "refs/heads/") + dst;
        state.refs.set(full, named && !full.startsWith("refs/remotes/")
          ? { sources: ["refs/remotes/" + repository + "/" + src.replace(/^refs\/heads\//, "")] }
          : { unknown: step(repository + " " + spec) });
      }
      return;
    }
    // `git stash branch <b>` checks out a new branch; `git bisect` detaches HEAD at commits it picks.
    case "stash": if (args[0] === "branch") loseHead(state, step("branch")); return;
    case "bisect": return loseHead(state, why);
    // What a bare push selects and where it goes is configuration: `git config remote.origin.push
    // 'refs/heads/*:refs/heads/*' && git push` publishes every branch while the model read the
    // current one, and a new remote URL makes the tracking refs a record of some other host.
    case "config": {
      const { options: o, positionals, dashDash } = splitGitArgs(args, new Set(["-f", "--file", "--blob", "--type",
        "--default", "--comment", "--value"]));
      // The key and value after `--` are operands too (`git config -- url.x.insteadOf y`). Reported by review.
      const p = positionals.concat(dashDash || []);
      // Getters first: `--get branch.main.remote origin` (a value pattern after the key), `get` and `list`
      // read and write nothing, and were read as writes by their second positional. Reported by review.
      if (["--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool", "-l", "--list"]
        .some((n) => o.has(n)) || /^(get|list)$/.test(p[0] || "")) return;
      // git takes any unambiguous prefix of a long option: `--unset-a` is `--unset-all` and `--fil` is
      // `--file`, which the exact names here read as no write, or as a value left among the operands.
      // An abbreviation of an option this case reads is not followed. Reported by review.
      const CONFIG_LONG = ["--unset", "--unset-all", "--add", "--replace-all", "--rename-section", "--remove-section",
        "--edit", "--file", "--blob", "--type", "--default", "--comment", "--value"];
      if ([...o.keys()].some((n) => n.length > 2 && n.startsWith("--") && !CONFIG_LONG.includes(n) && CONFIG_LONG.some((l) => l.startsWith(n)))) {
        state.allUnknown = "`git config` with an abbreviated option";
        return;
      }
      const subcommand = /^(set|unset|rename-section|remove-section|edit)$/.test(p[0] || "") ? p.shift() : "";
      const writes = subcommand || p.length >= 2 || ["--unset", "--unset-all", "--add", "--replace-all",
        "--rename-section", "--remove-section", "-e", "--edit"].some((n) => o.has(n));
      if (!writes) return;
      // Any key `-c` would be refused for (ROUTING_CONFIG_KEY_RE: where a push goes, which remote and
      // upstream it reads, a transport program, `url.*.insteadOf`), `push.followTags` (which tags a push
      // adds) and an include (which can carry any of them); a section renamed or removed where either
      // name is a section that holds them (a rename INTO `url.*` or `remote.*` activates it, and so does
      // one into `include` or `includeIf.*`, whose `path` pulls in a file that holds any of them); a key
      // only the shell knows, or no key at all (--edit). A key like `user.name` changes none of it.
      const section = /section$/.test(subcommand) || o.has("--rename-section") || o.has("--remove-section");
      const names = p.slice(0, section ? 2 : 1).map(stripQuotes);
      const routes = section
        ? names.some((n) => /^(remote|branch|url|push|core|include|includeif)(\.|$)/i.test(n))
        : names.some((n) => ROUTING_CONFIG_KEY_RE.test(n) || /^push\.followtags$/i.test(n) || /^include(if\.[\s\S]+)?\.path$/i.test(n));
      if (p.length === 0 || names.some((n) => RUNTIME_EXPANSION_RE.test(n)) || routes) {
        state.allUnknown = "`git config " + (names[0] || subcommand || "…") + "`";
      }
      return;
    }
    case "remote": {
      // A removed remote can be added again under its name, elsewhere: the read of the old one (and its
      // tracking refs) says nothing of what the new one holds. Reported by review.
      // git takes `-v`/`--verbose` before the subcommand (`git remote -v rm origin`): the first word that
      // is not an option names it, as gitPrintsConfiguredValue reads it. Reported by review.
      const action = args.find((a) => !a.startsWith("-")) || "";
      if (/^(set-url|rename|set-branches|set-head|remove|rm)$/.test(action)) state.allUnknown = step(action);
      return;
    }
    default: return;
  }
}
// Whether every step in the line runs only after the one before it succeeded, so a ref-moving step
// that fails stops every later push: plain `git …` commands joined by `&&` and nothing else. A
// checkout that fails (a dirty tracked file) leaves HEAD where it was, and `git checkout clean; git
// push origin HEAD:…` pushed the original branch, and its credential, while the model scanned
// `clean`. Reported by review. Modelling which steps a later one depends on, construct by construct,
// kept missing shell grammar (`||` that skips a step, `!`, `if`/`{`/`time` before a `!`, a function
// body that never runs, a newline after `||`, `coproc`), so the certain shape is listed instead and
// every other line is uncertain. Found while checking the fix. A `cd`/`pushd` step may stand in the
// line too: one that fails stops it the same way. A line continuation is not plain.
function plainAndChain(command) {
  if (/\\\r?\n/.test(command)) return false;
  return shellCommandSegmentsTagged(shellLineText(command)).every(({ text, separator }, i) =>
    (i === 0 ? !separator : separator === "&&") && /^(?:git|cd|pushd)(?=\s|$)/.test(text));
}
// Whether a simple command that is not git itself changes the environment a later git step runs in:
// an assignment, export, unset or declaration of git's variables, HOME, XDG_CONFIG_HOME or PATH, or a
// `source`/`.` of a file that can set any of them. Only `cd` was carried from one segment to the
// next, so `export GIT_INDEX_FILE=/tmp/x && git commit` was inspected against the normal index, and
// `export PATH=…` can swap the git that runs. Reported by review. A git command's own text (a commit
// message naming `HOME=`) is not read; its prefix assignments are judged where it is unwrapped.
const GIT_ENV_NAME = "(?:GIT_[A-Za-z_]*|HOME|XDG_CONFIG_HOME|PATH|[Hh][Tt][Tt][Pp][Ss]?_[Pp][Rr][Oo][Xx][Yy]|[Aa][Ll][Ll]_[Pp][Rr][Oo][Xx][Yy]|[Nn][Oo]_[Pp][Rr][Oo][Xx][Yy])";
const GIT_ENV_CHANGE_RE = new RegExp("(?:^|[\\s;&|(])(?:" + GIT_ENV_NAME + "=|(?:export|unset|readonly|declare|typeset|local)\\s+(?:-\\S+\\s+)*" + GIT_ENV_NAME + "(?:[=\\s]|$))");
// The text as the shell reads its words, for the checks below: quotes and escapes removed, so
// `.g''it/refs`, `g''it`, `G\IT` and `export G''IT_DIR=…` read as what they run. Their raw spellings got
// past the regexes. Reported by review. Matching is case-insensitive where a file system or git is.
function shellWordsText(text) { return text.replace(/[\\'"]/g, ""); }
function changesGitEnvironment(text) {
  const norm = shellWordsText(text);
  const words = norm.trim().split(/\s+/).filter(Boolean);
  let k = 0;
  while (k < words.length && (PUSH_LINE_KEYWORDS.has(words[k]) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[k]))) k++;
  if (k < words.length && commandBase(words[k]) === "git") return false;
  if (k < words.length && /^(?:source|\.)$/.test(words[k])) return true;
  return GIT_ENV_CHANGE_RE.test(norm);
}
// The first command before the line's last git push that is neither git nor known to leave the
// repository alone, or "". The push is resolved from the refs as they are before the line runs, so
// `./release.sh && git push origin main` published a commit the script made, unscanned. Reported by
// review. A no-op command whose arguments run a substitution counts as unknown too.
const PUSH_NEUTRAL_COMMANDS = new Set(["git", "cd", "pushd", "popd", "echo", "printf", "true", "false", ":",
  // No `rg`: `rg --pre <program>` runs a program on every file it searches. Found by review.
  "test", "[", "[[", "ls", "pwd", "sleep", "cat", "grep", "egrep", "fgrep", "wc", "head", "tail",
  "which", "date", "export", "set", "unset"]);
const PUSH_LINE_KEYWORDS = new Set(["if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "time"]);
// A path as the file system resolves it, through the deepest part that exists (macOS's /tmp is
// /private/tmp, and git reports the resolved directory).
function resolvedPathish(p) {
  let head = p, tail = "";
  while (head && head !== path.dirname(head) && !fs.existsSync(head)) { tail = path.join(path.basename(head), tail); head = path.dirname(head); }
  try { return path.join(fs.realpathSync(head), tail); } catch (e) { return p; }
}
// The programs the configuration runs during an ordinary git step: a content filter, a non-builtin
// fsmonitor, a signing program, a merge driver, an external diff or textconv program. One can behave
// harmlessly when the hook replays the step in its private index and then rewrite a ref or
// `.git/config` during the real run, so a push after such a step resolves against stale state, and a
// merge driver writes merge content the model never sees. Reported by review. Each is counted only
// for the steps git runs it in (programStep). Git LFS's and git-crypt's standard filter commands, the
// built-in fsmonitor (a boolean) and the usual signers (gpg, ssh-keygen, 1Password, gitsign) are
// known and not counted, by their exact command: a bare name, or the program in a standard install
// directory, and nothing else. A machine set up to sign every commit would otherwise have every
// `git commit && git push` refused. A program matched by its file name alone from any directory, or
// an fsmonitor hook in `.git/hooks`, can be a script the line's earlier steps wrote. Cached per
// repository selection.
const KNOWN_FILTER_COMMANDS = new Set(["git-lfs filter-process", "git-lfs clean -- %f", "git-lfs smudge -- %f",
  "git-lfs smudge --skip -- %f", "git-lfs filter-process --skip"]);
const KNOWN_PROGRAM_DIRS = new Set(["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/usr/local/MacGPG2/bin",
  "/Applications/1Password.app/Contents/MacOS"]);
// Where credential helpers and the tools that serve as one are installed, for transport checks only:
// some are user-writable (Linuxbrew, dotnet tools), which a signer or filter must not inherit.
const HELPER_PROGRAM_DIRS = new Set([...KNOWN_PROGRAM_DIRS, "/home/linuxbrew/.linuxbrew/bin", "/usr/lib/git-core",
  "/usr/libexec/git-core", "/Library/Developer/CommandLineTools/usr/libexec/git-core",
  "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core", "/usr/local/share/gcm-core",
  "/usr/share/doc/git/contrib/credential/libsecret", path.join(os.homedir(), ".dotnet", "tools")]);
const KNOWN_SIGNERS = new Set(["gpg", "gpg2", "gpgsm", "ssh-keygen", "op-ssh-sign", "gitsign"]);
function knownProgram(value, names, rests, dirs) {
  const m = /^("?)([^"\s]+)\1(.*)$/.exec(value);
  if (!m || !rests.includes(m[3])) return false;
  const base = path.posix.basename(m[2]);
  return names.has(base) && (m[2] === base || (dirs || KNOWN_PROGRAM_DIRS).has(path.posix.dirname(m[2])));
}
// The kind of program a configuration setting runs (see programStep), or "" when it runs none or a
// known one. A value the hook cannot see (`--config-env`) is null.
function configuredProgramKind(name, value) {
  const key = name.toLowerCase();
  if (value === "") return "";
  if (key === "core.fsmonitor") return value !== null && /^(true|false|yes|no|on|off|1|0)$/i.test(value) ? "" : "index";
  if (key.startsWith("gpg.")) return value !== null && knownProgram(value, KNOWN_SIGNERS, [""]) ? "" : "sign";
  if (key.startsWith("merge.")) return "merge";
  if (key.startsWith("filter.") || key.endsWith(".textconv")) {
    if (value !== null && (KNOWN_FILTER_COMMANDS.has(value)
        || knownProgram(value, new Set(["git-crypt"]), [" clean", " smudge", " diff"]))) return "";
    return key.startsWith("filter.") ? "index" : "textconv";
  }
  return "extdiff";
}
// A program setting's key for a reason: a key without a subsection as it is, gpg's own format names, and
// no other subsection. The key can come from the repository's configuration or from a `-c` in one of its
// aliases, which nothing else shows, so a driver named after a token (`filter.<token>.clean`) printed the
// token whole, and so did one with a line break or U+2028 in its name, which `.` does not match. Reported
// by review. A key that does not parse is not shown at all.
function programSettingKey(name) {
  if (/^[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*$/i.test(name)) return name.toLowerCase();
  const scoped = /^([a-z][a-z0-9-]*)\.([\s\S]+)\.([a-z][a-z0-9-]*)$/i.exec(name);
  if (!scoped) return "a program setting";
  const section = scoped[1].toLowerCase();
  if (section === "gpg" && /^(openpgp|x509|ssh)$/i.test(scoped[2])) return name.toLowerCase();
  const placeholder = section === "gpg" ? "<format>" : section === "includeif" ? "<condition>"
    : /^(filter|merge|diff)$/.test(section) ? "<driver>" : "<name>";
  return section + "." + placeholder + "." + scoped[3].toLowerCase();
}
const statePrograms = new Map();
function configuredStatePrograms(globalArgs) {
  const key = globalArgs.join("\0");
  if (statePrograms.has(key)) return statePrograms.get(key);
  const found = [];
  const listed = gitResult([...globalArgs, "config", "-z", "--get-regexp",
    "^(filter\\..+\\.(clean|smudge|process)|core\\.fsmonitor|gpg\\.program|gpg\\..+\\.program"
    + "|merge\\..+\\.driver|diff\\.external|diff\\..+\\.(command|textconv))$"]);
  if (listed.ok) {
    for (const record of listed.stdout.split("\0").filter(Boolean)) {
      const nl = record.indexOf("\n");
      const name = nl < 0 ? record : record.slice(0, nl), value = nl < 0 ? "" : record.slice(nl + 1).trim();
      const kind = configuredProgramKind(name, value);
      if (kind) found.push({ name: programSettingKey(name), kind });
    }
  } else if (!isExpectedGitAbsence(listed)) {
    found.push({ name: "configuration that could not be read", kind: "any" });
  }
  statePrograms.set(key, found);
  return found;
}
// Whether a git step runs a configured program of this kind (see configuredStatePrograms), as git
// runs them: a filter or fsmonitor for any step that reads the index or work tree (every step but
// these index-free ones); a signer for a step that makes or verifies a signed commit or tag; a merge
// driver for a step that merges content; an external diff for `git diff`, or another diff step with
// --ext-diff; a textconv for a step that shows a patch.
const INDEX_FREE_STEPS = /^(push|fetch|remote|branch|tag|log|show|shortlog|whatchanged|rev-parse|rev-list|for-each-ref|show-ref|symbolic-ref|ls-remote|ls-tree|config|version|help|var|name-rev|merge-base|reflog|count-objects|verify-commit|verify-tag|bundle|format-patch|cherry|diff-tree|update-ref|commit-tree|mktag|mktree)$/;
function programStep(kind, intent) {
  const step = intent.subcommand, args = intent.args;
  const has = (re) => args.some((a) => re.test(a));
  // A letter of a short option cluster, before the first letter that takes a value (`-am"msg"`).
  const short = (letter, valued) => args.some((a) => /^-[a-zA-Z]/.test(a)
    && a.slice(1).split(new RegExp("[" + valued + "]"))[0].includes(letter));
  if (kind === "any") return true;
  if (kind === "index") return !INDEX_FREE_STEPS.test(step);
  // A signer runs only when the step signs (willSign): with signing off, `git commit -m x && git push`
  // was refused for an unknown gpg.program that never ran. Verifying runs it regardless. Reported by
  // review.
  if (kind === "sign") {
    if (/^(verify-commit|verify-tag)$/.test(step) || (/^(log|show|whatchanged)$/.test(step) && has(/^--show-sig/))) return true;
    return /^(commit|merge|pull|cherry-pick|revert|rebase|am|commit-tree|tag)$/.test(step) && willSign(intent);
  }
  if (kind === "merge") {
    return /^(merge|pull|cherry-pick|revert|rebase|am|merge-tree|replay)$/.test(step)
      || (step === "stash" && /^(pop|apply|branch)$/.test(args[0] || ""))
      || (/^(checkout|switch|restore)$/.test(step) && (has(/^--(merge|conflict)/) || short("m", "bBcCs")))
      || (step === "apply" && has(/^(-3|--3)/));
  }
  if (kind === "extdiff") {
    return (step === "diff" && !has(/^--no-ext/)) || (/^(log|show|whatchanged|stash)$/.test(step) && has(/^--ext-/));
  }
  if (/^(blame|annotate|range-diff)$/.test(step) || (step === "diff" && !has(/^--no-textc/))) return true;
  if (step === "show") return !has(/^(--stat|--shortstat|--numstat|--name-only|--name-status|--no-patch|-s|--summary|--dirstat.*|--raw)$/) || has(/^(-p|--patch)$/);
  if (/^(log|whatchanged)$/.test(step)) return has(/^(--patch|-U.*|--unified.*)$/) || short("p", "nSGL") || short("u", "nSGL");
  if (/^(grep|cat-file)$/.test(step)) return has(/^--textc/);
  if (step === "stash") return args[0] === "show" && (has(/^--patch$/) || short("p", "U"));
  return /^(status|commit)$/.test(step) && (has(/^--verb/) || short("v", "mFCctSu"));
}
// Whether a commit-making step or a tag signs: an explicit -S/--gpg-sign (or -s/-u for a tag), or the
// configuration that turns signing on, unless --no-gpg-sign/--no-sign (any prefix git accepts) turns
// it off. An unknown signer that nothing signs with runs nothing.
function willSign(intent) {
  const args = intent.args;
  const prefix = (a, full, min) => {
    const name = a.split("=")[0];
    return name.startsWith("--") && name.length >= min && full.startsWith(name);
  };
  // A short cluster's letters before the first one that takes a value (`-asm`, not `-msuper`).
  const short = (a, letters, valued) => /^-[a-zA-Z]/.test(a)
    && [...a.slice(1).split(new RegExp("[" + valued + "]"))[0]].some((c) => letters.includes(c));
  const on = (key) => {
    const r = gitResult([...intent.globalArgs, "config", "--type=bool", "--get", key]);
    return r.ok && r.stdout.trim() === "true";
  };
  // The last of a signing option and its negation wins, as git reads them.
  let explicit = null;
  if (intent.subcommand === "tag") {
    // Listing, deleting or verifying makes no tag.
    if (args.some((a) => short(a, "ldv", "mFu") || prefix(a, "--list", 3) || prefix(a, "--delete", 3)
        || prefix(a, "--verify", 4))) return false;
    for (const a of args) {
      if (prefix(a, "--no-sign", 6)) explicit = false;
      else if (short(a, "su", "mF") || prefix(a, "--sign", 4) || prefix(a, "--local-user", 4)) explicit = true;
    }
    if (explicit !== null) return explicit;
    if (on("tag.gpgSign")) return true;
    return on("tag.forceSignAnnotated") && args.some((a) => short(a, "amF", "") || prefix(a, "--annotate", 4)
      || prefix(a, "--message", 4) || prefix(a, "--file", 4));
  }
  for (const a of args) {
    if (a === "--") break;
    if (prefix(a, "--no-gpg-sign", 6)) explicit = false;
    else if (short(a, "S", "mFCct") || prefix(a, "--gpg-sign", 4)) explicit = true;
  }
  if (explicit !== null) return explicit;
  return on("commit.gpgSign") || (intent.subcommand === "rebase" && on("rebase.gpgSign"));
}
// The commit hooks git would run for a commit in this repository (see checkPushedSources), by the
// hooks directory git resolves, core.hooksPath included. `--no-verify` skips pre-commit and
// commit-msg only. A directory git cannot name is treated as holding all of them.
function installedCommitHooks(globalArgs, noVerify, extra) {
  const names = (noVerify ? ["prepare-commit-msg", "post-commit"] : ["pre-commit", "prepare-commit-msg", "commit-msg", "post-commit"])
    .concat(extra || []);
  // gitPathAbsolute falls back where `--path-format=absolute` is not understood (git before 2.31, which
  // echoes it), and the hooks were then never found. Reported by review.
  const dir = gitPathAbsolute(globalArgs, "hooks");
  if (!dir) return names;
  return names.filter((n) => {
    try {
      const st = fs.statSync(path.join(dir, n));
      return st.isFile() && (st.mode & 0o111) !== 0;
    } catch (e) { return false; }
  });
}
// Whether a segment before the push writes beneath the push's git directory, which a bare repository
// or a custom `--git-dir` does not name `.git`: `printf <sha> > /tmp/repo/refs/heads/main && git
// --git-dir=/tmp/repo push origin main` moved the pushed ref unseen. Reported by review. Relative
// targets are resolved through the literal `cd`s before them; after one the shell expands, a relative
// write counts.
// The git configuration files a push reads, resolved: the user, XDG and system defaults (present or
// not, since a write can create one) and every file the effective configuration names, includes
// included. Rewriting one before the push (`printf '…pushInsteadOf…' > ~/.gitconfig && git push`)
// rerouted it while the model read the old configuration. Reported by review.
function gitConfigFiles(globalArgs) {
  const files = new Set();
  const home = os.homedir();
  const xdg = process.env.XDG_CONFIG_HOME || path.join(home, ".config");
  for (const f of [path.join(home, ".gitconfig"), path.join(xdg, "git", "config"), "/etc/gitconfig",
    "/usr/local/etc/gitconfig", "/opt/homebrew/etc/gitconfig", process.env.GIT_CONFIG_GLOBAL, process.env.GIT_CONFIG_SYSTEM]) {
    if (f) files.add(resolvedPathish(path.resolve(f)));
  }
  const listed = gitResult([...globalArgs, "config", "--list", "--show-origin", "-z"]);
  if (listed.ok) {
    for (const record of listed.stdout.split("\0")) {
      const origin = /^file:(.+)$/.exec(record);
      if (origin) files.add(resolvedPathish(path.resolve(origin[1])));
    }
  }
  // An included file with no entries yet is not listed above, and is the one a write would fill:
  // each include path is resolved as git resolves it, against the file that names it.
  const includes = gitResult([...globalArgs, "config", "--show-origin", "-z", "--get-regexp", "^include(if\\..*)?\\.path$"]);
  if (includes.ok) {
    const fields = includes.stdout.split("\0");
    for (let k = 0; k + 1 < fields.length; k += 2) {
      const origin = /^file:(.+)$/.exec(fields[k]);
      const value = fields[k + 1].slice(fields[k + 1].indexOf("\n") + 1).replace(/^~(?=\/|$)/, home);
      if (origin && value) files.add(resolvedPathish(path.resolve(path.dirname(path.resolve(origin[1])), value)));
    }
  }
  return files;
}
function writesUnderGitDir(segments, last, gitDir, configFiles) {
  configFiles = configFiles || new Set();
  if (!gitDir && !configFiles.size) return "";
  let cwd = process.cwd(), cwdKnown = true;
  for (let i = 0; i < last; i++) {
    const norm = shellWordsText(segments[i].text);
    const cd = /^\s*(?:cd|pushd)(?:\s+(\S+))?\s*$/i.exec(norm);
    if (cd) {
      if (!cd[1] || RUNTIME_EXPANSION_RE.test(cd[1]) || cd[1] === "-") cwdKnown = false;
      else cwd = path.resolve(cwd, cd[1].replace(/^~(?=\/|$)/, os.homedir()));
      continue;
    }
    const targets = [];
    for (const m of norm.matchAll(/(?:^|[^<0-9&])(?:[0-9]*|&)>>?\|?\s*([^\s;&|<>]+)/g)) targets.push(m[1]);
    for (const m of norm.matchAll(/\btee\s+((?:-\S+\s+)*)([^\s;&|<>]+)/g)) targets.push(m[2]);
    for (const t of targets) {
      // A target the shell expands (`> "$D/refs/heads/main"` after `D=.git`, a glob such as
      // `.gi*/refs/…`) cannot be resolved before the line runs. Reported by review.
      if (/[$`*?[]/.test(t)) return segments[i].text;
      if (!path.isAbsolute(t) && !cwdKnown) return segments[i].text;
      const full = resolvedPathish(path.resolve(cwd, t.replace(/^~(?=\/|$)/, os.homedir())));
      // In any letter case: macOS and Windows file systems ignore it, so `> ~/.GitConfig` wrote
      // ~/.gitconfig. Found by review. On a case-sensitive one this only adds an ask-worthy refusal.
      const fold = full.toLowerCase(), dir = (gitDir || "").toLowerCase();
      if (dir && (fold === dir || fold.startsWith(dir + path.sep))) return segments[i].text;
      if ([...configFiles].some((f) => f.toLowerCase() === fold)) return segments[i].text;
    }
  }
  return "";
}
function commandBeforePush(command, gitDir, configFiles) {
  const segments = shellCommandSegmentsTagged(shellLineText(stripHeredocBodies(command)));
  // The last segment that runs git in any spelling, since the push may be an alias (`git pub` with
  // `pub=push`, or a shell alias), a wrapper or the git word itself: only a literal `git … push` was
  // found, and `./release.sh && git pub origin main` was never checked. Reported by review.
  // Read on the shell words (shellWordsText) and in any letter case, `GIT.EXE` included.
  let last = -1;
  segments.forEach((s, i) => { if (/(?:^|[\s;&|(`/])git(?:\.exe)?(?:\s|$)/i.test(shellWordsText(s.text))) last = i; });
  const intoGitDir = writesUnderGitDir(segments, last, gitDir, configFiles);
  if (intoGitDir) return intoGitDir;
  for (let i = 0; i < last; i++) {
    const text = segments[i].text;
    const norm = shellWordsText(text);
    // A no-op by name can still change what git pushes: a change to git's environment (`export
    // GIT_DIR=/other/.git`, see changesGitEnvironment), a write into .git (`printf <sha> >
    // .git/refs/heads/main`), or a cd into it. Found by review.
    if (changesGitEnvironment(text)) return text;
    // A process substitution (`<(cmd)`, `>(cmd)`) runs a command of its own. Reported by review.
    if (/[<>]\(/.test(norm)) return text;
    if (/(?:>>?|\btee\b)[^;&|]*?(?:^|[\s/])\.git(?:\/|\s|$)/i.test(norm)) return text;
    if (/^(?:cd|pushd)\s/i.test(norm.trim()) && /(?:^|[\s/])\.git(?:\/|\s|$)/i.test(norm)) return text;
    const words = norm.split(/\s+/).filter(Boolean);
    let k = 0;
    while (k < words.length && (PUSH_LINE_KEYWORDS.has(words[k]) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[k]))) k++;
    if (k >= words.length) continue;
    const name = commandBase(words[k]);
    if (!PUSH_NEUTRAL_COMMANDS.has(name)) return words[k];
    if (name !== "git" && /\$\(|`/.test(segments[i].text)) return words[k] + " $(…)";
  }
  return "";
}
// A step that may not have run, or may have failed, by the time a later push runs (see
// plainAndChain). Either outcome is kept: a ref the step moved stands for its old and its new
// commits, and a HEAD it moved to another branch or commit is unknown, so a push of HEAD or of the
// current branch is refused as unmodelled.
function noteUncertainRefEffect(state, intent) {
  const before = { head: modelledBranch(state), refs: new Map(state.refs) };
  noteRefEffect(state, intent);
  const after = modelledBranch(state);
  if (!after.unknown && !before.head.unknown
      && (after.name !== before.head.name || JSON.stringify(after.detached) !== JSON.stringify(before.head.detached))) {
    loseHead(state, "a step that may not have run (`git " + intent.subcommand + "`)");
  }
  for (const [ref, entry] of state.refs) {
    const old = before.refs.get(ref);
    if (old === entry) continue;
    const prior = old || (verifiesBeforeLine(state, ref) ? { sources: [ref] } : null);
    if (prior) state.refs.set(ref, unionEntries([prior, entry]));
  }
}
// A push refspec source that a step in the line moved: { ref, entry } with ref "" for a detached
// HEAD, or null when the pre-line resolution still applies.
function movedPushSource(state, spec) {
  if (state.branch === undefined && !state.refs.size) return null;
  const { base, suffix } = splitRevision(spec);
  if (base === "" || base === "@" || base === "HEAD") {
    if (!headChanged(state)) return null;
    const head = modelledBranch(state);
    if (head.unknown) denyMovedPushSource("HEAD", head.unknown);
    if (suffix) denyMovedPushSource("'" + spec + "'", "a step that moved HEAD");
    return { ref: head.name ? "refs/heads/" + head.name : "", entry: headEntry(state) };
  }
  const moved = movedRefName(state, base);
  if (!moved) return null;
  if (suffix) denyMovedPushSource("'" + spec + "'", "a step that moved '" + base + "'");
  return { ref: moved, entry: state.refs.get(moved) };
}
function checkPushedSources(command, markers) {
  let lostEverywhere = "";
  const states = new Map();
  const keys = new Map();
  const stateFor = (globalArgs) => {
    const spelled = globalArgs.join("\0");
    if (!keys.has(spelled)) keys.set(spelled, resolvedRoot(globalArgs) || "\0" + spelled);
    const key = keys.get(spelled);
    if (!states.has(key)) states.set(key, newRepoRefState(globalArgs));
    return states.get(key);
  };
  const plain = plainAndChain(command);
  let beforePush = null;
  const intents = [...gitCommands(command)];
  const pushes = intents.some((i) => i.subcommand === "push");
  for (const intent of intents) {
    denyPastStepDeadline("publishes");
    // Query markers answer from the repository the shell runs them in — the hook's directory, as
    // resolveReadOnlyGitQueries only substitutes when nothing in the line changes it.
    if (markers && markers.length && intent.args.some((w) => w.includes("\u0001"))) {
      const cwdState = stateFor([]);
      let lost = false;
      intent.args = intent.args.map((w) => {
        const resolved = resolveQueryMarkers(w, cwdState, markers);
        if (resolved === null) lost = true;
        return resolved === null ? w : resolved;
      });
      if (lost) {
        const head = modelledBranch(cwdState);
        if (intent.subcommand === "push") {
          denyMovedPushSource("the current branch named by a `$(git …)` query", head.unknown || "a step that detached HEAD");
        }
        stateFor(intent.globalArgs).allUnknown = "`git " + intent.subcommand + "` naming the current branch by a query";
        continue;
      }
    }
    if (intent.subcommand !== "push") {
      // A step that runs a configured program (configuredStatePrograms) leaves what a later push in
      // this repository selects unknown.
      // A signer's output is written into the commit or tag as its signature, which no tier reads: a
      // custom signer put a credential there and the push published it. Reported by review. A signing
      // step with a signer that is not a known one is refused, push or not.
      if (/^(commit|merge|pull|cherry-pick|revert|rebase|am|commit-tree|tag)$/.test(intent.subcommand)) {
        const signer = [...(intent.programOverrides || []), ...configuredStatePrograms(intent.globalArgs)]
          .find((p) => p.kind === "sign" && willSign(intent));
        if (signer) {
          deny("`git " + intent.subcommand + "` may sign with the program set in " + signer.name + ", whose output git "
            + "writes into the commit or tag unread, so what it publishes cannot be inspected. Sign with a standard "
            + "signer (gpg, ssh-keygen, 1Password, gitsign) or pass --no-gpg-sign.");
        }
      }
      const program = pushes && [...(intent.programOverrides || []), ...configuredStatePrograms(intent.globalArgs)]
        .find((p) => programStep(p.kind, intent));
      if (program) {
        stateFor(intent.globalArgs).allUnknown = "`git " + intent.subcommand + "`, which runs the program set in "
          + program.name + ",";
      }
      // A commit's hooks can change what it records after the commit tier inspected it: `pre-commit`
      // can stage other bytes, `prepare-commit-msg`/`commit-msg` rewrite the message, `post-commit`
      // make another commit. In `git commit && git push` the result went out unscanned. Reported by
      // review. A later push in the same repository is refused while any of them is installed.
      if (intent.subcommand === "commit") {
        const hooks = installedCommitHooks(intent.globalArgs, intent.args.includes("--no-verify") || intent.args.includes("-n"));
        if (hooks.length) stateFor(intent.globalArgs).allUnknown = "`git commit`, which runs the " + hooks.join(", ") + " hook";
        continue;
      }
      // A step that makes commits of its own (a merge commit, a pick, a revert, a rebased or applied
      // patch) is modelled by the commits it brings in, not by the new commit objects: a message the
      // shell only produces at run time, a message file, or a hook that runs for it can put a
      // credential in a commit the push then publishes. `git merge feature -m "$(cat msg.txt)" && git
      // push` did. Reported by review. Any of the three makes what a later push selects unknown.
      if (/^(merge|pull|cherry-pick|revert|rebase|am)$/.test(intent.subcommand)) {
        checkCommitIdentity(intent.globalArgs);
        const message = runtimeCommitMessage(intent.args) || runtimeCommitIdentity(intent.globalArgs)
          || (intent.args.some((a) => /^-[^-]*F/.test(a) || (/^--[^=]{2,}/.test(a) && "file".startsWith(a.slice(2).split("=")[0])))
            ? "a message file" : "");
        const hooks = installedCommitHooks(intent.globalArgs, intent.args.includes("--no-verify"),
          ["pre-merge-commit", "post-merge", "post-rewrite", "applypatch-msg", "pre-applypatch", "post-applypatch"]);
        if (message || hooks.length) {
          stateFor(intent.globalArgs).allUnknown = "`git " + intent.subcommand + "`, which makes a commit "
            + (message ? "with " + (message === "a message file" ? message : "a message only known at run time")
              : "and runs the " + hooks.join(", ") + " hook");
        }
      }
      // `git replay` rewrites commits onto another base and, in newer git, updates the branches
      // itself: a later push of them publishes commits the model never built. Reported by review.
      if (intent.subcommand === "replay") {
        stateFor(intent.globalArgs).allUnknown = "`git replay`, which can update branches,";
        continue;
      }
      if (!REF_EFFECT_SUBCOMMANDS.has(intent.subcommand)) continue;
      // `git config --file B/.git/config remote.self.url …` writes another repository's configuration, so
      // what a later `git -C B push self …` selects or reaches is unknown there, not in this repository
      // whose state the step was recorded against. Reported by review.
      if (intent.subcommand === "config" && intent.args.some((a) => CONFIG_FILE_OPTION_RE.test(stripQuotes(a)))) {
        lostEverywhere = "`git config --file`, which can write another repository's configuration,";
        continue;
      }
      // A step in a repository only the shell can name (`git -C "$REPO" checkout leaky`) may be
      // this very repository.
      if (unresolvedRepositoryWord(intent.globalArgs)) {
        lostEverywhere = "`git " + intent.subcommand + "` in a repository named by a shell expansion";
        continue;
      }
      if (intent.viaXargs) {
        stateFor(intent.globalArgs).allUnknown = "`git " + intent.subcommand + "` run by xargs with arguments from standard input";
        continue;
      }
      // A routed fetch or pull writes another repository's refs under this remote's name, so what
      // the remote holds is unknown to a later push (see routingOverride).
      const routedStep = routingOverride(intent.globalArgs);
      if (routedStep && /^(fetch|pull|remote)$/.test(intent.subcommand)) {
        stateFor(intent.globalArgs).allUnknown = "`git " + routedStep + " " + intent.subcommand + "`";
        continue;
      }
      if (plain && intent.direct) noteRefEffect(stateFor(intent.globalArgs), intent);
      else noteUncertainRefEffect(stateFor(intent.globalArgs), intent);
      continue;
    }
    denyUnresolvedRepository(intent);
    if (intent.carrier) {
      deny("git push run by `" + intent.carrier + "` may run in another environment or directory than this one, so "
        + "what it would publish cannot be inspected. Run git push directly.");
    }
    if (intent.envChange) {
      deny("git push follows `" + intent.envChange + "`, which changes the environment git runs in (its "
        + "repository, configuration or the git program itself), so what it would publish cannot be inspected "
        + "beforehand. Run the push as a separate command.");
    }
    {
      // Per push: each may name its own repository, whose git directory a write must not touch.
      const gitDirResult = gitResult([...intent.globalArgs, "rev-parse", "--absolute-git-dir"]);
      const gitDir = gitDirResult.ok ? resolvedPathish(gitDirResult.stdout.trim()) : "";
      beforePush = commandBeforePush(command, gitDir, gitConfigFiles(intent.globalArgs));
    }
    if (beforePush) {
      deny("git push follows `" + stripQuotes(beforePush) + "`, which may create or move commits before the push runs, "
        + "so what it would publish cannot be inspected beforehand. Run the push as a separate command.");
    }
    {
      const routed = routingOverride(intent.globalArgs);
      if (routed) {
        deny("git push with `" + routed + "` sends to a destination other than the configured remote, whose "
          + "tracking refs this guard reads to work out what is new, so what it would publish cannot be inspected. "
          + "Configure the remote, or push to its URL directly.");
      }
    }
    if (lostEverywhere) denyMovedPushSource("what it selects", lostEverywhere);
    if (intent.viaXargs) {
      deny("git push run by xargs takes what it pushes from standard input, so what it would publish cannot be "
        + "inspected before the command runs. Run git push with literal refspecs.");
    }
    // A refspec the shell still expands (`"$BRANCH"`, `$(cat branch.txt)`) names a source only the
    // running shell knows. It failed as "a Git inspection failed (exit 1)"; it still fails, saying why.
    const expandedRefspec = parsePushArgs(intent.args).refspecs.find((w) => RUNTIME_EXPANSION_RE.test(w));
    if (expandedRefspec) {
      deny("git push uses a shell expansion (" + stripQuotes(expandedRefspec) + ") in what it pushes, which this "
        + "guard cannot resolve before the command runs, so what it would publish cannot be inspected. "
        + "Run it with a literal branch name.");
    }
    const selections = resolvePushSelections(intent, stateFor(intent.globalArgs));
    // A push that sets the upstream changes where a bare push goes and what `@{u}` names for a later push
    // in the line, whatever its arguments (see noteRefEffect).
    if (pushSetsUpstream(intent.args)) {
      stateFor(intent.globalArgs).allUnknown = "`git push --set-upstream`, which sets a branch's upstream,";
    }
    const changes = committedChanges(intent.globalArgs, selections);
    if (!changes.ok) denyGitModelFailure("commits selected for push", changes.error);
    for (const f of new Set(changes.names)) {
      if (isProtectedPath(f)) deny("'" + f + "' is a credential file in commits selected for push. Remove it from history before pushing.");
    }
    // A rename or copy publishes its blob without producing an added line, so the patch above says
    // nothing about it: a credential store renamed to an ordinary name in an earlier commit reached
    // the remote with this tier reporting clean. checkIndexIn does the same for a prospective
    // commit; here the blob is read at the revision being pushed.
    for (const entry of changes.renamed || []) {
      const blob = gitResult([...intent.globalArgs, "cat-file", "blob", entry.blob], { encoding: null, maxBuffer: MAX_GIT_OUTPUT });
      // A lookup that fails is a modeling failure, not a clean result: the blob is part of what this
      // push publishes and something has to be able to read it.
      if (!blob.ok) denyGitModelFailure("the renamed file '" + entry.path + "' in commits selected for push", blob);
      const buf = Buffer.isBuffer(blob.stdout) ? blob.stdout : Buffer.from(blob.stdout || "");
      if (buf.length && isTextFile(buf)) {
        withAllowlistOff(isAllowlistFile(entry.path), () =>
          verdictOrContinue(classifyWindowed(buf), "'" + entry.path + "' renamed in commits selected for push"));
      }
    }
    checkReportedBinaries(intent.globalArgs, changes.binaries, "in commits selected for push");
    verdictOrContinue(classify(changes.diff), "commits selected for push");
    withAllowlistOff(true, () =>
      verdictOrContinue(classify(changes.allowlistDiff), "allowlist files in commits selected for push"));
    verdictOrContinue(classify(changes.messages), "commit messages selected for push");
    // An annotated tag keeps its message in the tag OBJECT, not in the commit it points at, so the
    // git log walk above never sees it. Any tag this push publishes gets its message read directly.
    const tagMessages = annotatedTagMessages(intent.globalArgs, selections);
    if (!tagMessages.ok) denyGitModelFailure("tag messages selected for push", tagMessages.error);
    verdictOrContinue(classify(tagMessages.text), "annotated tag messages selected for push");
  }
}
// `git cat-file tag <ref>` prints the tag object's header and message; a lightweight tag is not a
// tag object at all and the call simply fails, which is not an error worth denying on.
// Every selected source that is a tag object, however it is spelled, and every tag it points to in
// turn. Only sources spelled `refs/tags/…` were read, so `git push origin <tag-object-id>:refs/tags/x`,
// the same under refs/heads, and a tag of a tag published the credential in the message unscanned.
// Reported by review. The types come from one `cat-file --batch-check` call.
function annotatedTagMessages(globalArgs, selections) {
  let text = "";
  const seen = new Set();
  let pending = [...new Set(selections.map((s) => s.source || "").filter(Boolean))];
  while (pending.length) {
    const checked = gitResult([...globalArgs, "cat-file", "--batch-check=%(objectname) %(objecttype)"],
      { input: pending.join("\n") + "\n", maxBuffer: MAX_GIT_OUTPUT });
    if (!checked.ok) return { ok: false, error: checked };
    const next = [];
    for (const line of checked.stdout.split("\n")) {
      const [sha, type] = line.trim().split(" ");
      if (type !== "tag" || seen.has(sha)) continue;
      seen.add(sha);
      const body = gitResult([...globalArgs, "cat-file", "tag", sha]);
      if (!body.ok) return { ok: false, error: body };
      text += (text ? "\n" : "") + body.stdout;
      const target = /^object ([0-9a-f]+)\ntype tag$/m.exec(body.stdout);
      if (target) next.push(target[1]);
    }
    pending = next;
  }
  return { ok: true, text };
}

// ── CLI scan mode ─────────────────────────────────────────────────────────────
function scanMode(args) {
  requireRuleTable("scan");
  let strict = false, scope = "all", range = "", selectedScope = false;
  for (const arg of args) {
    if (arg === "--strict") strict = true;
    else if (arg === "--working" || arg === "--unpushed") {
      if (selectedScope) {
        writeErr("secret-guard scan: choose only one range or scan scope\n");
        process.exit(2);
      }
      selectedScope = true;
      scope = arg.slice(2);
    }
    else if (arg.startsWith("-")) {
      writeErr("secret-guard scan: unknown option '" + arg + "'\n");
      process.exit(2);
    } else if (selectedScope) {
      writeErr("secret-guard scan: choose only one range or scan scope\n");
      process.exit(2);
    } else {
      selectedScope = true; range = arg; scope = "range";
    }
  }
  let fails = 0, warns = 0;
  const cliGit = (result) => {
    if (result.ok) return result.stdout;
    writeErr("secret-guard scan: git error: " + (result.stderr.trim() || "command failed") + "\n");
    process.exit(2);
  };
  const root = cliGit(gitResult(["rev-parse", "--show-toplevel"])).trim();
  const gitAtRoot = (gitArgs, options) => gitResult(["-C", root, ...gitArgs], options);
  const report = (level, label, hits) => {
    for (const h of hits) {
      const provider = h.id ? " [" + h.id + "]" : "";
      writeOut(level + " " + label + ":" + h.line + ":" + mask(h.text) + provider + "\n");
      if (level === "FAIL") fails++; else warns++;
    }
  };
  loadAllowlist();
  if (allowlistIgnoredNote()) writeOut("NOTE " + allowlistIgnoredNote() + "\n");
  for (const entry of allowlistRejected) {
    // A FAIL rather than a WARN: an entry that would switch detection off is the repository's whole
    // problem even when nothing else is found, and as a warning it let CI pass green on a repo whose
    // only defect was a disabled guard.
    writeOut("FAIL .secret-guard-allow:" + entry.line + ": " + describeRejected(entry, false) + ", and is ignored\n");
    fails++;
  }
  const scanContent = (label, text, suppressAllowlist) => {
    if (!text) return;
    // A combined patch carries many files under one label, so the basename test cannot see that the
    // allowlist file is inside it: a range or unpushed scan let an existing entry suppress a
    // credential added to .secret-guard-allow itself, which the working-tree and full scans refuse.
    // Callers that pass a combined patch name the file separately instead.
    allowlistSuppressed = suppressAllowlist === true || isAllowlistFile(label);
    const starts = lineIndex(text);
    report("FAIL", label, findProviderHits(text, starts));
    report("FAIL", label, findHits(text, BASIC_AUTH_RE, starts, true));
    report("WARN", label, findHits(text, GENERIC_RE, starts, true));
    report("WARN", label, findEntropyHits(text, starts));
    allowlistSuppressed = false;
  };
  const scanFiles = (files, protectedReason) => {
    for (const f of new Set(files)) {
      if (isProtectedPath(f)) {
        writeOut("FAIL " + f + ": " + protectedReason + "\n");
        fails++;
      }
      let buf;
      const absolute = path.join(root, f);
      // A file that cannot be read has NOT been scanned, so continuing here let the CLI exit 0 while
      // silently skipping it — a false clean, and the opposite of the documented fail-closed exit 2.
      // ENOENT is the exception and not a skip in the same sense: a tracked file deleted in the
      // working tree, or an untracked one removed since the listing, has no content on disk to hold
      // a credential. A permission or I/O error does, and is refused.
      let info;
      try {
        info = fs.statSync(absolute);
      } catch (e) {
        if (e && e.code === "ENOENT") continue;
        writeErr("secret-guard scan: cannot stat '" + f + "': " + (e && e.message) + "\n");
        process.exit(2);
      }
      if (!info.isFile()) continue;
      try {
        buf = fs.readFileSync(absolute);
      } catch (e) {
        if (e && e.code === "ENOENT") continue;
        writeErr("secret-guard scan: cannot read '" + f + "': " + (e && e.message) + "\n");
        process.exit(2);
      }
      if (buf.length && isTextFile(buf)) scanContent(f, buf.toString("utf8"));
    }
  };
  // A rename or copy carries its blob with no added line, so scanContent above sees nothing for it.
  // The push tier reads those blobs already; the range and unpushed scopes returned the list and
  // never consumed it, so `--scan <range>` and secret-review's default reported clean on a
  // credential store renamed to an ordinary filename. The destination path, not the combined display
  // label, decides whether the allowlist is off for it. Reported by review.
  const scanRenamed = (renamed, label) => {
    for (const entry of renamed || []) {
      const result = gitAtRoot(["cat-file", "blob", entry.blob], { encoding: null, maxBuffer: MAX_GIT_OUTPUT });
      if (!result.ok) {
        writeOut("FAIL " + entry.path + ": renamed file could not be read for inspection\n");
        fails++;
        continue;
      }
      const buf = Buffer.isBuffer(result.stdout) ? result.stdout : Buffer.from(result.stdout || "");
      if (buf.length && isTextFile(buf)) scanContent(label + " → " + entry.path, buf.toString("utf8"), isAllowlistFile(entry.path));
    }
  };
  const scanReportedBinaries = (entries, label) => {
    if (!entries || !entries.length) return;
    for (const entry of readReportedBinaryBlobs(["-C", root], entries)) {
      const r = entry;
      if (r.error) { writeOut("FAIL " + entry.path + ": file git reports as binary could not be read for inspection\n"); fails++; continue; }
      if (r.tooLarge) { writeOut("FAIL " + entry.path + ": marked binary but holds text too large to inspect\n"); fails++; continue; }
      if (r.text && r.text.length) scanContent(label + " → " + entry.path, r.text.toString("utf8"), isAllowlistFile(entry.path));
    }
  };
  const scanIndexFiles = (files, protectedReason) => {
    for (const f of new Set(files)) {
      if (isProtectedPath(f)) {
        writeOut("FAIL " + f + ": " + protectedReason + "\n");
        fails++;
      }
      // `:0:<path>`, as STAGED_RANGE does: `:<path>` read a staged `0:x.txt` as stage 0 of `x.txt`, and
      // the scan reported clean. Reported by review.
      const result = gitAtRoot(["cat-file", "blob", ":0:" + f], { encoding: null });
      if (!result.ok) cliGit(result);
      const buf = Buffer.isBuffer(result.stdout) ? result.stdout : Buffer.from(result.stdout);
      if (buf.length && isTextFile(buf)) scanContent(f, buf.toString("utf8"));
    }
  };

  if (scope === "range") {
    const changes = historyChanges(["-C", root], [range]);
    if (!changes.ok) cliGit(changes.error);
    for (const f of new Set(changes.names)) {
      if (isProtectedPath(f)) { writeOut("FAIL " + f + ": credential file added or renamed in range\n"); fails++; }
    }
    scanContent("history(" + range + ")", changes.diff);
    scanContent("message(" + range + ")", changes.messages);
    scanRenamed(changes.renamed, "history(" + range + ")");
    scanReportedBinaries(changes.binaries, "history(" + range + ")");
    scanContent("history(" + range + ") (.secret-guard-allow)", changes.allowlistDiff, true);
  } else if (scope === "working") {
    const cached = changedDestinations(
      cliGit(gitAtRoot(["diff", "--cached", "--name-status", "-z", "--find-renames", "--diff-filter=ACMRT"]))
    );
    const unstaged = changedDestinations(
      cliGit(gitAtRoot(["diff", "--name-status", "-z", "--find-renames", "--diff-filter=ACMRT"]))
    );
    const untracked = cliGit(
      gitAtRoot(["ls-files", "--others", "--exclude-standard", "-z"])
    ).split("\0").filter(Boolean);
    scanIndexFiles(cached, "credential file is staged in the index");
    scanFiles(unstaged, "credential file is present in unstaged changes");
    scanFiles(untracked, "credential file is present in untracked changes");
  } else if (scope === "unpushed") {
    const head = gitAtRoot(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]);
    if (head.ok) {
      const changes = unpushedChanges(["-C", root], ["HEAD"]);
      if (!changes.ok) cliGit(changes.error);
      for (const f of new Set(changes.names)) {
        if (isProtectedPath(f)) { writeOut("FAIL " + f + ": credential file is in an unpushed commit\n"); fails++; }
      }
      scanContent("unpushed", changes.diff);
      scanContent("unpushed-message", changes.messages);
      scanRenamed(changes.renamed, "unpushed");
      scanReportedBinaries(changes.binaries, "unpushed");
      scanContent("unpushed (.secret-guard-allow)", changes.allowlistDiff, true);
    }
  } else {
    scanFiles(
      cliGit(gitAtRoot(["ls-files", "-z"])).split("\0").filter(Boolean),
      "credential file is tracked"
    );
  }
  writeOut("secret-guard scan: " + fails + " high-confidence finding(s), " + warns + " possible literal(s)" + (strict ? " [strict]" : "") + "\n");
  if (fails > 0 || (strict && warns > 0)) process.exit(1);
  process.exit(0);
}
if (process.argv[2] === "--scan") scanMode(process.argv.slice(3));

// ── Native git pre-commit mode ────────────────────────────────────────────────
// Same staged-diff check as the Claude Code hook, for commits made from a terminal that Claude
// never sees. Install:  git config core.hooksPath .githooks  +  .githooks/pre-commit calling this.
// Exit 1 blocks the commit. Generic literals block too (pre-commit has nobody to "ask").
if (process.argv[2] === "--pre-commit") {
  requireRuleTable("pre-commit");
  deny = (msg) => { writeErr("secret-guard pre-commit: " + msg + "\n" + HOW_TO_FIX + "\n"); process.exit(1); };
  ask = (msg) => deny(msg);
  checkStaged(false);
  process.exit(0);
}

// ── Hook mode ─────────────────────────────────────────────────────────────────
requireRuleTable("hook");
deferAsks = true;
let input;
try { input = JSON.parse(fs.readFileSync(0, "utf8")); } catch (e) { process.exit(0); }
if (!input || typeof input !== "object") process.exit(0);
const tool = input.tool_name || "";
const ti = input.tool_input || {};
const filePath = typeof ti.file_path === "string" ? ti.file_path : "";
const cmd = typeof ti.command === "string" ? ti.command : "";
hookCommandLine = cmd;

switch (tool) {
  case "Edit": case "Write": case "MultiEdit": {
    const parts = [];
    if (typeof ti.content === "string") parts.push(ti.content);
    if (typeof ti.new_string === "string") parts.push(ti.new_string);
    if (Array.isArray(ti.edits)) for (const e of ti.edits) if (e && typeof e.new_string === "string") parts.push(e.new_string);
    // By where the path resolves too: a symlink `notes.txt -> .secret-guard-allow` (or a directory
    // symlink above it) wrote the allowlist with no ask. Reported by review.
    const writesAllowlist = isAllowlistFile(filePath) || resolvesToAllowlist(filePath);
    allowlistSuppressed = writesAllowlist;
    // Markers already present in the file — in the text being replaced for an Edit, or on disk for
    // a Write — are prior authorizations and still apply. One appearing only in the new text is
    // being minted by this call, and a control that exists to force a second opinion cannot be
    // satisfied by the actor it constrains.
    authoredLines = priorMarkers(ti, filePath);
    try { verdictOrContinue(classify(parts.join("\n")), filePath); }
    finally { authoredLines = null; }
    allowlistSuppressed = false;
    // Editing the allowlist edits the control itself. An agent that hits a block can otherwise add
    // an entry and retry, satisfying in one uncontested call a check that exists to require a
    // second opinion — the same self-authorization the inline marker rule already refuses. The
    // write is not denied, because widening the allowlist is a legitimate thing for a developer to
    // do; it is surfaced so a person decides. Rejected entries are named here too, since an author
    // who wrote an over-broad rule would otherwise believe they were covered.
    if (writesAllowlist) {
      const proposed = parseAllowlistText(parts.join("\n"), allowlistProposedPool);
      const detail = rejectedNote(proposed.rejected);
      ask("writing to '" + filePath + "', which decides what this guard ignores" + detail);
    }
    if (isProtectedPath(filePath)) ask("writing to credential file '" + filePath + "'");
    break;
  }
  case "Read": {
    if (isProtectedPath(filePath)) deny("'" + filePath + "' is a credential store. Reading it copies the secret into the session transcript. Read a redacted copy or reference the variable name instead.");
    // A source file that merely CONTAINS a token is just as much a transcript leak as .env.
    try {
      const st = fs.statSync(filePath);
      if (st.isFile() && st.size <= MAX_READ_SCAN) {
        const buf = fs.readFileSync(filePath);
        if (isTextFile(buf)) {
          // Through a symlink too, as for Edit and Write. Reported by review.
          allowlistSuppressed = isAllowlistFile(filePath) || resolvesToAllowlist(filePath);
          const r = classify(buf.toString("utf8"));
          allowlistSuppressed = false;
          if (r.verdict === "deny") deny("'" + filePath + "' contains a credential (" + r.hit + "). Reading it would copy the secret into the transcript. Move the value to an env var or Keychain first, then read the file.");
        }
      }
    } catch (e) { /* unreadable or missing: nothing to pre-scan */ }
    break;
  }
  case "Bash": {
    // 1. Token literal inside the command itself; and when the command writes its own text into a
    //    file (heredoc, redirect, tee) it is a Write in disguise, so the generic tier applies too.
    const inline = classify(cmd);
    if (inline.verdict === "deny") deny("credential literal in the command (" + inline.hit + "). Reference an env var instead.");
    // The shell model below has quadratic paths on adversarial input (tens of thousands of unclosed
    // `$(`): 40 KB of them took 11 s, and a hook that runs past its timeout fails open. Above this
    // size the command is not modelled; the linear credential scan above has already run. It is
    // refused rather than asked: an ask here would pre-empt the commit, push and protected-read denies
    // the model exists for — the inversion the deferred asks remove. Reported by review. Large
    // content belongs in the Write tool, which this guard classifies without modelling a shell.
    // In bytes, as documented: `cmd.length` counts UTF-16 code units, so 30,000 `€` (90,000 bytes)
    // passed the 64 KB limit. Reported by review.
    const commandBytes = Buffer.byteLength(cmd, "utf8");
    if (commandBytes > MAX_MODELLED_COMMAND) {
      deny("the command is " + Math.round(commandBytes / 1024) + " KB, too large to inspect before it runs. Write large content with the Write tool, or split the command.");
    }
    // Editing the allowlist edits the control itself, whichever tool does it. The Edit/Write case
    // asks for exactly this; any shell command that names the file and is not a known read asks too.
    // `ſ` folded first, so the shell-side matcher sees `.ſecret-guard-allow` as the name it is (see
    // foldAllowlistName); only the allowlist checks read the folded text.
    const allowlistTargets = allowlistWriteTargets(cmd.replace(/\u017f/g, "s"));
    // The "would be rejected" note needs the proposed text, which only a heredoc carries as lines of
    // its own; an echo, printf, tee, cp or sed -i is asked with a note that its entries were not
    // checked. The whole command line used to be parsed as the entry when there was no heredoc, so
    // `echo 'token.{20,}' >> .secret-guard-allow` asked with no note and the entry was then ignored.
    // Reported by review. Parsed once, not once per target: every parse probes each entry, and the
    // probes share one total budget, so a command naming the file several times spent it on repeats
    // and reported later entries as unvalidated. Reported by review.
    // Only the body is the proposed text: the delimiter line and what follows it were parsed as
    // entries too, so `<<'X'` noted an entry `X` that would match unrelated lines.
    // With several heredocs the one feeding the allowlist is not known, so none is checked.
    const heredoc = /(?<!<)<<(?!<)(-?)\s*(['"]?)(\w+)\2[^\n]*\n/.exec(cmd);
    const heredocCount = (cmd.match(/(?<!<)<<(?!<)-?\s*(['"]?)\w+\1/g) || []).length;
    let allowlistDetail = "";
    if (allowlistTargets.length && heredoc && heredocCount === 1) {
      const rest = cmd.slice(heredoc.index + heredoc[0].length).split("\n");
      const end = rest.findIndex((line) => (heredoc[1] ? line.replace(/^\t+/, "") : line) === heredoc[3]);
      const body = (end < 0 ? rest : rest.slice(0, end)).join("\n");
      allowlistDetail = rejectedNote(parseAllowlistText(body, allowlistProposedPool).rejected);
    } else if (allowlistTargets.length) {
      allowlistDetail = ". Note: the entries it writes were not checked here; one that is too broad is ignored "
        + "when the allowlist is loaded (run --scan afterwards to list them)";
    }
    for (const target of allowlistTargets) {
      ask("writing to '" + target + "', which decides what this guard ignores" + allowlistDetail);
    }
    {
      const setting = gitProgramSetting(cmd);
      if (setting) {
        ask("'" + setting + "' sets a program git runs on later commands, which could rewrite "
          + ".secret-guard-allow or any other file without this guard seeing it.");
      }
    }
    // A commit or tag message is published as surely as a file is written, so a generic literal in
    // one is treated like a generic literal written to a source file. Without this the ask was
    // dropped unless the command also redirected into a file, and `git commit -m '<literal>'`
    // reached the diff check with nothing to say about the message.
    // On the alias-substituted text: `g=git; g commit -m '<literal>'` carries no `git` command word,
    // so the message check never fired although the Git tiers below do resolve it.
    if (inline.verdict === "ask" && gitMessageArgument(aliasesGit(cmd) ? substituteGitAliases(cmd) : cmd)) {
      verdictOrContinue(inline, "the commit message");
    }
    if (inline.verdict === "ask" && SHELL_WRITE_RE.test(cmd)) {
      if (STRICT) deny("credential literal written to a file via shell (" + inline.hit + "). Strict mode: no password/token literals in source.");
      ask("possible credential written to a file via shell (" + inline.hit + ")");
    }
    // 2. Reading a credential store through a shell command
    const read = protectedRead(cmd, 0);
    if (read && read.modelError) {
      deny("cannot safely inspect the shell command: " + read.modelError
        + ". Split it into simpler commands and retry.");
    }
    if (read && read.keychain) deny("keychain password dump ('security … -w') would print a secret into the transcript.");
    if (read && read.credentialDump) deny("'" + read.command + "' prints a stored credential by design; it would land in the transcript.");
    if (read && read.unmodeled) {
      ask("'" + read.command + "' is a Git subcommand this guard does not model, so what it reads or "
        + "publishes cannot be checked before it runs.");
    }
    if (read && read.transport) deny("'" + read.command + "' uploads refs and their objects directly, bypassing the push inspection. Use 'git push', which resolves what would be published and scans it.");
    if (read && read.runsCode) deny("'" + read.command + "' runs a caller-supplied program over repository content, which cannot be inspected before it runs. Run the underlying command directly so its Git operations can be modeled.");
    if (read && read.repositoryProgram) deny("'" + read.command + "' would run a diff or textconv program configured by the repository, whose output this check cannot inspect. Re-run with --no-ext-diff --no-textconv.");
    if (read && read.messageFile) {
      // Routed through the same verdict handling as commit content, so --strict promotes an ask
      // here exactly as it does for a literal written to a source file.
      // Acted on under the root that judged it, so a deny names that repository's ignored allowlist.
      withAllowlistRoot(read.messageRoot, () =>
        verdictOrContinue(read.messageVerdict, "the commit message file '" + read.messageFile + "'"));
    }
    if (read && read.exportsContent) deny("'" + read.command + "' serializes repository content into a file or an outbound message, which this check cannot follow. Export from a repository with no credential in its history, or narrow the command to the paths you need.");
    if (read && read.stdinDriven) deny("'" + read.command + "' takes the objects to print from stdin, so its output cannot be inspected before it runs. Name the objects as arguments instead (for example `git cat-file -p <rev>:<path>`).");
    if (read && read.gitOutput) deny("the output of '" + read.command + "' contains a credential (" + read.gitOutput.hit + "). It would be copied into the transcript. Narrow the command to the paths or commits you need.");
    if (read && read.path) {
      deny("'" + read.path + "' is a credential store; "
        + (read.command === "<"
            ? "redirecting it into a command"
            : "'" + read.command + "'")
        + " would expose its contents to the transcript.");
    }
    // 3./4. Commit and push. The literal "git" is the cheap gate, but a shell alias or function
    // (`g='git'; g commit`) contains none, so a bare single-word command that is not a known
    // executable is treated as possibly-git and fails closed in the model rather than skipping
    // both checks. An assignment of git to a name is the tell.
    // In any letter case: `GIT.EXE commit` runs git (see commandBase).
    // Quotes and escapes removed first: `g''it commit` and `G\IT push` spell git once the shell
    // reads them, and skipped the commit and push check. Found while checking the fix.
    // A word the shell builds from an expansion, a glob or a brace list (`g${EMPTY}it commit`,
    // `/usr/bin/g?t push`, `{git,} push`) spells no `git` before it runs, so neither tier saw it. A line
    // with one that could name git is modelled too, and the model refuses such a word in command
    // position (expandedGitWord). Reported by review.
    if (/git/i.test(cmd.replace(/[\\'"]/g, "")) || aliasesGit(cmd) || lineMayExpandToGit(cmd)) {
      const unaliased = aliasesGit(cmd) ? substituteGitAliases(cmd) : cmd;
      checkProspectiveCommits(resolveReadOnlyGitQueries(unaliased));
      // The push tier answers `$(git branch --show-current)` and its kin for the branch checked out
      // when the shell reaches the push, which earlier steps of the line may have changed.
      const markers = [];
      checkPushedSources(resolveReadOnlyGitQueries(unaliased, markers), markers);
    }
    break;
  }
  default: break;
}
// Every deny check has run and none fired, so the recorded asks are the verdict.
if (deferredAsks.length) emitAsk(deferredAsks);
process.exit(0);
