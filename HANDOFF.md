# Handoff

FairShield, reviewed and hardened. This file says what was wrong, what changed,
how each change was proved, what I left alone, and the decisions taken.

- Repo: https://github.com/fasil-shaik/fairshield
- Pushed to `main`. History: `ced139a` merges PR #1 and extends it, `d5f2ce6`
  records the four decisions, and the commit that carries this file restores the
  upstream redirect refusal and the single audit entry per semantic-checked call.
  Latest: https://github.com/fasil-shaik/fairshield/commits/main
- Author on every commit: Fasil Shaik <fasi.knl@gmail.com>, with two trailers:
  `Co-authored-by: Instinct (AI) <noreply@instinct.com>` and
  `Co-authored-by: Muse (munna) <noreply@meta.com>`. Muse's own merged commit
  keeps the authorship it already had.

## Run it

```bash
npm ci
npm run typecheck
npm test          # 94 tests, 18 files
npm run build
node dist/cli/index.js scan . --format console   # self-scan: exit 0
```

Every commit typechecks and passes the full suite on its own. I verified the
nine original commits by checking each one out in a clean worktree and running
`npx tsc --noEmit && npx vitest run` there. The merge commit and everything after
it were verified in place before each push: typecheck, full suite, build, and a
self-scan that must exit 0 with no critical or high findings.

## How the fixes were proved

Each fix has a regression test that fails on the old code and passes on the new
one. To prove the "fails on the old code" half, I built the previous commit
(`f6353ce`) and this branch side by side and ran the same probe script against
both. The probe uses only the public surface (guard verdicts, the CLI, the HTTP
gateway), so it measures behaviour, not implementation.

| Check | Before `f6353ce` | After |
| --- | --- | --- |
| Traversal via nested `{options:{path}}` | allow | deny |
| Traversal via a key named `src` | allow | deny |
| Traversal three levels deep in an array | allow | deny |
| SSRF: `http://localtest.me:8080/admin` (DNS to 127.0.0.1) | allow | deny |
| SSRF: URL embedded mid-sentence | allow | deny |
| SSRF false positive: `https://fcbank.example.com` | deny | allow |
| SSRF false positive: `https://fdic.gov` | deny | allow |
| Audit log after deleting the last two lines | valid | invalid ("tail truncated or extended vs head record") |
| Audit log when the file is missing | valid | invalid ("Audit log file is missing") |
| 30 unauthenticated requests | 30 log entries | 20 entries, 10 dropped and counted |
| Quota with `maxRequests: 2` after 5 denied calls | quota exhausted | both allowed calls still succeed |
| `echo <base64 of rm -rf /> \| base64 -d \| bash` | allow | deny |
| `r''m -rf /` (quote splitting) | allow | deny |
| JWT in a tool argument | allow, token echoed | redact, token gone |
| Self-scan of this repo | exit 1, 5 critical / 14 high | exit 0, 0 critical / 0 high |
| `.gitignore` with `dist/**` and `**/*.min.js` | 3 files scanned, 1 finding | 2 files scanned, 0 findings |
| Semgrep adapter command | `semgrep --config auto ...` | skipped, warning names the local-config requirement |
| OSV advisory with CVSS 9.8 | high | critical |
| `GET /dashboard` with no auth | 200 | 401 |
| `GET /api/audit` as an ordinary agent | every agent's entries | own entries only |
| `scan --format yaml` | exit 1, no message | exit 2, "Unknown --format "yaml". Supported formats: console, json, sarif, html." |

## What was broken and what changed

### Gateway detectors (`src/gateway/detectors.ts`)

- **Path traversal only looked at seven top-level keys**, so a nested
  `{options:{path}}` walked through and a key named `src` was never checked.
  Path-named values are now collected at any depth, `src` and friends are on the
  list, and each candidate is decoded repeatedly, checked for a null byte, a
  traversal segment or a UNC path, and resolved through `realpath` so a symlink
  cannot escape `allowedRoots` either.
- **SSRF never resolved DNS and only looked at strings that started with a
  scheme.** URLs are now extracted from anywhere in a value, IP forms are parsed
  properly, and every hostname is resolved, with each resolved address checked
  against loopback, private, link-local, CGNAT, metadata, multicast and reserved
  ranges. The DNS-aware path is `detectSSRFAsync`, used by
  `guard.evaluateRequestAsync`, the HTTP gateway and `check-call`. The
  synchronous `detectSSRF` still exists for in-process callers and cannot
  resolve DNS.
- **The IPv6 test was a hostname prefix match**, so `fcbank.example.com` and
  `fdic.gov` were blocked as private hosts. The `fc`/`fd` prefixes are now only
  treated as private when the value is actually an IPv6 address, and the check
  covers IPv4-mapped, NAT64, ULA and link-local ranges.
- **Dangerous-command detection was five raw regexes**, and a base64-wrapped
  `rm -rf /` or `r''m -rf /` passed. The pattern list is wider, and each value is
  lowercased, quote-stripped, escape-decoded, percent-decoded and base64-decoded
  (recursively) before it is matched. The README says plainly that this is a
  heuristic, not a sandbox.
- **Redaction covered AWS, GitHub tokens and PEM only.** It now covers JWTs,
  Stripe, Slack and Google keys, bearer tokens and `password=`/`api_key=` forms,
  and prompt-injection detection covers instruction-override, system-marker and
  exfiltration phrasing beyond the original three.

### Audit log (`src/gateway/audit-log.ts`)

Verification used to return `valid: true` for a missing file, and for a log
whose last lines had been deleted. A head anchor next to the log
(`audit.jsonl.head.json`) now records the sequence number, the entry count and
the tail hash, every line is checked for sequence continuity and for the previous
hash, and the log is compared against the anchor at the end. Deleting the tail
fails, and a missing log now fails too instead of passing as empty. Setting
`FAIRSHIELD_AUDIT_KEY` switches the chain and the anchor to HMAC-SHA-256, so
entries cannot be forged without the key.

SECURITY.md states the guarantee exactly: an attacker who can rewrite the log
and the anchor together can still produce a shorter, internally consistent log.
Ship the log off-box if that matters.

### Gateway server (`src/gateway/server.ts`, `dashboard.ts`)

- `/dashboard` was served to anyone who could reach the port. It now requires an
  admin agent: `GET /dashboard` answers 401 with a sign-in page, and
  `POST /dashboard/session` trades an admin token for an `HttpOnly`,
  `SameSite=Strict` session cookie (one hour, in memory).
- Any authenticated agent could read the whole audit log. Agents now have a
  role: `admin` reads everything plus the chain verdict, an ordinary agent reads
  only its own entries.
- Unauthenticated requests were appended to the audit log without a cap. They
  are still logged, but capped at 20 per address and 200 per minute, after which
  they are dropped and counted. The recorded endpoint is the path without the
  query string.
- The MCP proxy had no timeout, no response cap, and followed redirects. Upstream
  calls now abort after `gateway.upstreamTimeoutMs` (default 10s, documented),
  a response over `gateway.maxUpstreamResponseBytes` (5 MiB) is refused rather
  than buffered, and the fetch sends `redirect: 'error'`: a redirect could point
  the gateway at an internal address the request-side SSRF check never saw. A
  test stands up a reachable local redirect target and asserts the proxy answers
  502 without ever reaching it. The stdio proxy drops any JSON-RPC line over
  `gateway.maxMcpLineBytes`.
- Tool pinning and the semantic check existed but nothing outside tests called
  them. Both are wired in now: pins refuse an unpinned `tools/call` and refuse a
  `tools/list` that no longer matches, and a configured semantic endpoint can
  escalate an allowed call to deny (never the reverse). A semantic-checked call
  writes exactly one audit entry: the internal evaluation runs without
  recording, then the call is finished once. A test asserts one entry per call
  for both an allowed and a denied verdict.

Two of these were mine to fix after the merge: replacing `server.ts` had dropped
Muse's `redirect: 'error'` (and moved the fixed 10s timeout to a 30s default),
and routing the semantic path through the recording evaluator had doubled its
audit entries. Both are restored above with a regression test each; the tests
fail if the fix is reverted.

### Fair usage (`src/gateway/rate-limiter.ts`, `guard.ts`)

Denied calls were charged against the quota. The limiter now has `peek()` and
`consume()`: the guard peeks first, runs the exploit checks, and only charges a
call that will actually run. Muse's limiter keeps its state across restarts; it
is still per process, not shared, and README and SECURITY.md say so.

### Scanner (`src/scanner/*`)

- The self-scan failed with five critical false positives from its own docs and
  fixtures. `FS-INF-002` now only applies to files where that line is executed
  (Dockerfiles, shell scripts, CI/IaC YAML, Makefiles), and the code-injection
  and dangerous-command rules skip test and fixture paths while the secrets
  rules still apply there. A test runs the CLI over this repo and requires zero
  critical or high findings.
- `.gitignore` globs like `dist/**` and `**/*.min.js` were ignored, and a user
  config replaced the defaults, so `.git` got scanned. The walker compiles real
  globs and merges user patterns with the defaults, and a `!pattern` removes a
  default (for example `!coverage`).
- OSV severity called any advisory with a severity array `high` and never
  `critical`. CVSS v3.0/v3.1 base scores are now computed from the vector and
  mapped properly; explicit `database_specific`/`ecosystem_specific` labels are
  used when there is no vector.
- The semgrep adapter ran `--config auto`, which uploads code to Semgrep, inside
  a tool documented as offline. It now needs a local rule file, and `--config
  auto` needs an explicit `--semgrep-remote-registry`.

### CLI and reporters

Unknown `--format` made the reporter return `undefined` and the write threw. The
reporter now throws a clear error and the CLI validates the format up front
(exit 2 with the supported list). Added `--version`. `check-call` uses the
DNS-aware evaluation. Added `mcp-pin`. SARIF `informationUri` points at the real
repo instead of a 404.

### Repo and docs

- `LICENSE` added: MIT, Fasil Shaik, 2026, matching package.json.
- `SECURITY.md`: GitHub private security advisories as the only reporting route
  and no email address, plus what the audit log does and does not prove, the
  test-path split, the per-process rate-limit limitation, and a corrected
  "offline" claim (`--osv`, `--ai`, `--semgrep-remote-registry`, `semanticCheck`
  and the `/mcp` proxy all make outbound calls).
- `docs/superpowers/` removed. The plan was a task tracker for finished work (22
  unticked boxes) and the spec was stamped draft pending approval. The useful
  design content is now `docs/DESIGN.md`, with the encoding fixed (the original
  had a UTF-8 BOM and nine mangled em dashes).
- `README.md` now says what enforces and what only advises, documents `--osv`,
  `--adapters`, `--ai`, `--baseline`, `mcp-stdio`, `mcp-pin`, the dashboard, the
  MCP proxy limits, pinning, the semantic check, the audit guarantee, the
  fair-usage limits, the GitHub Action and the full config reference, and has a
  "Limits worth knowing" section.
- `action.yml` uploads its SARIF with `github/codeql-action/upload-sarif` and
  declares `sarif-file`, `html-file` and `exit-code` outputs.
- `package.json` has `repository`, `homepage`, `bugs`, `author`, `keywords` and
  `files`.

## What I deliberately did not change

- **No new runtime dependencies.** Everything uses Node built-ins. Still zero
  runtime deps, as the project claims.
- **Project scope.** No new rule packs, no new reporters, no database, no hosted
  anything.
- **The synchronous `evaluateRequest()` API.** It still exists for in-process
  callers, but it cannot resolve DNS, so it only sees IP literals and local
  hostnames. That is documented in its doc comment and in the README; the
  gateway and `check-call` use `evaluateRequestAsync()`.
- **How path traversal is scoped.** Traversal segments are checked in every
  non-content string at any depth (any key name); absolute-path and symlink
  checks apply to path-named keys and `file://` values. Content-shaped keys
  are exempt: scanning file contents for `..` would deny legitimate writes
  whose contents mention a relative import.
- **`docs/DESIGN.md` wording.** I kept the original design content rather than
  rewriting it, so the history of the decisions stays readable.
- **Nothing outside this repo.**

## Decisions taken

The four open questions from the review, plus push access, were settled on
2026-12-30. Recorded here so they do not reappear as open later.

1. **Push access.** A fine-grained token `fairshield-agent-push` was created on
   your account, scoped to `fasil-shaik/fairshield` only, Contents read and
   write, Metadata read, expiring 30 Dec 2027. It is in the vault as "GitHub PAT
   (Fasil fairshield)". Delete it when you no longer want it.
2. **SECURITY.md reporting route: GitHub advisories only, no email address.**
   A personal address on a public repo collects spam. SECURITY.md now says the
   advisory link is the private route and that a public issue is not.
3. **Test directories: scanned, for secrets only.** A secret committed in a test
   is still a leaked secret, so the secrets rules apply to test and fixture
   paths. The code-injection and dangerous-command rules skip those paths,
   because a test that exercises a rule has to contain the pattern it tests.
   README and SECURITY.md both say this. The self-scan stays clean: the test
   fixtures that carry literal fake keys mark those lines with
   `fairshield-ignore`.
4. **Semgrep: offline by default, unchanged.** It runs only with a local
   `fairshield-semgrep.yml` or `.fairshield/semgrep.yml`. `--config auto`, which
   uploads code to Semgrep, needs the explicit `--semgrep-remote-registry` flag,
   documented in the README scan options and in the SECURITY.md network section.
5. **Shared rate-limit store: out of scope.** Limits are per process (state
   persists to `rate-limit-state.json` beside the audit log, so a restart does
   not reset them, but two processes do not share a budget). README and
   SECURITY.md state it as a known limitation.

## Pull request #1

There was one open PR when I checked: #1 "fix: harden FairShield against 16
review flaws", branch `fix/security-hardening-16-flaws`, one commit, 25 files,
+968/-238, 44 tests, mergeable clean, body says "Pushed by: fasi + muse (munna)".
It fixes a different list (Muse's own 16 flaws) that overlaps about eight of the
29 items you gave me.

It is now merged into `main` (commit `ced139a`), so GitHub shows the PR as
merged and nothing in it was lost or duplicated.

**What it covered properly, so I dropped my version:** item 1 (nested args and a
`src` key are checked, plus symlink and realpath escapes I did not have), item 3
(`fcbank.example.com` and `fdic.gov` no longer blocked), item 11 (JWT, Stripe,
Slack, Google, bearer and generic redaction, wider prompt-injection phrases, and
it also redacts report output), item 16 (MIT LICENSE). Its extra work is kept
too: `agent add`/`agent list`, strict config validation, fail-closed unknown
agents, per-agent audit isolation, and a persisted rate limiter.

**What it half covered, extended rather than replaced:**

| Item | What it had | What I added |
| --- | --- | --- |
| 2 SSRF | URLs mid-string, decimal/hex/octal IPs, bare hosts | DNS resolution: `detectSSRFAsync` resolves every hostname and checks each address; `evaluateRequestAsync` is used by the gateway and `check-call`. Its own `detectSSRF` stays synchronous and cannot resolve |
| 4 Audit log | Head sidecar, seq continuity, locking, fsync | A missing log now fails verification, and `FAIRSHIELD_AUDIT_KEY` switches the chain and head to HMAC-SHA-256 |
| 6 Audit reads | Per-agent isolation | An admin role: admin reads every entry and the chain verdict, an agent reads only its own |
| 8 Fair usage | Limiter persisted across restarts | `peek()` plus charge-after-checks, so a denied call never consumes quota |
| 10 Commands | More patterns, including a base64 pipe | Decoding before matching (quotes, escapes, percent, recursive base64) and a `/dev/tcp` reverse-shell pattern |

**Conflict notes.** His strict config validation rejects unknown keys, so my new
keys (`mcpToolPins`, `semanticCheck`, `upstreamTimeoutMs`,
`maxUpstreamResponseBytes`, `maxMcpLineBytes`, and agent `role`) were added to
his allowlist with real validation, not by loosening it. His fail-closed unknown
agents are kept as the default; my tests register agents instead of asking for a
looser default.

## Inspection fixes (branch `fix/inspection-flaws-10`)

A follow-up inspection of `main` at `d5f2ce6` (baseline verified by running it:
72 tests / 14 files, self-scan exit 0 with 0 critical/high — the earlier
"59 tests" claim was stale) found ten remaining flaws. `1a7ec8b` had already
fixed the double audit entry and the MCP upstream redirect; the rest are fixed
on this branch, each with a regression test in
`tests/gateway/inspection-fixes.test.ts` (82 tests / 15 files total):

1. **Audit HMAC verification was broken** — the head MAC was computed without
   `macAlg` on write and with it on verify, so a legitimate keyed log failed.
   Both sides now MAC the same canonical head; a keyed verify against an
   unkeyed log also fails.
2. **Deleting only the audit anchor verified as intact.** A missing head
   record now fails verification and refuses startup/recording.
3. **Semantic deny still consumed quota** (one audit entry was already fixed).
   Charging is deferred until the semantic verdict allows the call.
4. **MCP methods other than `tools/call`/`resources/read` were forwarded
   unguarded**, and `resources/read` redaction was not forwarded. Every method
   is now guarded/charged/audited in both the HTTP proxy and the stdio
   wrapper, and redacted params are forwarded for all methods.
5. **Dashboard session cookie authenticated every endpoint**, with no logout
   and unbounded sessions. It now scopes to `GET /dashboard` + admin
   `GET /api/audit`, `POST /dashboard/logout` revokes it, and live sessions
   are capped at 100 (oldest evicted).
6. **SSRF fail-open edges**: hostnames past the 16-host cap were ignored and
   DNS failures were allowed. Both now block, as does an empty resolution.
   IPv6 classification is a real parser covering multicast, site-local,
   discard, documentation, Teredo, ORCHID, 6to4, NAT64 (incl. local-use),
   SRv6 and v4-mapped forms. TOCTOU between resolution and fetch remains a
   documented limit.
7. **Path traversal under unlisted keys** (`location`, `uriPath`, arbitrary
   names) was missed. Traversal segments are now checked in every non-content
   string; path-key matching is suffix/prefix aware; `file://` values get
   absolute-path checks. (This also fixed `file://` URIs being misread as
   bare SSRF hosts.)
8. **Semantic-check fetch followed redirects.** It now sends
   `redirect: 'error'`, like the MCP upstream fetch.
9. **`/api/audit` crashed on a corrupt line and returned the whole log.** It
   now answers 500 with the verification verdict (admin) and paginates via
   `?limit=&offset=` with `total` in the response. A top-level handler guard
   turns any other handler failure into a 500 instead of a hang.
10. **Docs drift**: README gained the gateway/session/MCP/semantic/config
    coverage it was claimed to have; SECURITY.md no longer claims a log id,
    and its rate-limit/audit statements match the code; this file's stale
    claims are corrected above.

Remaining limits, unchanged: pattern-based scanner (no AST/taint), heuristic
detectors (not a sandbox), synchronous library SSRF cannot resolve DNS,
DNS-rebinding TOCTOU inside fetching tools, per-process rate limits, and an
attacker who can rewrite both audit files (plus the HMAC key, if set) can
forge history — ship logs off-box.

---

## Phase 3 & Adoption Hardening

- **SBOM & License Scan (`fairshield sbom`, `scan --licenses`):** CycloneDX 1.5 JSON SBOM supporting `package-lock.json`, `package.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 & Berry), `requirements.txt` (extras, PEP 508 markers, `-e` editable & direct URLs), and `go.mod`. Per-file `FS-LIC-003` missing-license summaries and `LGPL` (`low`) / `GPL`/`AGPL` (`medium`) license checks.
- **Terraform & Helm IaC (`FS-IAC-001`–`005`):** Comment-stripped `.tf` parsing for inline `ingress { ... }`, standalone `aws_security_group_rule` / `aws_vpc_security_group_ingress_rule` (`cidr_ipv4`/`cidr_ipv6`), and `variable` defaults (resolving `var.<name>`), ignoring `egress`.
- **Git History & Staged Pre-Commit (`--git-history`, `--staged`, `fairshield hook install`):** Scans `git log --all -p` (diffs + commit messages); `--staged` extracts exact `git show :file` index blobs and fails cleanly outside git repos.
- **Human Approval Gate (`requireApprovalTools`, `/v1/approvals`):** Strictly validated in `fairshield.config.json`, SHA-256 bound to canonical `(agentId, tool, args)`, TTL-expiring, capped at 1000 pending/approved entries, with redacted `args` shown to admins.
- **Exfiltration & Runtime MCP Shadowing:** `detectDataExfiltration` aggregates split-arg payloads and validates full PNG/JPEG/GIF/WebP magic bytes + trailer/chunk sizes without any mime-hint bypass; `tools/list` shadowing is checked across all cached upstreams and in `mcp-stdio`.
- **Opt-in AI Advisory Layer (`--ai`, `analyzeToolPoisoningWithAi`, `analyzeResponseInjectionWithAi`):** Supports local Ollama or BYO OpenAI-compatible API key; suggests fixes only (never auto-fixes, never overrides deterministic `deny`), with secret redaction before prompts leave the machine.
- **Webhooks & npm Readiness:** Slack/Discord `alertWebhookUrl` / `--webhook`, and `npm pack --dry-run` verified (`package.json` `0.2.1`).
