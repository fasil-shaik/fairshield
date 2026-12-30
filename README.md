# FairShield

**Open-source, tech-agnostic security scanner, org reporter, and AI agent fair-usage & anti-exploitation gateway.**

FairShield has two layers, both with zero runtime dependencies:

1. **Scanner & reporter** (`fairshield scan` / `fairshield report`) finds leaked secrets, injection patterns, insecure Dockerfiles/CI/manifests and overprivileged AI/MCP configs in any language, and reports as **SARIF 2.1.0**, **JSON**, **Console** or **HTML**.
2. **Agent gateway** (`FairShieldGuard` / `fairshield guard`) authenticates agents with per-agent bearer tokens (constant-time SHA-256 comparison), blocks path traversal, dangerous shell commands and SSRF, redacts secrets and prompt-injection payloads, enforces per-agent fair-usage quotas, and writes a tamper-evident audit log.

## What enforces and what advises

This distinction matters more than any feature list:

| Surface | What it does | Does it stop anything? |
| --- | --- | --- |
| `POST /mcp` proxy | Evaluates each JSON-RPC call, then forwards it upstream only if allowed | **Yes.** A denied call never reaches the upstream server |
| `POST /v1/evaluate` | Returns a verdict (`allow` / `deny` / `redact` / `rate_limit`) for a call the caller is about to make | **No.** The caller must honour the verdict |
| `fairshield mcp-stdio` | Wraps a stdio MCP server between client and server | **Yes.** Denied calls are answered with a JSON-RPC error |
| `fairshield check-call` | Prints a verdict for one call, for testing policy | **No.** It is a dry run |
| `fairshield scan` / `report` | Finds and reports issues | **No.** It reports, it does not fix or block |
| Chrome extension | Scans the page in the browser | **No.** It warns |

Nothing here is a sandbox. The detectors are heuristics (see [Limits](#limits-worth-knowing) below). Use FairShield to catch the common cases and to keep an audit trail, not as the only thing between an agent and your infrastructure.

## Quickstart

```bash
npm install
npm test
npm run build

# Write a fairshield.config.json with defaults
node dist/cli/index.js init .

# Scan a repository
node dist/cli/index.js scan . --format sarif --output fairshield.sarif
node dist/cli/index.js scan . --format html  --output fairshield-report.html

# Re-render a JSON or SARIF report
node dist/cli/index.js report --input fairshield.sarif --format html --output report.html

# Start the HTTP / MCP gateway
node dist/cli/index.js guard .

# Evaluate one call locally (no server)
node dist/cli/index.js check-call --agent worker-1 --tool read_file --args '{"path":"src/app.ts"}'

# Verify an audit log
node dist/cli/index.js verify-audit .fairshield/audit.jsonl

node dist/cli/index.js --version
```

Requires Node.js 24+.

## Commands

| Command | Purpose |
| --- | --- |
| `fairshield init [dir]` | Create `fairshield.config.json` |
| `fairshield scan [dir]` | Scan a tree; `--format console\|json\|sarif\|html`, `--output <file>` |
| `fairshield report --input <file>` | Re-render a JSON or SARIF report |
| `fairshield check-call --agent --tool --args` | Print the verdict for a single call |
| `fairshield guard [dir]` | Start the HTTP/MCP gateway |
| `fairshield mcp-stdio [--dir .] [--agent id] -- <command>` | Wrap a stdio MCP server |
| `fairshield mcp-pin --url <mcp-url>` | Print tool pins to paste into the config |
| `fairshield verify-audit [file]` | Verify the audit log chain and head anchor |
| `fairshield --version` | Print the version |

### Scan options

| Flag | What it does |
| --- | --- |
| `--format <fmt>` | `console` (default), `json`, `sarif`, `html`. An unknown value exits 2 with the supported list |
| `--output <file>` | Write the report to a file instead of stdout |
| `--osv` | Also query the OSV.dev advisory database for `package.json` dependencies. **Network call** |
| `--adapters semgrep,trivy,gitleaks` | Run external scanners if they are installed. Missing binaries are a warning, not a failure |
| `--semgrep-remote-registry` | Let Semgrep fetch hosted rules (`--config auto`). **Uploads code to Semgrep.** Off by default; without this flag Semgrep only runs with a local `fairshield-semgrep.yml` or `.fairshield/semgrep.yml` |
| `--ai [--ai-provider ollama\|openai] [--ai-url URL] [--ai-model NAME]` | Triage findings with a model. Defaults to a local Ollama at `http://127.0.0.1:11434`; `openai` uses `https://api.openai.com` and reads `FAIRSHIELD_AI_API_KEY`. Secrets are redacted from the context before it is sent. **Network call** |
| `--baseline <file>` | Hide findings already recorded in a baseline |
| `--update-baseline <file>` | Write the current findings as the baseline |

Inline suppressions are supported: put `fairshield-ignore` or `fairshield-ignore: FS-SEC-001` on the line, or the line above it.

Exit code is 1 when a finding at or above `scanner.failOnSeverity` (default `high`) is present, 2 for a usage error, 0 otherwise.

## Gateway

```bash
node dist/cli/index.js guard .
# FairShield Gateway listening on http://127.0.0.1:7433
```

Endpoints:

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /healthz` | none | Liveness |
| `POST /v1/evaluate` | agent bearer token | Verdict for one tool call |
| `POST /mcp?upstream=<key>` | agent bearer token | MCP JSON-RPC 2.0 reverse proxy |
| `GET /api/audit` | admin token (all entries + chain verdict) or agent token (own entries only) | Audit log |
| `GET /dashboard` | admin session | HTML audit dashboard |
| `POST /dashboard/session` | admin token in a form post | Sets the dashboard session cookie |

Identity is always taken from the bearer token; a caller-supplied `agentId` in the body is ignored. Agents are configured in `fairshield.config.json` with the SHA-256 of their token, never the token itself:

```json
{
  "gateway": {
    "agents": [
      { "agentId": "worker-1", "tokenHashSha256": "<sha256 of the token>", "role": "agent" },
      { "agentId": "secops",   "tokenHashSha256": "<sha256 of the token>", "role": "admin" }
    ]
  }
}
```

`role: "admin"` can read the whole audit log and open the dashboard. Agents with no `role` (or `role: "agent"`) can only read their own entries. Generate a hash with:

```bash
node -e "console.log(require('node:crypto').createHash('sha256').update('my-token').digest('hex'))"
```

### Dashboard

`GET /dashboard` is gated. Open it, paste an admin agent token into the sign-in form, and the server sets an `HttpOnly`, `SameSite=Strict` session cookie (one hour). The page then reads `/api/audit` with that cookie. Requests without an admin token or session get the sign-in page with a 401. The page uses `textContent` only, so audit content cannot inject markup.

### MCP proxy

`POST /mcp?upstream=<key>` forwards JSON-RPC to the upstream configured under `gateway.upstreams[key]` after policy checks, and inspects the response before returning it. Two hard limits apply to every upstream call:

- `gateway.upstreamTimeoutMs` (default 30000) - the call is aborted after this long.
- `gateway.maxUpstreamResponseBytes` (default 5 MiB) - a larger response is refused instead of buffered.

### MCP tool pinning

Tool poisoning changes a tool's description or schema after you approved it. Pin the definitions and the proxy will refuse anything that moved:

```bash
# Read tools/list from the upstream and print the pins
node dist/cli/index.js mcp-pin --url http://127.0.0.1:9000/mcp
```

```json
{
  "gateway": {
    "mcpToolPins": {
      "default": { "fetch_info": "<sha256 of the tool definition>" }
    }
  }
}
```

With pins configured for an upstream, `tools/call` for an unpinned tool is refused, and a `tools/list` whose definitions no longer match the pins is answered with an error instead of the poisoned list. `fairshield mcp-stdio` does not do pinning (it has no upstream config to read); use the HTTP proxy for that.

### Semantic check

Optional, off by default. Point the gateway at an endpoint that answers `{"block": true|false, "reason": "..."}` for `{agentId, tool, args}`:

```json
{ "gateway": { "semanticCheck": { "url": "http://127.0.0.1:8088/check", "timeoutMs": 2000 } } }
```

The semantic check can only escalate an allowed call to `deny`. It can never override a deterministic deny, and if the endpoint is unreachable the call is allowed (the check is advisory, and a broken sidecar should not take the gateway down).

### stdio MCP wrapper

```bash
node dist/cli/index.js mcp-stdio --agent worker-1 -- npx -y some-mcp-server
```

Client requests pass through the same detectors; responses are inspected for secrets and injection payloads. Lines larger than `gateway.maxMcpLineBytes` (default 1 MiB) are dropped with a JSON-RPC error rather than buffered.

### Audit log

Every verdict is appended to `gateway.auditLogPath` (default `.fairshield/audit.jsonl`) as one JSON line, hash-chained to the previous line, with a head anchor next to it (`audit.jsonl.head.json`) recording the log id, the expected entry count and the tail hash.

```bash
node dist/cli/index.js verify-audit .fairshield/audit.jsonl
```

- An edited line, a reordered line, a sequence gap, a foreign log id or a changed `prevHash` fails verification and names the line.
- Deleting lines from the end fails verification, because the entry count no longer matches the anchor.
- A missing log, or a missing anchor, fails verification: absence of evidence is not evidence of integrity.
- Set `FAIRSHIELD_AUDIT_KEY` to switch the chain and the anchor to HMAC-SHA-256, so entries cannot be forged without the key.

What this does **not** prove: an attacker who can rewrite the log *and* the anchor together can produce a consistent shorter log. The chain and anchor detect tampering by anyone who cannot write both files, and detect truncation whenever the anchor survives. Anchor the log somewhere else (ship it, or keep the anchor read-only) if you need more. See [SECURITY.md](SECURITY.md).

Unauthenticated requests are logged too, but capped: 20 entries per client address and 200 per minute in total, after which they are dropped and counted instead of written. Otherwise anyone who can reach the port could grow the log without limit.

### Fair-usage limits

Per-agent request and budget quotas are enforced with a sliding window (`gateway.rateLimit`, overridable per agent). Two honest limits:

- **In memory, per process.** A restart resets every quota, and two gateway processes do not share one budget. Put a shared limiter in front if you run a fleet.
- **Denied calls are not charged.** Quota is consumed only for calls that will actually run, so a caller cannot burn its own budget with blocked requests, and blocked requests do not count against a legitimate agent's window.

## Chrome extension

An unpacked Manifest V3 extension lives in [`extension/`](extension/) with two modes:

- **Page Scan (offline):** scans the active tab for exposed AWS/GitHub/private-key secrets, prompt-injection markers, inline `eval()` / `innerHTML =` sinks, and private/metadata SSRF links.
- **Gateway Guard:** talks to your local `fairshield guard` server (`/healthz` and `POST /v1/evaluate`) with a bearer token stored in `chrome.storage.local`.

Load it via `chrome://extensions` -> **Developer mode** -> **Load unpacked** -> select `extension/`.

## GitHub Action

`.github/workflows`-style usage:

```yaml
name: Security scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # required to upload SARIF
jobs:
  fairshield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: fasil-shaik/fairshield@main
        with:
          path: .
          sarif-output: fairshield.sarif
          html-output: fairshield-report.html
```

The action builds FairShield, scans, writes SARIF and HTML, uploads the SARIF to GitHub code scanning, and fails the job when the scan fails.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Directory to scan |
| `sarif-output` | `fairshield.sarif` | SARIF output path |
| `html-output` | `fairshield-report.html` | HTML output path |
| `osv` | `false` | Query OSV advisories |
| `adapters` | empty | Comma-separated external adapters |
| `upload-sarif` | `true` | Upload SARIF to GitHub code scanning |

| Output | Meaning |
| --- | --- |
| `sarif-file` | Path of the SARIF file |
| `html-file` | Path of the HTML report |
| `exit-code` | Scan exit code (`0` clean, `1` findings at or above the threshold) |

## Configuration

`fairshield.config.json` (all fields optional; defaults shown):

```json
{
  "version": 1,
  "scanner": {
    "enabledPacks": ["secrets", "code-injection", "infra-manifests", "ai-mcp"],
    "maxFileSizeBytes": 1048576,
    "ignorePatterns": [".git", "node_modules", "dist", "tests", "fixtures"],
    "failOnSeverity": "high"
  },
  "gateway": {
    "port": 7433,
    "host": "127.0.0.1",
    "allowedRoots": ["/absolute/path/to/project"],
    "blockPathTraversal": true,
    "blockDangerousCommands": true,
    "blockSSRF": true,
    "redactSecrets": true,
    "promptInjectionAction": "redact",
    "rateLimit": { "maxRequests": 60, "windowMs": 60000, "maxBudgetPerWindow": 1000 },
    "agents": [],
    "upstreams": {},
    "auditLogPath": ".fairshield/audit.jsonl",
    "mcpToolPins": {},
    "upstreamTimeoutMs": 30000,
    "maxUpstreamResponseBytes": 5242880,
    "maxMcpLineBytes": 1048576
  }
}
```

Ignore patterns are **merged** with the built-in defaults, never replaced, so a config cannot accidentally start scanning `.git` or `node_modules`. Globs work (`dist/**`, `**/*.min.js`), and a pattern starting with `!` removes a default (`!tests` re-enables scanning test directories).

## Limits worth knowing

- **Heuristics, not a sandbox.** Dangerous-command detection normalises and decodes (quotes, escapes, base64, percent-encoding) before matching a pattern list. A determined attacker can still write a command it does not recognise. Do not treat it as a shell sandbox.
- **Redaction is pattern-based.** AWS, GitHub, Stripe, Slack and Google keys, JWTs, private keys, bearer tokens and `password=`-style forms are covered. A bespoke secret format is not.
- **Prompt-injection detection** matches instruction-override, system-marker and exfiltration phrasing. Paraphrases get through; the redaction is a warning, not a guarantee.
- **SSRF checks resolve DNS** in the HTTP gateway and in `check-call`, and refuse any hostname that resolves into a private, loopback, link-local, CGNAT or metadata range. The synchronous `evaluateRequest()` API cannot resolve DNS; it only sees IP literals and local hostnames, so use `evaluateRequestAsync()` when you can await.
- **Path traversal** is checked across every string in the argument tree, with content-shaped fields (`content`, `body`, `text`, `code`, ...) exempt because a `..` inside a file's contents is not a traversal. Absolute paths are checked against `allowedRoots` for path-named keys only.
- **Scanning is pattern-based.** No cross-file dataflow analysis, so multi-step vulnerabilities are out of scope.
- **Offline by default.** Scanning and the gateway make no network calls unless you pass `--osv`, `--ai` or `--semgrep-remote-registry`, or configure `semanticCheck`.

## License

MIT. See [LICENSE](LICENSE).
