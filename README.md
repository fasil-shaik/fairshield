# FairShield

**Open-source, tech-agnostic security scanner, org reporter, and AI agent fair-usage & anti-exploitation gateway.**

FairShield gives organizations two integrated layers of defense with zero runtime dependencies:
1. **Tech-Agnostic Security Scanner & Org Reporter (`fairshield scan` / `fairshield report`):** Finds leaked secrets (AWS, GitHub, JWT, Slack, OpenAI/Anthropic, Stripe, Google, registry tokens, private keys, generic passwords), injection/safety bugs across **JS/TS, Python, PHP, Java, Shell, Ruby, Go, Rust, and C/C++**, insecure Dockerfiles/CI/Terraform/Helm/`php.ini`/`Cargo.toml`/`web.xml`, runtime CVE versions (PHP2Shell `CVE-2026-109618`/`109619`, EOL Node/Java), and overprivileged AI/MCP configs—outputting **SARIF 2.1.0**, **JSON**, **Console**, and **HTML** reports. Found secrets are **redacted in every snippet and report format**.
2. **Agent Fair-Usage & Anti-Exploit Gateway (`FairShieldGuard` / `fairshield guard`):** Authenticates agents via per-agent Bearer <redacted> (constant-time SHA-256), **fails closed for unknown agents**, blocks path traversal (including nested args and symlink escapes), dangerous shell commands, and SSRF (including embedded URLs and decimal/hex/octal IPs), redacts secrets and prompt-injection payloads, enforces per-agent sliding-window quotas that survive restarts, and writes a **SHA-256 hash-chained** audit log with a head record so tail truncation is detectable (including rejected `401` auth attempts). Each agent can only read its own audit entries; an `admin` agent reads all entries plus the chain verdict.

## Quickstart

### Zero-Install via `npx` (npm)

```bash
# Scan any directory with zero local setup (Node >= 24)
npx fairshield scan .

# Show all commands & options
npx fairshield --help

# Initialize config, generate SBOM, or start the gateway
npx fairshield init .
npx fairshield sbom . --output sbom.cdx.json
npx fairshield guard .
```

### From Source

```bash
npm install
npm test
npm run build

# Initialize fairshield.config.json
node dist/cli/index.js init .

# Register an agent (prints its Bearer <redacted> once; only the SHA-256 hash is stored)
node dist/cli/index.js agent add worker-1
node dist/cli/index.js agent list

# Scan any repository (console, json, sarif, html; optional --osv, --git-history, --licenses)
node dist/cli/index.js scan . --format sarif --output fairshield.sarif

# Generate a CycloneDX 1.5 JSON SBOM (supports npm, pnpm, yarn, Python, Go)
node dist/cli/index.js sbom . --output sbom.cdx.json

# Install git pre-commit hook to block secrets/injections before committing
node dist/cli/index.js hook install .

# Render an HTML report from FairShield JSON or SARIF 2.1.0
node dist/cli/index.js report --input fairshield.sarif --format html --output fairshield-report.html

# Start the HTTP/MCP gateway
node dist/cli/index.js guard .

# Evaluate a single agent tool call locally (agent must be registered first)
node dist/cli/index.js check-call --agent worker-1 --tool read_file --args '{"path":"src/app.ts"}'

# Wrap an MCP stdio server with FairShield policy
node dist/cli/index.js mcp-stdio --agent worker-1 -- <mcp-server-command>

# Verify tamper-evident audit log (chain + sequence + head record)
node dist/cli/index.js verify-audit .fairshield/audit.jsonl
```

Config is validated strictly: unknown keys, invalid severities, empty `allowedRoots`, malformed agent token hashes, and non-positive rate limits are rejected with a precise error instead of silently weakening a control. Unknown agents are denied by default; set `gateway.allowUnknownAgents: true` only for local experiments.

## Gateway details

- **Endpoints:** `GET /healthz`, `POST /v1/evaluate`, `POST /mcp?upstream=<name>`, `GET /v1/approvals` (admin), `POST /v1/approvals/:id/approve` (admin), `POST /v1/approvals/:id/deny` (admin), `GET /dashboard`, `POST /dashboard/session`, `POST /dashboard/logout`, `GET /api/audit?limit=200&offset=0` (limit 1–1000; response carries `total`, `limit`, `offset`).
- **Human Approval Gate:** Tools listed in `gateway.requireApprovalTools` (or per-agent `requireApprovalTools`) return HTTP `202` (`decision: "require_approval"`, `approvalId`). Each `approvalId` is cryptographically bound to `(agentId, tool, args)` with a configurable TTL (`approvalTtlMs`, default 5 minutes) and must be approved by an `admin` before re-submitting with `approvalId`.
- **Dashboard sessions:** Only an `admin` agent token can sign in. The session cookie (`HttpOnly`, `SameSite=Strict`, 1 hour, at most 100 live sessions, oldest evicted) authenticates **only** `GET /dashboard` and admin `GET /api/audit` — never `/v1/evaluate` or `/mcp`, which always require a bearer <redacted>. `POST /dashboard/logout` revokes the session.
- **MCP proxy:** Every JSON-RPC method (`tools/call`, `resources/read`, `prompts/get`, `tools/list`, `initialize`, ...) is guarded, charged against quota and audited; redacted arguments are what gets forwarded. The same applies to the `mcp-stdio` wrapper (synchronous detectors, no DNS). If an agent has `allowedTools`, MCP method names other than the tool name in `tools/call` must be listed too.
- **Tool pins:** `gateway.mcpToolPins` (generate with `fairshield mcp-pin --url <mcp-url>`) refuses unpinned `tools/call`s and a `tools/list` whose definitions changed since pinning.
- **Semantic check:** `gateway.semanticCheck: { url, timeoutMs }` posts each deterministically-allowed call to your endpoint; it can only escalate allow → deny, never override a deterministic deny. A semantic deny writes one audit entry and does not consume quota. If the endpoint cannot answer (including a refused redirect), the call is allowed — treat the endpoint as advisory, not a gate.
- **Upstream limits:** `gateway.upstreamTimeoutMs` (default 10000), `gateway.maxUpstreamResponseBytes` (default 5 MiB), `gateway.maxMcpLineBytes` (default 1 MiB, stdio).
- **Fair usage:** Sliding-window per-agent quotas. Denied calls (deterministic or semantic) do not consume quota. State persists in `rate-limit-state.json` beside the audit log, so quotas survive restarts; it is still per-process — two gateway processes do not share a budget.
- **Scan options:** `--staged` (scans exact `git show :file` staged index content; fails cleanly outside a git repo), `--osv` (network), `--git-history` (scans commit diffs & messages across all branches), `--licenses` (flags copyleft/restricted SPDX licenses + per-file missing-license summary), `--webhook <url>` (Slack/Discord alert), `--rules <file.json>` (Policy-as-Code custom regex rules), `--adapters semgrep,trivy,gitleaks` (Semgrep is offline by default and needs a local rule file; `--semgrep-remote-registry` uploads code to Semgrep), `--ai [--ai-provider ollama|openai] [--ai-url <url>] [--ai-model <name>] [--ai-allowed-hosts h1,h2]`, `--baseline <file>` / `--update-baseline <file>`. Built-in packs also include Terraform/Helm IaC rules (`FS-IAC-001`–`005`) and cross-server MCP tool shadowing (`FS-MCP-004`, also checked at runtime across cached `tools/list` upstreams and in `mcp-stdio`).
- **GitHub Action:** `action.yml` runs the scan, emits SARIF + HTML, uploads SARIF to code scanning, and exposes `sarif-file`, `html-file` and `exit-code` outputs.

## Config reference (`gateway`)

`port`, `host`, `allowedRoots`, `blockPathTraversal`, `blockDangerousCommands`, `blockSSRF`, `redactSecrets`, `promptInjectionAction` (`allow|redact|deny`), `rateLimit { maxRequests, windowMs, maxBudgetPerWindow? }`, `agents [{ agentId, tokenHashSha256, role?, allowedTools?, deniedTools?, requireApprovalTools?, rateLimit? }]`, `allowUnknownAgents`, `upstreams { <name>: { url, headers? } }`, `auditLogPath`, `requireApprovalTools`, `approvalTtlMs`, `alertWebhookUrl`, `aiResponseCheck { provider?, endpoint?, model?, allowedHosts? }`, `mcpToolPins`, `semanticCheck { url, timeoutMs }`, `upstreamTimeoutMs`, `maxUpstreamResponseBytes`, `maxMcpLineBytes`. Unknown keys are rejected.

## Chrome Extension (Manifest V3)

An unpacked Manifest V3 extension lives in [`extension/`](extension/) with two modes:
- **Page Scan (offline):** Scans the active tab for exposed AWS/GitHub/JWT/Slack/AI-provider secrets, prompt-injection markers, inline `eval()` / `innerHTML =` sinks, and private/metadata SSRF links. Snippets are secret-redacted.
- **Gateway Guard:** Connects to your local `fairshield guard` server (`/healthz` and `POST /v1/evaluate`) using a Bearer <redacted> from `fairshield agent add`, stored in `chrome.storage.local`.

Load it in Chrome via `chrome://extensions` → **Enable Developer mode** → **Load unpacked** → select the `extension/` folder.

## Sample Vulnerable App (Verification Fixture)

An intentionally vulnerable 9-language sample app (PHP, Java, Shell, Ruby, Go, Rust, C, JS, Python + `Dockerfile`, `php.ini`, `mcp_config.json`, plus 5 safe control files) lives in [`examples/vulnerable-app/`](examples/vulnerable-app/) (**do not deploy**; excluded from repo self-scans via `fairshield.config.json`):

```bash
node dist/cli/index.js scan examples/vulnerable-app --format console
```

Compare your output against [`examples/vulnerable-app/EXPECTED.md`](examples/vulnerable-app/EXPECTED.md) (`53` caught, `0` missed, `0` false positives on `safe/`).

## Scope & Limitations

FairShield is an offline, deterministic, zero-dependency baseline:
- **Pattern & structural scanning only:** Regex/heuristic static scanning without cross-file AST/taint analysis, so multi-step data-flow vulnerabilities (e.g., broken access control, indirect XXE/deserialization) are out of scope. Use the semgrep/trivy/gitleaks adapters and OSV lookups (`--adapters`, `--osv`) for deeper coverage.
- **Test & seed-data noise:** Static rules will flag hardcoded passwords or challenge fixtures under `test/` or `data/` unless excluded via `scanner.ignorePatterns` in `fairshield.config.json`.
- **AI triage display filtering:** `--ai` triage `suggestedPatch` and `reason` sanitization is **best-effort display filtering** only; FairShield never auto-applies AI-suggested patches.
- **Dockerfile & git-history limits:** `Dockerfile` `ARG`/`ENV` expansion handles static in-file defaults, not external `--build-arg` overrides. `git-history` loads `git log -p` up to `maxBuffer` (50 MB) and will fail on huge repos with larger diffs.
- **Gateway SSRF & rate-limit scope:** Blocks localhost/private/metadata targets including decimal/hex/octal IPs, IPv4-mapped/NAT64/6to4/Teredo IPv6 forms, and embedded URLs. The async path (HTTP gateway, `check-call`) resolves every hostname and fails closed when a name cannot be resolved or too many hostnames are presented; the synchronous library path cannot resolve DNS. DNS-rebinding TOCTOU between check and fetch still requires enforcement in the fetching tool. Rate limits are per-process in memory. FairShield's own upstream MCP and semantic-check fetches refuse redirects; the MCP upstream timeout is `gateway.upstreamTimeoutMs` (default 10s).
- **Path scope:** Traversal segments (`../`, `..\\`, `....//`, UNC, `~/`, null bytes, invisible/format/variation-selector chars, overlong `%c0%ae`, and fullwidth percent encodings) and sensitive OS/dotfile paths (`/etc/*`, `/proc/*`, `C:\Windows\*`, `/.env`, `/.ssh`) are blocked in every non-content string at any depth, including unlisted key names; relative `..` segments that stay strictly inside `allowedRoots` (e.g. `a/../b.txt`) are permitted, while general absolute-path and symlink-escape checks apply to path-named keys and `file://` values. Content-shaped keys (`content`, `body`, `text`, `code`, `sql`, ...) are exempt so file contents mentioning `..` are not denied.
- **Audit head record:** Tail truncation and a missing head record are detected against `.fairshield/audit.jsonl.head.json`; set `FAIRSHIELD_AUDIT_KEY` to switch the chain and head to HMAC-SHA-256. An attacker who can rewrite both files (and holds the key, if set) can still forge history—ship audit logs to append-only storage for strong guarantees.
- **Separate future items (not implemented in core CLI):** Live secret verification, memory/RAG runtime adapters, dependency reachability analysis, VS Code extension, web scanner, and GitHub App PR commenting.

## License

MIT — see [LICENSE](LICENSE).
