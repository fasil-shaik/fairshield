# FairShield

**Open-source, tech-agnostic security scanner, org reporter, and AI agent fair-usage & anti-exploitation gateway.**

FairShield gives organizations two integrated layers of defense with zero runtime dependencies:
1. **Tech-Agnostic Security Scanner & Org Reporter (`fairshield scan` / `fairshield report`):** Finds leaked secrets (AWS, GitHub, JWT, Slack, OpenAI/Anthropic, Stripe, Google, registry tokens, private keys, generic passwords), injection patterns, insecure Dockerfiles/CI/manifests, and overprivileged AI/MCP configs across any language—outputting **SARIF 2.1.0**, **JSON**, **Console**, and **HTML** reports. Found secrets are **redacted in every snippet and report format**.
2. **Agent Fair-Usage & Anti-Exploit Gateway (`FairShieldGuard` / `fairshield guard`):** Authenticates agents via per-agent Bearer <redacted> (constant-time SHA-256), **fails closed for unknown agents**, blocks path traversal (including nested args and symlink escapes), dangerous shell commands, and SSRF (including embedded URLs and decimal/hex/octal IPs), redacts secrets and prompt-injection payloads, enforces per-agent sliding-window quotas that survive restarts, and writes a **SHA-256 hash-chained** audit log with a head record so tail truncation is detectable (including rejected `401` auth attempts). Each agent can only read its own audit entries.

## Quickstart

```bash
npm install
npm test
npm run build

# Initialize fairshield.config.json
node dist/cli/index.js init .

# Register an agent (prints its Bearer <redacted> once; only the SHA-256 hash is stored)
node dist/cli/index.js agent add worker-1
node dist/cli/index.js agent list

# Scan any repository (console, json, sarif, html)
node dist/cli/index.js scan . --format sarif --output fairshield.sarif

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

## Chrome Extension (Manifest V3)

An unpacked Manifest V3 extension lives in [`extension/`](extension/) with two modes:
- **Page Scan (offline):** Scans the active tab for exposed AWS/GitHub/JWT/Slack/AI-provider secrets, prompt-injection markers, inline `eval()` / `innerHTML =` sinks, and private/metadata SSRF links. Snippets are secret-redacted.
- **Gateway Guard:** Connects to your local `fairshield guard` server (`/healthz` and `POST /v1/evaluate`) using a Bearer <redacted> from `fairshield agent add`, stored in `chrome.storage.local`.

Load it in Chrome via `chrome://extensions` → **Enable Developer mode** → **Load unpacked** → select the `extension/` folder.

## Scope & Limitations

FairShield is an offline, deterministic, zero-dependency baseline:
- **Pattern & structural scanning only:** Does not perform cross-file AST/taint analysis, so multi-step data-flow vulnerabilities (e.g., broken access control, indirect XXE/deserialization) are out of scope. Use the semgrep/trivy/gitleaks adapters and OSV lookups (`--adapters`, `--osv`) for deeper coverage.
- **Test & seed-data noise:** Static rules will flag hardcoded passwords or challenge fixtures under `test/` or `data/` unless excluded via `scanner.ignorePatterns` in `fairshield.config.json`.
- **Gateway SSRF scope:** Blocks localhost/private/metadata targets including decimal/hex/octal and IPv4-mapped IPv6 forms, embedded URLs, and multi-pass URL-encoded traversal. DNS-rebinding and redirect-to-private-IP for arbitrary agent fetches still need enforcement in the fetching tool itself; FairShield's own upstream MCP fetch refuses redirects and times out after 10s.
- **Audit head record:** Tail truncation is detected against `.fairshield/audit.jsonl.head.json`; an attacker who can rewrite both files can still forge history—ship audit logs to append-only storage for strong guarantees.

## License

MIT — see [LICENSE](LICENSE).
