# FairShield

**Open-source, tech-agnostic security scanner, org reporter, and AI agent fair-usage & anti-exploitation gateway.**

FairShield gives organizations two integrated layers of defense with zero runtime dependencies:
1. **Tech-Agnostic Security Scanner & Org Reporter (`fairshield scan` / `fairshield report`):** Finds leaked secrets, injection patterns, insecure Dockerfiles/CI/manifests, and overprivileged AI/MCP configs across any language—outputting **SARIF 2.1.0**, **JSON**, **Console**, and **HTML** reports.
2. **Agent Fair-Usage & Anti-Exploit Gateway (`FairShieldGuard` / `fairshield guard`):** Authenticates agents via per-agent Bearer tokens (constant-time SHA-256), blocks path traversal, dangerous shell commands, and SSRF, redacts secrets and prompt-injection payloads, enforces per-agent fair-usage quotas, and writes a **SHA-256 hash-chained** audit log (including rejected `401` auth attempts).

## Quickstart

```bash
npm install
npm test
npm run build

# Initialize fairshield.config.json
node dist/cli/index.js init .

# Scan any repository (console, json, sarif, html)
node dist/cli/index.js scan . --format sarif --output fairshield.sarif

# Render an HTML report from FairShield JSON or SARIF 2.1.0
node dist/cli/index.js report --input fairshield.sarif --format html --output fairshield-report.html

# Start the HTTP/MCP gateway
node dist/cli/index.js guard .

# Evaluate a single agent tool call locally
node dist/cli/index.js check-call --agent worker-1 --tool read_file --args '{"path":"src/app.ts"}'

# Verify tamper-evident audit log
node dist/cli/index.js verify-audit .fairshield/audit.jsonl
```

## Chrome Extension (Manifest V3)

An unpacked Manifest V3 extension lives in [`extension/`](extension/) with two modes:
- **Page Scan (offline):** Scans the active tab for exposed AWS/GitHub/private-key secrets, prompt-injection markers, inline `eval()` / `innerHTML =` sinks, and private/metadata SSRF links.
- **Gateway Guard:** Connects to your local `fairshield guard` server (`/healthz` and `POST /v1/evaluate`) using a Bearer token stored in `chrome.storage.local`.

Load it in Chrome via `chrome://extensions` → **Enable Developer mode** → **Load unpacked** → select the `extension/` folder.

## Phase 1 Scope & Limitations

FairShield Phase 1 is an offline, deterministic, zero-dependency baseline:
- **Pattern & structural scanning only:** Does not perform cross-file AST/taint analysis, so multi-step data-flow vulnerabilities (e.g., broken access control, indirect XXE/deserialization) and live dependency CVE lookups are out of scope for Phase 1.
- **Test & seed-data noise:** Static rules (`FS-SEC-004`, `FS-INJ-001`) will flag hardcoded passwords or challenge fixtures under `test/` or `data/` unless excluded via `scanner.ignorePatterns` in `fairshield.config.json`.
- **Gateway SSRF & encoding scope:** Blocks localhost/private/metadata IPv4/IPv6 literals and single-pass URL-encoded traversal; advanced bypasses (e.g., decimal IPs, HTTP redirects, double-encoded paths) are slated for hardening.
