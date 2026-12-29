# fairshield â€” Org-Level Open-Source Security & Agent Fair-Usage Platform

**Date:** 2026-12-30  
**Status:** Draft (Pending Builder Check & User Approval)  
**Proposed Name:** **FairShield** (`FairShield` CLI & Gateway)  
*(Runners-up if preferred: **PactGuard**, **ArgusCore**, **BastionGate**)*

---

## 1. Intent & Why

Organizations adopting AI coding agents and shipping polyglot software face two converging security problems:
1. **Tech-stack fragmentation:** Companies run TypeScript, Python, Go, Rust, Java, Docker, Terraform, and MCP serversâ€”and need a single, open-source, tech-agnostic way to find and report bugs, vulnerabilities, leaked secrets, and misconfigurations.
2. **Agent exploitation vs. fair usage:** AI agents need access to tools, repositories, APIs, and browsers to do useful work ("fair usage"), but unconstrained agents can be tricked (prompt injection) or misbehave (command injection, path traversal, secret exfiltration, runaway resource/API loops).

**FairShield** unifies both in one open-source, org-level platform:
- **Static & Config Security Scanner + Org Reporter:** Finds bugs, vulnerabilities, secrets, and unsafe AI/MCP configs across any language or repo, outputting SARIF 2.1.0, JSON, and HTML reports.
- **Agent Fair-Usage & Anti-Exploit Gateway:** Intercepts agent tool/API/MCP requests at runtime, enforces least-privilege policies, blocks exploit patterns, redacts secrets, and enforces fair-usage rate/budget quotas with tamper-evident audit logs.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Tech-agnostic scanning:** Works on any repository regardless of language via a pluggable rule engine (regex/entropy secret detection, pattern + structural rules, dependency/manifest checks, IaC/Docker/CI checks, and AI/MCP config auditing).
- **Org-grade reporting:** Standard **SARIF 2.1.0** (for GitHub Code Scanning / CI), machine-readable **JSON**, and a self-contained **HTML executive/developer report** with severity (`critical`, `high`, `medium`, `low`, `info`), CWE/OWASP tags, file/line evidence, and remediation guidance.
- **Anti-exploitation runtime guardrails:** Blocks path traversal, shell/command injection, SSRF/private-IP access, prompt-injection payloads in tool outputs, and secret leakage.
- **Fair-usage enforcement:** Per-agent / per-tool token-bucket rate limiting, concurrency caps, and cost/call budgets so agents can work reliably without exhausting org resources or abusing APIs.
- **Zero-lock-in open-source core:** Runs locally via CLI (`fairshield scan`, `fairshield guard`, `fairshield report`), in CI/CD, or as a standalone HTTP/MCP proxy.

### Non-Goals (Phase 1)
- Building a full SaaS multi-tenant cloud control plane or hosted database (Phase 1 uses local/CI execution + file-based/JSONL audit logs + static HTML/SARIF reports).
- Replacing specialized deep binary reverse-engineering or kernel-level EDR tools.
- Language-specific full compiler AST type-checking for every language on earth (Phase 1 uses fast, universal structural/pattern rules + optional external tool adapters).

### Anti-Goals (What Would Make This a Failure)
- High false-positive noise that causes developers to disable the tool.
- Blocking legitimate ("fair usage") agent workflows due to overly rigid rules without clear policy overrides.
- Requiring heavyweight infrastructure (databases, Kubernetes) just to run a scan or protect an agent.

---

## 3. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **A. Unified Security Engine + Agent Guardrail Gateway** | Core Policy & Rule Engine powering both (1) a tech-agnostic CLI Scanner & SARIF/HTML Reporter and (2) an Agent/MCP Fair-Usage & Anti-Exploit Gateway. | Larger scope; requires clean modular separation and phased delivery. | **Selected** â€” solves both vulnerability discovery and live agent anti-exploitation/fair usage. |
| **B. Static & CI/CD Scanner Only** | CLI + GitHub Action that scans repos and emits reports. | Faster initial build, but passiveâ€”cannot stop live agents from exploiting tools at runtime. | Rejected |
| **C. Runtime Agent Firewall Only** | Proxy/SDK that intercepts agent tool calls at runtime. | Protects live agents, but does not scan companies' existing software for bugs/vulnerabilities. | Rejected |

---

## 4. Architecture & Tech Stack (Our Calls)

- **Runtime & Language:** **TypeScript (strict mode) on Node.js 24+** with **Vitest** for unit/integration tests.
  - *Why:* Zero-dependency distribution via `npx`/npm or Docker, strong type safety for policy/rule schemas, fast async I/O for scanning and HTTP/MCP proxying.
- **Monorepo / Modular Layout (`src/`):**
  1. `src/core/` â€” Shared types (`Finding`, `Severity`, `Policy`, `AuditEvent`, `Decision`), config loader (`fairshield.config.json` / YAML-free JSONC), and CWE/OWASP metadata.
  2. `src/scanner/` â€” Tech-agnostic file walker (respecting `.gitignore`), `RuleAdapter` interface, and 4 built-in rule packs (zero external binary dependencies in Phase 1):
     - **Secrets & Credentials** (API keys, private keys, JWTs, high-entropy tokens)
     - **Code & Injection Patterns** (SQLi, command injection, `eval`/unsafe deserialization, XSS, hardcoded creds, path traversal)
     - **Infra & Supply Chain** (Dockerfile root/secrets, insecure GitHub Actions workflows, permissive CORS/TLS, and **offline static manifest/lockfile hygiene**: unpinned `*`/`latest` versions, `http://` registries, suspicious `preinstall`/`postinstall` scripts)
     - **AI & MCP Security** (overprivileged `mcp_config.json`, unpinned/shell-injectable MCP commands, prompt-injection vectors in agent configs)
  3. `src/reporters/` â€” **SARIF 2.1.0**, **JSON**, **Console (pretty table + exit codes)**, and **Self-contained HTML Report** (plus `fairshield report --input <sarif>` to normalize/render external SARIF files).
  4. `src/gateway/` â€” **Agent Fair-Usage & Anti-Exploit Engine**:
     - **Wire protocol *(our call)*:** HTTP server exposing (a) `POST /v1/evaluate` (stateless policy verdict `{ decision, reasons, redactedPayload }` for any orchestrator/SDK) and (b) `POST /mcp` (MCP-over-HTTP JSON-RPC 2.0 reverse proxy intercepting `tools/call` and `resources/read` and forwarding to configured upstream MCP HTTP servers).
     - **Agent identity & auth *(our call)*:** Per-agent Bearer tokens (`Authorization: Bearer <token>`) mapped to `agentId` + policy profile in `fairshield.config.json` (constant-time SHA-256 verification) so agents cannot spoof another `agentId` to bypass quotas; `fairshield check-call` CLI uses local caller context.
     - **Policy evaluator:** `allow` / `deny` / `redact` / `rate_limit`
     - **Exploit detectors:** path traversal guard, dangerous command blocker, SSRF/private-network guard, secret redactor (request & response), and **deterministic offline prompt-injection heuristic detector** on tool outputs (configurable `redact` or `deny` on high-confidence override/exfiltration markers; zero external LLM calls).
     - **Fair-usage limiter:** sliding-window / token-bucket rate & budget quotas per `agentId` and tool
     - **Tamper-evident JSONL audit logger:** SHA-256 hash-chained entries so agents cannot silently alter logs
     - **Programmatic SDK:** `FairShieldGuard` class for in-process Node/TS integration
  5. `src/cli/` â€” Unified CLI (`fairshield scan [path]`, `fairshield guard`, `fairshield check-call`, `fairshield init`, `fairshield report`).

---

## 5. Phased Delivery

- **Phase 1 (Immediate Build Target):**
  - Core types, config loader, and policy schema
  - Tech-agnostic Scanner + 4 built-in rule packs (Secrets, Code/Injection, Infra/Offline Manifests, AI/MCP) + `RuleAdapter` interface
  - Reporters: Console, JSON, SARIF 2.1.0, and HTML Report
  - Agent Fair-Usage & Anti-Exploit Policy Engine (`FairShieldGuard`, Bearer-authenticated `/v1/evaluate` + `/mcp` HTTP proxy, offline prompt-injection detector, hash-chained SHA-256 audit log, `fairshield check-call`)
  - CLI (`fairshield scan`, `fairshield guard`, `fairshield check-call`, `fairshield init`, `fairshield report`) + comprehensive Vitest test suite (TDD) + `README.md` & `SECURITY.md`
- **Phase 2 (Follow-up):**
  - Interactive web dashboard UI, GitHub Action packaging, live OSV advisory lookups, external scanner adapters (`semgrep`/`trivy`/`gitleaks`), and MCP stdio wrapper mode.

---

## 6. Open Questions for the Builder Check

Left to the builder / implementation plan:
- Exact built-in rule list and test fixtures per rule pack
- Exact CLI flag ergonomics and SARIF schema field mapping
- Exact hash-chaining algorithm (SHA-256) for audit log entries

