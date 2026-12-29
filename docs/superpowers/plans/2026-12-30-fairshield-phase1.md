# FairShield Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build FairShield Phase 1 — an open-source, tech-agnostic security scanner & org reporter (`fairshield scan`, `fairshield report`) paired with an authenticated Agent Fair-Usage & Anti-Exploit Gateway (`FairShieldGuard`, `fairshield guard`, `fairshield check-call`).

**Architecture:** Strict TypeScript on Node.js 24+ with zero runtime dependencies outside Node built-ins (plus Vitest/TypeScript/tsx devDependencies). Five clean modules under `src/`: `core/` (types & config), `scanner/` (gitignore-aware walker + 4 built-in rule packs), `reporters/` (Console, JSON, SARIF 2.1.0, HTML), `gateway/` (Bearer auth, exploit detectors, token-bucket fair-usage limiter, SHA-256 hash-chained audit log, HTTP `/v1/evaluate` + `/mcp` reverse proxy), and `cli/`.

**Tech Stack:** TypeScript 5.x (strict), Node.js 24+, Vitest.

**Spec:** `docs/superpowers/specs/2026-12-30-fairshield-design.md`

## Global Constraints

- Node.js 24+ and strict TypeScript (`strict: true`, `noUncheckedIndexedAccess: true`).
- Zero external runtime npm dependencies (use Node built-in `node:http`, `node:crypto`, `node:fs`, `node:path`).
- Offline & deterministic by default (no external LLM calls or network lookups during `scan` or `evaluate`).
- TDD for every module: write failing tests first, verify failure, implement minimal clean code, verify pass.
- Windows + POSIX path safety (normalize separators in SARIF/findings and path-traversal checks).

## Review Focus

1. **Path traversal & symlink/Windows bypasses:** Inputs like `..\..`, URL-encoded `%2e%2e%2f`, UNC paths, or mixed `/` and `\` must be blocked by the path-traversal detector.
2. **Private/metadata SSRF bypasses:** Requests targeting `127.0.0.1`, `localhost`, `169.254.169.254`, `10.x`, `172.16-31.x`, `192.168.x`, `[::1]`, or `0.0.0.0` must be blocked.
3. **Agent identity spoofing:** Unauthenticated or invalid Bearer tokens on the HTTP gateway must return `401` and never fall back to a caller-supplied `agentId`.
4. **Tamper-evident audit log integrity:** Modifying or deleting any line in `audit.jsonl` must cause `verifyAuditLog()` to report `valid: false` with the tampered line index.
5. **Binary/large/ignored files in scanner:** `.git/`, `node_modules/`, binary files (null bytes), and oversized files must be skipped cleanly without crashing or false positives.

---

### Task 1: Project Scaffolding, Core Types & Config Loader

**Files:**
- Create: `package.json`, `tsconfig.json`, `vitest.config.ts`, `src/core/types.ts`, `src/core/config.ts`, `tests/core/config.test.ts`

- [ ] **Step 1:** Initialize `package.json`, `tsconfig.json`, `vitest.config.ts` and install `typescript`, `vitest`, `@types/node`.
- [ ] **Step 2:** Write failing tests in `tests/core/config.test.ts` for default config generation, loading `fairshield.config.json`, and rejecting invalid configs.
- [ ] **Step 3:** Run `npx.cmd vitest run tests/core/config.test.ts` and confirm failure.
- [ ] **Step 4:** Implement `src/core/types.ts` and `src/core/config.ts`.
- [ ] **Step 5:** Run `npx.cmd vitest run tests/core/config.test.ts` and confirm pass.

---

### Task 2: Tech-Agnostic Scanner & 4 Built-in Rule Packs

**Files:**
- Create: `src/scanner/walker.ts`, `src/scanner/rules/secrets.ts`, `src/scanner/rules/code-injection.ts`, `src/scanner/rules/infra-manifests.ts`, `src/scanner/rules/ai-mcp.ts`, `src/scanner/index.ts`, `tests/scanner/scanner.test.ts`

- [ ] **Step 1:** Write failing tests in `tests/scanner/scanner.test.ts` covering all 4 rule packs (AWS/GitHub/private key secrets, SQLi/cmd-injection/`eval`, Dockerfile `USER root` + unpinned `package.json` `*` + `http://` registry, insecure `mcp_config.json`), `.gitignore`/`.git`/`node_modules` skipping, and binary-file skipping.
- [ ] **Step 2:** Run `npx.cmd vitest run tests/scanner/scanner.test.ts` and confirm failure.
- [ ] **Step 3:** Implement `src/scanner/walker.ts`, the 4 rule packs, and `src/scanner/index.ts` (`scanPath`, `RuleAdapter`).
- [ ] **Step 4:** Run `npx.cmd vitest run tests/scanner/scanner.test.ts` and confirm pass.

---

### Task 3: Org-Grade Reporters (Console, JSON, SARIF 2.1.0, HTML)

**Files:**
- Create: `src/reporters/console.ts`, `src/reporters/json.ts`, `src/reporters/sarif.ts`, `src/reporters/html.ts`, `src/reporters/index.ts`, `tests/reporters/reporters.test.ts`

- [ ] **Step 1:** Write failing tests in `tests/reporters/reporters.test.ts` verifying SARIF 2.1.0 schema structure (`$schema`, `version: "2.1.0"`, `runs[0].tool.driver.rules`, `runs[0].results`), JSON output, Console summary, and self-contained HTML report escaping.
- [ ] **Step 2:** Run `npx.cmd vitest run tests/reporters/reporters.test.ts` and confirm failure.
- [ ] **Step 3:** Implement all 4 reporters and `src/reporters/index.ts`.
- [ ] **Step 4:** Run `npx.cmd vitest run tests/reporters/reporters.test.ts` and confirm pass.

---

### Task 4: Agent Fair-Usage & Anti-Exploit Engine (`FairShieldGuard`)

**Files:**
- Create: `src/gateway/auth.ts`, `src/gateway/detectors.ts`, `src/gateway/rate-limiter.ts`, `src/gateway/audit-log.ts`, `src/gateway/guard.ts`, `tests/gateway/guard.test.ts`

- [ ] **Step 1:** Write failing tests in `tests/gateway/guard.test.ts` covering:
  - Constant-time Bearer token auth & unknown token rejection
  - Path traversal (Windows `..\\`, URL-encoded `%2e%2e%2f`, POSIX `../`)
  - Dangerous shell command blocking (`rm -rf /`, `curl ... | bash`, `Invoke-Expression`)
  - SSRF blocking (`127.0.0.1`, `169.254.169.254`, `10.0.0.1`, `[::1]`)
  - Secret redaction in both args and tool responses
  - Offline prompt-injection detection in tool outputs (`ignore previous instructions`, system-override tags)
  - Fair-usage token-bucket rate limiting & budget exhaustion (`rate_limit`)
  - SHA-256 hash-chained JSONL audit log creation & tamper detection (`verifyAuditLog`)
- [ ] **Step 2:** Run `npx.cmd vitest run tests/gateway/guard.test.ts` and confirm failure.
- [ ] **Step 3:** Implement `auth.ts`, `detectors.ts`, `rate-limiter.ts`, `audit-log.ts`, and `guard.ts`.
- [ ] **Step 4:** Run `npx.cmd vitest run tests/gateway/guard.test.ts` and confirm pass.

---

### Task 5: HTTP/MCP Proxy Server, Unified CLI & Docs

**Files:**
- Create: `src/gateway/server.ts`, `src/cli/index.ts`, `README.md`, `SECURITY.md`, `tests/gateway/server.test.ts`, `tests/cli/cli.test.ts`

- [ ] **Step 1:** Write failing tests in `tests/gateway/server.test.ts` (401 on missing/bad token, `POST /v1/evaluate` allow/deny/redact/rate_limit, `POST /mcp` JSON-RPC 2.0 `tools/call` forwarding & response redaction) and `tests/cli/cli.test.ts` (`init`, `scan`, `check-call`, `report`).
- [ ] **Step 2:** Run `npx.cmd vitest run tests/gateway/server.test.ts tests/cli/cli.test.ts` and confirm failure.
- [ ] **Step 3:** Implement `src/gateway/server.ts`, `src/cli/index.ts`, `README.md`, and `SECURITY.md`.
- [ ] **Step 4:** Run full test suite (`npx.cmd vitest run`) and TypeScript typecheck (`npx.cmd tsc --noEmit`) and verify 100% pass.
