# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to the maintainers rather than opening a public issue. Include steps to reproduce, affected version, and potential impact.

## Threat Model & Guarantees

- **Identity binding:** `fairshield guard` binds every request to the authenticated Bearer token (`Authorization: Bearer <token>`), verified with constant-time SHA-256 comparison (`timingSafeEqual`). Caller-supplied `agentId` fields in request bodies are ignored on the HTTP gateway.
- **Tamper-evident audit logs:** Every request and response verdict is appended to `audit.jsonl` with a SHA-256 hash chain (`prevHash` → `hash`). Use `fairshield verify-audit` to detect any modification or deletion.
- **Offline determinism:** Phase 1 scanning and runtime guardrails run 100% offline with zero external LLM or network dependencies.
