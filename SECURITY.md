# Security Policy

## Reporting a vulnerability

GitHub private security advisories are the only reporting route:
https://github.com/fasil-shaik/fairshield/security/advisories/new

A public issue is **not** a private route. Do not open one with details, a proof
of concept, affected files, or a version. There is no email address for security
reports: an address on a public repository collects spam, and an advisory gives
us a private thread, a place to prepare a fix, and a CVE request when one is
warranted.

Please include: affected version or commit, steps to reproduce, the impact you think it has, and any suggested fix. We will confirm receipt, tell you what we plan to do, and credit you in the advisory unless you ask us not to.

## Threat model and guarantees

**Identity binding.** `fairshield guard` binds every request to the bearer token in `Authorization: Bearer <token>`, compared against stored SHA-256 hashes with `timingSafeEqual`. A caller-supplied `agentId` in the request body is ignored. Tokens are never stored in plaintext.

**Authorization.** Agents have a role. `admin` may read the whole audit log and open the dashboard; `agent` (the default) may read only its own audit entries. The dashboard is gated behind an admin sign-in that sets an `HttpOnly`, `SameSite=Strict` session cookie (1 hour, at most 100 live sessions). That cookie authenticates only `GET /dashboard` and admin `GET /api/audit`; `/v1/evaluate` and `/mcp` always require a bearer <redacted>. `POST /dashboard/logout` revokes the session.

**Audit log.** Every verdict is appended to a JSONL log, hash-chained with SHA-256 (HMAC-SHA-256 when `FAIRSHIELD_AUDIT_KEY` is set), and paired with a head anchor file recording the sequence number, entry count and tail hash (HMAC-protected when a key is set). `fairshield verify-audit` fails on:

- an edited, reordered or injected line (hash or `prevHash` mismatch, sequence gap)
- truncation (the log no longer matches the anchor's entry count or tail hash)
- a missing log, or a missing anchor

What it does not do: an attacker with write access to **both** the log and the anchor can produce a shorter but internally consistent log. The chain proves that nobody who lacked write access to both files changed it, and it detects truncation whenever the anchor survives. If you need more than that, ship the log off-box (or keep the anchor read-only) as it is written.

**Unauthenticated traffic** is logged, but capped at 20 entries per client address and 200 per minute in total, after which entries are dropped and counted. A caller cannot use 401s to grow the log without bound.

**Rate limits are per process, persisted to disk.** Sliding-window state lives in `rate-limit-state.json` beside the audit log, so quotas survive a restart; two gateway processes still do not share a budget, and a shared store is a known limitation. Denied calls — deterministic or semantic — do not consume quota.

**SSRF checks fail closed.** The async path resolves every hostname in a call; a name that cannot be resolved, resolves to no addresses, or pushes the call past the hostname cap is blocked rather than waved through. Resolution and the eventual fetch are separate, so DNS-rebinding between check and use remains possible inside the fetching tool. FairShield's own upstream MCP and semantic-check fetches refuse redirects.

**Every MCP method is guarded.** The `/mcp` proxy and the stdio wrapper evaluate, charge and audit all JSON-RPC methods, not just `tools/call`, and forward redacted arguments.

## What FairShield is not

- **Not a sandbox.** Command, traversal and SSRF detection are heuristics that normalise and decode common obfuscation first. They catch common cases, not every case.
- **Not a guarantee that a tool call is safe.** The gateway returns verdicts; only the `/mcp` proxy, the stdio wrapper and callers that honour the verdict actually stop a call.
- **Not a fixer.** The scanner reports; it does not patch.

**Test paths are scanned for secrets, not for injection patterns.** A key
committed in a test is still a leaked key, so the secrets rules apply there. The
code-injection and dangerous-command rules skip test and fixture paths, because
a test that exercises a rule has to contain the pattern it tests.

## Network access

Scanning and the gateway run **offline by default**. Outbound calls happen only when you ask for them:

- `fairshield scan --osv` queries `api.osv.dev`.
- `fairshield scan --ai` calls your configured model endpoint (local Ollama by default, or `api.openai.com` with `--ai-provider openai`).
- `fairshield scan --adapters semgrep --semgrep-remote-registry` lets Semgrep fetch hosted rules, which uploads code to Semgrep. Without that flag Semgrep runs only against a local rule file.
- `gateway.semanticCheck`, when configured, posts each allowed call to the URL you set.
- The `/mcp` proxy forwards to the upstream servers you configure.

No telemetry, and nothing is sent anywhere else.

## Supported versions

FairShield is pre-1.0. Security fixes land on `main`; there are no backport branches yet.
