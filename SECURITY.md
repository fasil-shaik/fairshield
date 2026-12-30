# Security Policy

## Reporting a vulnerability

Please report security issues **privately**, not in a public issue.

1. **Preferred:** open a private security advisory at
   https://github.com/fasil-shaik/fairshield/security/advisories/new
   This gives us a private thread, a place to prepare a fix, and a CVE request if one is warranted.
2. If you cannot use GitHub advisories, open a normal issue that says only that you have a security report and asks for a private channel. Do not include details, proof of concept, or affected files in the public issue.

Please include: affected version or commit, steps to reproduce, the impact you think it has, and any suggested fix. We will confirm receipt, tell you what we plan to do, and credit you in the advisory unless you ask us not to.

## Threat model and guarantees

**Identity binding.** `fairshield guard` binds every request to the bearer token in `Authorization: Bearer <token>`, compared against stored SHA-256 hashes with `timingSafeEqual`. A caller-supplied `agentId` in the request body is ignored. Tokens are never stored in plaintext.

**Authorization.** Agents have a role. `admin` may read the whole audit log and open the dashboard; `agent` (the default) may read only its own audit entries. The dashboard is gated behind an admin sign-in that sets an `HttpOnly`, `SameSite=Strict` session cookie.

**Audit log.** Every verdict is appended to a JSONL log, hash-chained with SHA-256 (HMAC-SHA-256 when `FAIRSHIELD_AUDIT_KEY` is set), and paired with a head anchor file recording the log id, entry count and tail hash. `fairshield verify-audit` fails on:

- an edited, reordered or injected line (hash or `prevHash` mismatch, sequence gap, foreign log id)
- truncation (the log no longer matches the anchor's entry count or tail hash)
- a missing log, or a missing anchor

What it does not do: an attacker with write access to **both** the log and the anchor can produce a shorter but internally consistent log. The chain proves that nobody who lacked write access to both files changed it, and it detects truncation whenever the anchor survives. If you need more than that, ship the log off-box (or keep the anchor read-only) as it is written.

**Unauthenticated traffic** is logged, but capped at 20 entries per client address and 200 per minute in total, after which entries are dropped and counted. A caller cannot use 401s to grow the log without bound.

**Rate limits are per process and in memory.** A restart resets them and two processes do not share a budget. Denied calls do not consume quota.

## What FairShield is not

- **Not a sandbox.** Command, traversal and SSRF detection are heuristics that normalise and decode common obfuscation first. They catch common cases, not every case.
- **Not a guarantee that a tool call is safe.** The gateway returns verdicts; only the `/mcp` proxy, the stdio wrapper and callers that honour the verdict actually stop a call.
- **Not a fixer.** The scanner reports; it does not patch.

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
