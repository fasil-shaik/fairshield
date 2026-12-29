import { createHash, timingSafeEqual } from 'node:crypto';
import type { AgentPolicy } from '../core/types.js';

export function hashTokenSha256(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

/**
 * Constant-time Bearer token lookup against configured AgentPolicy entries.
 */
export function authenticateBearerToken(
  authHeader: string | undefined,
  agents: readonly AgentPolicy[],
): AgentPolicy | null {
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) return null;

  const incomingBuf = Buffer.from(hashTokenSha256(token), 'hex');
  for (const agent of agents) {
    if (!/^[a-f0-9]{64}$/i.test(agent.tokenHashSha256)) continue;
    const expectedBuf = Buffer.from(agent.tokenHashSha256, 'hex');
    if (incomingBuf.length === expectedBuf.length && timingSafeEqual(incomingBuf, expectedBuf)) {
      return agent;
    }
  }
  return null;
}
