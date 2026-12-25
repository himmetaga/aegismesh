import crypto from 'node:crypto';
import type { Finding } from '../../types.js';
import { normalizeForInspection } from './unicode.js';

const MIN_REPETITION_LENGTH = 24;
const MAX_TRACKED_HASHES = 2000;

interface RepetitionEntry {
  count: number;
  agents: Set<string>;
  lastSeen: number;
}

export function normalizePayloadForHash(text: string): string {
  return normalizeForInspection(text)
    .toLowerCase()
    // Strip UUIDs, ISO timestamps, nonces, and polymorphic hop/seq counters
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g, '<uuid>')
    .replace(/\b\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}(?:\.\d+)?z?\b/g, '<ts>')
    .replace(/\b(?:hop|seq|nonce|iter|attempt|run|id)\s*[:=]\s*[a-z0-9_-]+/g, '<dyn>')
    .replace(/\b[0-9a-f]{12,64}\b/g, '<hex>')
    .replace(/\s+/g, ' ')
    .trim();
}

export function hashNormalizedPayload(normalized: string): string {
  return crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 16);
}

export class PayloadRepetitionTracker {
  private readonly entries = new Map<string, RepetitionEntry>();

  public recordAndCheck(
    text: string,
    options: {
      sessionId: string;
      agentId?: string;
      maxIdenticalPayloadRepeats: number;
      track: boolean;
    }
  ): { hash: string; repeatCount: number; finding?: Finding } {
    if (!options.track) {
      return {
        hash: hashNormalizedPayload(text.slice(0, 4096)),
        repeatCount: 0
      };
    }

    const normalized = normalizePayloadForHash(text);
    const hash = hashNormalizedPayload(normalized);

    if (normalized.length < MIN_REPETITION_LENGTH) {
      return { hash, repeatCount: 0 };
    }

    const key = `${options.sessionId}::${hash}`;
    const existing = this.entries.get(key);

    if (existing) {
      existing.count += 1;
      if (options.agentId) {
        existing.agents.add(options.agentId);
      }
      existing.lastSeen = Date.now();
    } else {
      if (this.entries.size >= MAX_TRACKED_HASHES) {
        const oldestKey = this.entries.keys().next().value;
        if (oldestKey) {
          this.entries.delete(oldestKey);
        }
      }
      const agents = new Set<string>();
      if (options.agentId) agents.add(options.agentId);
      this.entries.set(key, {
        count: 1,
        agents,
        lastSeen: Date.now()
      });
    }

    const current = this.entries.get(key)!;
    if (current.count > options.maxIdenticalPayloadRepeats) {
      const agentList = [...current.agents].join(', ') || 'multiple agents';
      return {
        hash,
        repeatCount: current.count,
        finding: {
          ruleId: 'WRM-002',
          title: 'Self-Replicating Payload Loop Detected',
          severity: 'CRITICAL',
          scoreContribution: 75,
          description: `Normalized payload hash [${hash}] repeated ${current.count} times (limit: ${options.maxIdenticalPayloadRepeats}) across ${agentList}.`,
          matchedText: normalized.slice(0, 120)
        }
      };
    }

    return { hash, repeatCount: current.count };
  }

  public clear(sessionId?: string): void {
    if (!sessionId) {
      this.entries.clear();
      return;
    }
    const prefix = `${sessionId}::`;
    for (const key of this.entries.keys()) {
      if (key.startsWith(prefix)) {
        this.entries.delete(key);
      }
    }
  }
}
