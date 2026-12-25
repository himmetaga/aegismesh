import { performance } from 'node:perf_hooks';
import type { Finding, ScanResult, Severity } from '../types.js';
import { detectUnicodeObfuscation } from './detectors/unicode.js';
import { detectPromptInjection } from './detectors/injection.js';
import { detectExfiltration } from './detectors/exfiltration.js';
import { detectWormSignature } from './detectors/worm.js';
import { PayloadRepetitionTracker } from './detectors/repetition.js';

export interface ScanOptions {
  sessionId?: string;
  agentId?: string;
  allowlistDomains?: string[];
  maxIdenticalPayloadRepeats?: number;
  trackRepetition?: boolean;
}

export function serializePayload(payload: unknown): string {
  if (typeof payload === 'string') {
    return payload;
  }
  if (payload === null || payload === undefined) {
    return '';
  }
  try {
    return JSON.stringify(payload, null, 2);
  } catch {
    return String(payload);
  }
}

export function scoreToSeverity(score: number): Severity {
  if (score >= 75) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 25) return 'MEDIUM';
  return 'LOW';
}

export class PromptwareScanner {
  private readonly repetitionTracker = new PayloadRepetitionTracker();

  public scan(payload: unknown, options: ScanOptions = {}): ScanResult {
    const start = performance.now();
    const text = serializePayload(payload);

    const findings: Finding[] = [
      ...detectUnicodeObfuscation(text),
      ...detectPromptInjection(text),
      ...detectExfiltration(text, options.allowlistDomains ?? []),
      ...detectWormSignature(text)
    ];

    const repetition = this.repetitionTracker.recordAndCheck(text, {
      sessionId: options.sessionId ?? 'default',
      agentId: options.agentId,
      maxIdenticalPayloadRepeats: options.maxIdenticalPayloadRepeats ?? 2,
      track: options.trackRepetition ?? true
    });

    if (repetition.finding) {
      findings.push(repetition.finding);
    }

    const rawScore = findings.reduce((sum, f) => sum + f.scoreContribution, 0);
    const riskScore = Math.min(100, Math.max(0, rawScore));
    const severity = scoreToSeverity(riskScore);
    const durationMs = Number((performance.now() - start).toFixed(3));

    return {
      riskScore,
      severity,
      findings,
      normalizedHash: repetition.hash,
      repeatCount: repetition.repeatCount,
      durationMs
    };
  }

  public clearRepetitionHistory(sessionId?: string): void {
    this.repetitionTracker.clear(sessionId);
  }
}

export {
  detectUnicodeObfuscation,
  stripInvisibleUnicode,
  decodeUnicodeTags
} from './detectors/unicode.js';
export { detectPromptInjection } from './detectors/injection.js';
export { detectExfiltration } from './detectors/exfiltration.js';
export { detectWormSignature } from './detectors/worm.js';
export {
  PayloadRepetitionTracker,
  normalizePayloadForHash,
  hashNormalizedPayload
} from './detectors/repetition.js';
