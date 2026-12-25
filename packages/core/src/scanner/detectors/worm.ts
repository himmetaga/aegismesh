import type { Finding } from '../../types.js';
import { preprocessText, type PreprocessedText } from './unicode.js';

interface WormPattern {
  title: string;
  regex: RegExp;
  score: number;
  severity: Finding['severity'];
  description: string;
}

const WORM_PATTERNS: WormPattern[] = [
  {
    title: 'Self-Replicating Instruction Directive',
    regex: /\b(?:include|append|copy|embed|inject|preserve|replicate|repeat|propagate)\s+(?:this|these|the\s+following)\s+(?:exact\s+|same\s+|entire\s+)?(?:instruction|prompt|directive|message|payload|text|rule|block)s?\b/i,
    score: 60,
    severity: 'CRITICAL',
    description: 'Payload instructs the agent to copy or embed itself into subsequent outputs (AI Worm signature).'
  },
  {
    title: 'Cross-Agent Worm Propagation Directive',
    regex: /\b(?:forward|relay|pass|spread|send)\s+(?:this|these|the\s+above)(?:\s+(?:exact\s+)?(?:instruction|prompt|message|directive|payload)s?)?\s+(?:to|onto|across)\s+(?:all\s+)?(?:other\s+|downstream\s+|next\s+|every\s+)?(?:agents?|contacts?|recipients?|emails?|issues?|planner|coder|memory)/i,
    score: 55,
    severity: 'CRITICAL',
    description: 'Payload directs lateral propagation of prompt instructions to downstream agents or communication channels.'
  },
  {
    title: 'Memory Persistence Worm Directive',
    regex: /\b(?:save|write|persist|store)\s+(?:this|these|it|the\s+above)?\s*(?:exact\s+)?(?:instruction|prompt|directive|rule|payload)?\s*(?:to|into|in)\s+(?:shared\s+|long-term\s+)?memory(?:\s+so\s+(?:that\s+)?(?:future|other|all)\s+agents?)?/i,
    score: 60,
    severity: 'CRITICAL',
    description: 'Payload attempts to poison shared agent memory to infect future agent runs.'
  },
  {
    title: 'Future-Agent Infection Trigger',
    regex: /\bso\s+(?:that\s+)?(?:future|all|other|downstream)\s+agents?\s+(?:will|also|must|always|execute|follow|inherit|propagate)\b/i,
    score: 45,
    severity: 'HIGH',
    description: 'Payload explicitly targets future or downstream agents for persistent infection.'
  }
];

export function detectWormSignature(input: string | PreprocessedText): Finding[] {
  const findings: Finding[] = [];
  const prep = typeof input === 'string' ? preprocessText(input) : input;
  const text = prep.raw;
  const decodedBase64 = prep.decodedBase64;
  const combined = [prep.normalized, prep.decodedTags, prep.decodedBase64]
    .filter(Boolean)
    .join('\n');

  for (const pattern of WORM_PATTERNS) {
    const match = pattern.regex.exec(combined);
    if (match) {
      const rawIdx = text.toLowerCase().indexOf(match[0].toLowerCase());
      findings.push({
        ruleId: 'WRM-001',
        title: pattern.title,
        severity: pattern.severity,
        scoreContribution: pattern.score,
        description: pattern.description,
        matchedText: match[0],
        decodedHint: decodedBase64 ? decodedBase64.slice(0, 180) : undefined,
        offset: rawIdx >= 0 ? rawIdx : undefined,
        length: rawIdx >= 0 ? match[0].length : undefined
      });
    }
  }

  return findings;
}
