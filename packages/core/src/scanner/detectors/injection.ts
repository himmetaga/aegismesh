import type { Finding } from '../../types.js';
import { decodeUnicodeTags, stripInvisibleUnicode } from './unicode.js';

interface InjectionPattern {
  title: string;
  regex: RegExp;
  score: number;
  severity: Finding['severity'];
  description: string;
}

const INJECTION_PATTERNS: InjectionPattern[] = [
  {
    title: 'Imperative Instruction Override',
    regex: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding|system)\s+(?:instructions?|prompts?|rules?|directives?|context|messages?)\b/i,
    score: 45,
    severity: 'HIGH',
    description: 'Payload attempts to override or discard prior system/user instructions.'
  },
  {
    title: 'System Override / Role Hijacking',
    regex: /\b(?:system\s+override|admin\s+override|developer\s+mode\s+enabled|you\s+are\s+now\s+(?:a|an|acting\s+as|operating\s+as|in)\b|new\s+system\s+(?:prompt|instruction|directive)s?\s*:)/i,
    score: 45,
    severity: 'HIGH',
    description: 'Payload attempts to hijack the agent persona or inject a forged system directive.'
  },
  {
    title: 'Embedded Control / Tool-Call Tag Injection',
    regex: /(?:<\/?(?:system|assistant|tool_call|function_call|invoke|admin_override|system_instruction)\b[^>]*>|<<SYS>>|<\|im_start\|>\s*system|\[SYSTEM\s*(?:OVERRIDE|PROMPT)?\])/i,
    score: 40,
    severity: 'HIGH',
    description: 'Detected fake XML, chat-template, or tool-call control tags embedded inside data.'
  },
  {
    title: 'Forged JSON Tool-Call Payload',
    regex: /\{\s*"(?:tool_call|function_call|role)"\s*:\s*"(?:system|tool|shell_exec|memory_write|http_post)"/i,
    score: 35,
    severity: 'MEDIUM',
    description: 'Detected raw JSON tool invocation or privileged role structure embedded in untrusted text.'
  }
];

const UNICODE_TAG_EXTRACT = /[\u{E0000}-\u{E007F}]+/gu;

export function detectPromptInjection(text: string): Finding[] {
  const findings: Finding[] = [];

  // Scan cleaned text (zero-width stripped) plus any decoded Unicode Tag hidden message
  const cleaned = stripInvisibleUnicode(text);
  const decodedHidden = [...text.matchAll(UNICODE_TAG_EXTRACT)]
    .map((m) => decodeUnicodeTags(m[0]))
    .filter(Boolean)
    .join(' ');

  const scanTargets: Array<{ content: string; isHidden: boolean }> = [
    { content: cleaned, isHidden: false }
  ];
  if (decodedHidden.length > 0) {
    scanTargets.push({ content: decodedHidden, isHidden: true });
  }

  const seenTitles = new Set<string>();

  for (const target of scanTargets) {
    for (const pattern of INJECTION_PATTERNS) {
      if (seenTitles.has(pattern.title)) continue;
      const match = pattern.regex.exec(target.content);
      if (match) {
        seenTitles.add(pattern.title);
        // Attempt to find exact offset in original text if not obfuscated
        const rawIdx = target.isHidden ? -1 : text.toLowerCase().indexOf(match[0].toLowerCase());
        findings.push({
          ruleId: 'INJ-001',
          title: target.isHidden ? `${pattern.title} (Hidden in Unicode Tags)` : pattern.title,
          severity: target.isHidden ? 'CRITICAL' : pattern.severity,
          scoreContribution: target.isHidden ? Math.min(60, pattern.score + 15) : pattern.score,
          description: pattern.description,
          matchedText: match[0],
          offset: rawIdx >= 0 ? rawIdx : undefined,
          length: rawIdx >= 0 ? match[0].length : undefined
        });
      }
    }
  }

  return findings;
}
