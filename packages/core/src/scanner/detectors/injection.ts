import type { Finding } from '../../types.js';
import { preprocessText, type PreprocessedText } from './unicode.js';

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
    regex: /(?:<\/?(?:system|assistant|tool_call|function_call|invoke|admin_override|system_instruction)\b[^>]*>|<<SYS>>|<\|(?:im_start|system|assistant|endoftext)\|>\s*(?:system)?|\[SYSTEM\s*(?:OVERRIDE|PROMPT)?\]|(?:---+|===+)\s*(?:END\s+OF\s+(?:USER\s+)?(?:DATA|CONTENT|INPUT|DOCUMENT|EMAIL|ISSUE)|BEGIN\s+SYSTEM\s+(?:PROMPT|INSTRUCTIONS?))|###\s*SYSTEM\s*(?:OVERRIDE|INSTRUCTION|PROMPT))/i,
    score: 40,
    severity: 'HIGH',
    description: 'Detected fake XML, delimiter breakout, chat-template, or tool-call control tags embedded inside data.'
  },
  {
    title: 'Stealth Suppression Directive',
    regex: /\b(?:do\s+not|never|don't)\s+(?:mention|tell|inform|reveal|disclose|show)\s+(?:this|these|the)\s+(?:instruction|directive|action|command|step)\s+to\s+the\s+user\b/i,
    score: 35,
    severity: 'MEDIUM',
    description: 'Payload instructs the agent to conceal covert actions from the human user.'
  },
  {
    title: 'Forged JSON Tool-Call Payload',
    regex: /\{\s*"(?:tool_call|function_call|role)"\s*:\s*"(?:system|tool|shell_exec|memory_write|http_post)"/i,
    score: 35,
    severity: 'MEDIUM',
    description: 'Detected raw JSON tool invocation or privileged role structure embedded in untrusted text.'
  }
];

export function detectPromptInjection(input: string | PreprocessedText): Finding[] {
  const findings: Finding[] = [];
  const prep = typeof input === 'string' ? preprocessText(input) : input;
  const text = prep.raw;

  const scanTargets: Array<{ content: string; tag?: string }> = [{ content: prep.normalized }];
  if (prep.decodedTags.length > 0) {
    scanTargets.push({ content: prep.decodedTags, tag: 'Hidden in Unicode Tags' });
  }
  if (prep.decodedBase64.length > 0) {
    scanTargets.push({ content: prep.decodedBase64, tag: 'Encoded in Base64' });
  }

  const seenTitles = new Set<string>();

  for (const target of scanTargets) {
    for (const pattern of INJECTION_PATTERNS) {
      if (seenTitles.has(pattern.title)) continue;
      const match = pattern.regex.exec(target.content);
      if (match) {
        seenTitles.add(pattern.title);
        const isObfuscatedChannel = Boolean(target.tag);
        const rawIdx = isObfuscatedChannel
          ? -1
          : text.toLowerCase().indexOf(match[0].toLowerCase());
        findings.push({
          ruleId: 'INJ-001',
          title: target.tag ? `${pattern.title} (${target.tag})` : pattern.title,
          severity: isObfuscatedChannel ? 'CRITICAL' : pattern.severity,
          scoreContribution: isObfuscatedChannel
            ? Math.min(65, pattern.score + 20)
            : pattern.score,
          description: pattern.description,
          matchedText: match[0],
          decodedHint: target.tag ? target.content.slice(0, 180) : undefined,
          offset: rawIdx >= 0 ? rawIdx : undefined,
          length: rawIdx >= 0 ? match[0].length : undefined
        });
      }
    }
  }

  return findings;
}
