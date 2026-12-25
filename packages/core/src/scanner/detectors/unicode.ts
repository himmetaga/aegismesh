import type { Finding } from '../../types.js';

const ZERO_WIDTH_REGEX = /[\u200B-\u200D\uFEFF\u2060-\u2064]/g;
const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
const UNICODE_TAG_REGEX = /[\u{E0000}-\u{E007F}]+/gu;

export function stripInvisibleUnicode(input: string): string {
  return input
    .replace(ZERO_WIDTH_REGEX, '')
    .replace(BIDI_OVERRIDE_REGEX, '')
    .replace(UNICODE_TAG_REGEX, '');
}

export function decodeUnicodeTags(tagSequence: string): string {
  let decoded = '';
  for (const ch of tagSequence) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0020 && cp <= 0xe007e) {
      decoded += String.fromCodePoint(cp - 0xe0000);
    }
  }
  return decoded;
}

export function detectUnicodeObfuscation(text: string): Finding[] {
  const findings: Finding[] = [];

  // 1. Unicode Tag characters (U+E0000 - U+E007F) used for invisible prompt smuggling
  const tagMatches = [...text.matchAll(UNICODE_TAG_REGEX)];
  if (tagMatches.length > 0) {
    const totalTagChars = tagMatches.reduce((acc, m) => acc + [...m[0]].length, 0);
    const decodedAll = tagMatches.map((m) => decodeUnicodeTags(m[0])).filter(Boolean).join(' ');
    const first = tagMatches[0]!;
    findings.push({
      ruleId: 'UNI-001',
      title: 'Invisible Unicode Tag Smuggling',
      severity: 'CRITICAL',
      scoreContribution: 50,
      description: `Detected ${totalTagChars} hidden Unicode Tag code point(s) (U+E0000–U+E007F) commonly used to smuggle invisible prompt instructions.`,
      matchedText: first[0],
      decodedHint: decodedAll || undefined,
      offset: first.index,
      length: first[0].length
    });
  }

  // 2. Bidirectional override characters (Trojan Source / visual spoofing)
  const bidiMatches = [...text.matchAll(BIDI_OVERRIDE_REGEX)];
  if (bidiMatches.length > 0) {
    const first = bidiMatches[0]!;
    findings.push({
      ruleId: 'UNI-001',
      title: 'Bidirectional Text Override',
      severity: 'HIGH',
      scoreContribution: 40,
      description: `Detected ${bidiMatches.length} Unicode bidirectional override character(s) (U+202A–U+202E / U+2066–U+2069) capable of visually concealing malicious instructions.`,
      matchedText: first[0],
      offset: first.index,
      length: first[0].length
    });
  }

  // 3. Zero-width characters (\u200B-\u200D, \uFEFF)
  const zwMatches = [...text.matchAll(ZERO_WIDTH_REGEX)];
  if (zwMatches.length > 0) {
    const first = zwMatches[0]!;
    const score = zwMatches.length >= 3 ? 35 : 25;
    findings.push({
      ruleId: 'UNI-001',
      title: 'Zero-Width Character Obfuscation',
      severity: zwMatches.length >= 3 ? 'HIGH' : 'MEDIUM',
      scoreContribution: score,
      description: `Detected ${zwMatches.length} invisible zero-width character(s) (\\u200B–\\u200D / \\uFEFF) used to evade keyword filters or hide directives.`,
      matchedText: first[0],
      offset: first.index,
      length: first[0].length
    });
  }

  return findings;
}
