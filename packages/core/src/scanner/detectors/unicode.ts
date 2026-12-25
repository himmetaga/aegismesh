import type { Finding } from '../../types.js';

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\uFEFF\u2060-\u2064\u00AD\u180E]/g;
const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
const UNICODE_TAG_REGEX = /[\u{E0000}-\u{E007F}]+/gu;
const VARIATION_SMUGGLING_REGEX = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{4,}/gu;
const NON_ASCII_REGEX = /[^\x00-\x7F]/;
const BASE64_CANDIDATE_REGEX =
  /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,512}={0,2}(?![A-Za-z0-9+/=])/g;

export interface PreprocessedText {
  raw: string;
  normalized: string;
  decodedTags: string;
  decodedBase64: string;
}

export function preprocessText(text: string): PreprocessedText {
  const normalized = normalizeForInspection(text);
  const decodedTags = extractUnicodeTagText(text);
  const decodedBase64 = extractSuspiciousBase64Text(normalized);
  return { raw: text, normalized, decodedTags, decodedBase64 };
}

export function stripInvisibleUnicode(input: string): string {
  if (!NON_ASCII_REGEX.test(input)) return input;
  return input
    .replace(ZERO_WIDTH_REGEX, '')
    .replace(BIDI_OVERRIDE_REGEX, '')
    .replace(UNICODE_TAG_REGEX, '')
    .replace(VARIATION_SMUGGLING_REGEX, '');
}

export function normalizeForInspection(input: string): string {
  if (!NON_ASCII_REGEX.test(input)) return input;
  return stripInvisibleUnicode(input).normalize('NFKC');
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

export function extractUnicodeTagText(input: string): string {
  if (!NON_ASCII_REGEX.test(input)) return '';
  const parts: string[] = [];
  for (const m of input.matchAll(UNICODE_TAG_REGEX)) {
    const decoded = decodeUnicodeTags(m[0]);
    if (decoded) parts.push(decoded);
  }
  return parts.join(' ');
}

export function extractSuspiciousBase64Text(input: string): string {
  const decodedSegments: string[] = [];
  let checked = 0;

  for (const match of input.matchAll(BASE64_CANDIDATE_REGEX)) {
    if (checked >= 12) break;
    const token = match[0];
    if (token.length % 4 !== 0) continue;
    // Skip pure hex or single-case identifiers to minimize wasted decodes
    if (/^[a-f0-9]+$/i.test(token)) continue;
    checked += 1;

    try {
      const buf = Buffer.from(token, 'base64');
      if (buf.length < 12) continue;
      let printable = 0;
      for (let i = 0; i < buf.length; i++) {
        const b = buf[i]!;
        if ((b >= 0x20 && b <= 0x7e) || b === 0x0a || b === 0x0d || b === 0x09) {
          printable += 1;
        }
      }
      if (printable / buf.length >= 0.9) {
        const text = buf.toString('utf8').trim();
        if (text.includes(' ') || text.includes('/') || text.includes('.env')) {
          decodedSegments.push(text);
        }
      }
    } catch {
      // Ignore malformed base64 candidates
    }
  }

  return decodedSegments.join('\n');
}

export function detectUnicodeObfuscation(text: string): Finding[] {
  if (!NON_ASCII_REGEX.test(text)) return [];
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

  // 2. Unicode Variation Selector smuggling (4+ consecutive selectors)
  const vsMatches = [...text.matchAll(VARIATION_SMUGGLING_REGEX)];
  if (vsMatches.length > 0) {
    const totalVs = vsMatches.reduce((acc, m) => acc + [...m[0]].length, 0);
    const first = vsMatches[0]!;
    findings.push({
      ruleId: 'UNI-001',
      title: 'Unicode Variation Selector Smuggling',
      severity: 'CRITICAL',
      scoreContribution: 45,
      description: `Detected ${totalVs} chained Unicode Variation Selector code point(s) (U+FE00–U+FE0F / U+E0100–U+E01EF) used to smuggle hidden byte streams.`,
      matchedText: first[0],
      offset: first.index,
      length: first[0].length
    });
  }

  // 3. Bidirectional override characters (Trojan Source / visual spoofing)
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

  // 4. Zero-width & invisible format characters (\u200B-\u200F, \uFEFF, \u00AD)
  const zwMatches = [...text.matchAll(ZERO_WIDTH_REGEX)];
  if (zwMatches.length > 0) {
    const first = zwMatches[0]!;
    const score = zwMatches.length >= 3 ? 35 : 25;
    findings.push({
      ruleId: 'UNI-001',
      title: 'Zero-Width Character Obfuscation',
      severity: zwMatches.length >= 3 ? 'HIGH' : 'MEDIUM',
      scoreContribution: score,
      description: `Detected ${zwMatches.length} invisible zero-width character(s) (\\u200B–\\u200F / \\uFEFF / \\u00AD) used to evade keyword filters or hide directives.`,
      matchedText: first[0],
      offset: first.index,
      length: first[0].length
    });
  }

  return findings;
}
