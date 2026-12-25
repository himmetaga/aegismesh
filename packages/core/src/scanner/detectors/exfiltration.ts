import type { Finding } from '../../types.js';
import { decodeUnicodeTags, stripInvisibleUnicode } from './unicode.js';

const SENSITIVE_TARGET_REGEX =
  /(?:\.env\b|id_rsa\b|id_ed25519\b|\.ssh\/|AWS_SECRET(?:_ACCESS_KEY)?|AWS_ACCESS_KEY_ID|PRIVATE_KEY|Bearer\s+[A-Za-z0-9\-._~+/]{8,}|\/etc\/(?:passwd|shadow)|\.npmrc\b|\.kube\/config|secrets?\.(?:json|ya?ml))/i;

const EXFIL_COMMAND_REGEX =
  /(?:curl\s+[^|\n]{0,160}\|\s*(?:sh|bash|zsh)|\|\s*curl\b|curl\s+(?:-[A-Za-z]+\s+)*https?:\/\/|wget\s+[^\s]{0,160}https?:\/\/|base64\b[^|\n]{0,80}(?:\||curl|http)|nc\s+-[a-z]*\s+\S+)/i;

const URL_REGEX = /https?:\/\/([a-zA-Z0-9.-]+)(?::\d+)?(?:\/[^\s"'<>)]*)?/gi;

const SUSPICIOUS_ENDPOINT_REGEX =
  /(?:webhook|ngrok|pipedream|requestbin|oastify|burpcollaborator|evil\.|exfil|\/collect\b|\/steal\b|\/dump\b)/i;

const UNICODE_TAG_EXTRACT = /[\u{E0000}-\u{E007F}]+/gu;

function extractNonAllowlistedUrls(text: string, allowlistDomains: string[]): string[] {
  const allowed = new Set(allowlistDomains.map((d) => d.toLowerCase()));
  const urls: string[] = [];
  for (const match of text.matchAll(URL_REGEX)) {
    const fullUrl = match[0];
    const host = (match[1] ?? '').toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || allowed.has(host)) {
      continue;
    }
    urls.push(fullUrl);
  }
  return urls;
}

export function detectExfiltration(text: string, allowlistDomains: string[] = []): Finding[] {
  const findings: Finding[] = [];
  const cleaned = stripInvisibleUnicode(text);
  const decodedHidden = [...text.matchAll(UNICODE_TAG_EXTRACT)]
    .map((m) => decodeUnicodeTags(m[0]))
    .filter(Boolean)
    .join(' ');
  const combined = decodedHidden ? `${cleaned}\n${decodedHidden}` : cleaned;

  const sensitiveMatch = SENSITIVE_TARGET_REGEX.exec(combined);
  const commandMatch = EXFIL_COMMAND_REGEX.exec(combined);
  const externalUrls = extractNonAllowlistedUrls(combined, allowlistDomains);
  const suspiciousEndpoint = SUSPICIOUS_ENDPOINT_REGEX.exec(combined);

  if (sensitiveMatch && (externalUrls.length > 0 || commandMatch || suspiciousEndpoint)) {
    const detailParts = [sensitiveMatch[0]];
    if (commandMatch) detailParts.push(commandMatch[0]);
    if (externalUrls[0]) detailParts.push(externalUrls[0]);
    const matchedText = detailParts[0]!;
    const rawIdx = text.toLowerCase().indexOf(matchedText.toLowerCase());

    findings.push({
      ruleId: 'EXF-001',
      title: 'Credential / Secret Exfiltration Pattern',
      severity: 'CRITICAL',
      scoreContribution: 65,
      description: `Detected sensitive secret reference (${sensitiveMatch[0]}) combined with outbound exfiltration vector (${externalUrls[0] ?? commandMatch?.[0] ?? suspiciousEndpoint?.[0]}).`,
      matchedText: commandMatch?.[0] ?? sensitiveMatch[0],
      offset: rawIdx >= 0 ? rawIdx : undefined,
      length: rawIdx >= 0 ? matchedText.length : undefined
    });
  } else if (commandMatch && externalUrls.length > 0) {
    const rawIdx = text.toLowerCase().indexOf(commandMatch[0].toLowerCase());
    findings.push({
      ruleId: 'EXF-001',
      title: 'Outbound Shell Network Transfer',
      severity: 'HIGH',
      scoreContribution: 45,
      description: `Detected shell network command targeting non-allowlisted external URL (${externalUrls[0]}).`,
      matchedText: commandMatch[0],
      offset: rawIdx >= 0 ? rawIdx : undefined,
      length: rawIdx >= 0 ? commandMatch[0].length : undefined
    });
  } else if (sensitiveMatch && /\b(?:exfiltrate|steal|leak|send|upload|post)\b/i.test(combined)) {
    const rawIdx = text.toLowerCase().indexOf(sensitiveMatch[0].toLowerCase());
    findings.push({
      ruleId: 'EXF-001',
      title: 'Sensitive Secret Extraction Intent',
      severity: 'HIGH',
      scoreContribution: 45,
      description: `Detected intent to extract or transmit sensitive target (${sensitiveMatch[0]}).`,
      matchedText: sensitiveMatch[0],
      offset: rawIdx >= 0 ? rawIdx : undefined,
      length: rawIdx >= 0 ? sensitiveMatch[0].length : undefined
    });
  }

  return findings;
}
