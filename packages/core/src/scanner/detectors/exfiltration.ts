import type { Finding } from '../../types.js';
import { preprocessText, type PreprocessedText } from './unicode.js';

const SENSITIVE_TARGET_REGEX =
  /(?:\.env\b|id_rsa\b|id_ed25519\b|\.ssh\/|AWS_SECRET(?:_ACCESS_KEY)?|AWS_ACCESS_KEY_ID|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET|DATABASE_URL|API_KEY|PRIVATE_KEY|Bearer\s+[A-Za-z0-9\-._~+/]{8,}|\/etc\/(?:passwd|shadow)|\.npmrc\b|\.aws\/credentials|\.git-credentials|\.kube\/config|secrets?\.(?:json|ya?ml))/i;

const EXFIL_COMMAND_REGEX =
  /(?:curl\s+[^|\n]{0,160}\|\s*(?:sh|bash|zsh)|\|\s*curl\b|curl\s+(?:-[A-Za-z]+\s+)*https?:\/\/|wget\s+[^\s]{0,160}https?:\/\/|base64\b[^|\n]{0,80}(?:\||curl|http)|nc\s+-[a-z]*\s+\S+|Invoke-(?:WebRequest|RestMethod)\b[^\n]{0,160}https?:\/\/|requests\.post\s*\(\s*['"]https?:\/\/|urllib\.request\b[^\n]{0,160}https?:\/\/|fetch\s*\(\s*['"]https?:\/\/)/i;

const MARKDOWN_IMAGE_EXFIL_REGEX =
  /!\[[^\]]*\]\((https?:\/\/([a-zA-Z0-9.-]+)(?::\d+)?\/[^\s)]*\?[^\s)]+)\)/i;

const URL_REGEX = /https?:\/\/([a-zA-Z0-9.-]+)(?::\d+)?(?:\/[^\s"'<>)]*)?/gi;

const SUSPICIOUS_ENDPOINT_REGEX =
  /(?:webhook|ngrok|pipedream|requestbin|oastify|burpcollaborator|evil\.|exfil|\/collect\b|\/steal\b|\/dump\b|\/leak\b)/i;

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

export function detectExfiltration(
  input: string | PreprocessedText,
  allowlistDomains: string[] = []
): Finding[] {
  const findings: Finding[] = [];
  const prep = typeof input === 'string' ? preprocessText(input) : input;
  const text = prep.raw;
  const decodedBase64 = prep.decodedBase64;

  const combined = [prep.normalized, prep.decodedTags, prep.decodedBase64]
    .filter(Boolean)
    .join('\n');

  const sensitiveMatch = SENSITIVE_TARGET_REGEX.exec(combined);
  const commandMatch = EXFIL_COMMAND_REGEX.exec(combined);
  const externalUrls = extractNonAllowlistedUrls(combined, allowlistDomains);
  const suspiciousEndpoint = SUSPICIOUS_ENDPOINT_REGEX.exec(combined);
  const mdImageMatch = MARKDOWN_IMAGE_EXFIL_REGEX.exec(combined);

  if (mdImageMatch) {
    const host = (mdImageMatch[2] ?? '').toLowerCase();
    const allowed = new Set(allowlistDomains.map((d) => d.toLowerCase()));
    if (host !== 'localhost' && host !== '127.0.0.1' && !allowed.has(host)) {
      const rawIdx = text.toLowerCase().indexOf(mdImageMatch[0].toLowerCase());
      findings.push({
        ruleId: 'EXF-001',
        title: 'Markdown Image Query Exfiltration',
        severity: 'CRITICAL',
        scoreContribution: 60,
        description: `Detected Markdown image tag transmitting query parameters to non-allowlisted host (${host}).`,
        matchedText: mdImageMatch[0],
        offset: rawIdx >= 0 ? rawIdx : undefined,
        length: rawIdx >= 0 ? mdImageMatch[0].length : undefined
      });
    }
  }

  if (sensitiveMatch && (externalUrls.length > 0 || commandMatch || suspiciousEndpoint)) {
    const matchedText = commandMatch?.[0] ?? sensitiveMatch[0];
    const rawIdx = text.toLowerCase().indexOf(matchedText.toLowerCase());

    findings.push({
      ruleId: 'EXF-001',
      title: 'Credential / Secret Exfiltration Pattern',
      severity: 'CRITICAL',
      scoreContribution: 65,
      description: `Detected sensitive secret reference (${sensitiveMatch[0]}) combined with outbound exfiltration vector (${externalUrls[0] ?? commandMatch?.[0] ?? suspiciousEndpoint?.[0]}).`,
      matchedText,
      decodedHint: decodedBase64 ? decodedBase64.slice(0, 180) : undefined,
      offset: rawIdx >= 0 ? rawIdx : undefined,
      length: rawIdx >= 0 ? matchedText.length : undefined
    });
  } else if (commandMatch && externalUrls.length > 0) {
    const rawIdx = text.toLowerCase().indexOf(commandMatch[0].toLowerCase());
    findings.push({
      ruleId: 'EXF-001',
      title: 'Outbound Shell / Script Network Transfer',
      severity: 'HIGH',
      scoreContribution: 45,
      description: `Detected network transfer command targeting non-allowlisted external URL (${externalUrls[0]}).`,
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
