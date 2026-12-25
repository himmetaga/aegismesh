import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Clock,
  Copy,
  Fingerprint,
  GitBranch,
  ShieldAlert,
  ShieldCheck,
  X
} from 'lucide-react';
import type { Finding, FirewallEvent } from '../types';

interface EventInspectorProps {
  event: FirewallEvent | null;
  onClose: () => void;
}

function renderHighlightedPayload(raw: string, findings: Finding[]): React.ReactNode {
  // First visualize invisible Unicode obfuscation characters explicitly
  const visible = raw
    .replace(/[\u{E0000}-\u{E007F}]+/gu, (seq) => {
      let decoded = '';
      for (const ch of seq) {
        const cp = ch.codePointAt(0);
        if (cp !== undefined && cp >= 0xe0020 && cp <= 0xe007e) {
          decoded += String.fromCodePoint(cp - 0xe0000);
        }
      }
      return `⟦UNICODE_TAG:${decoded || 'HIDDEN'}⟧`;
    })
    .replace(/[\u200B-\u200F\uFEFF\u2060-\u2064\u00AD\u180E]/g, '⟦ZWSP⟧')
    .replace(/[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{4,}/gu, '⟦VS_SMUGGLE⟧')
    .replace(/[\u202A-\u202E\u2066-\u2069]/g, '⟦BIDI⟧');

  const terms = [
    ...new Set([
      ...findings
        .map((f) => f.matchedText)
        .filter((t) => t && t.trim().length >= 3 && !/^[\u200B-\u200F\uFEFF\u202A-\u202E\uFE00-\uFE0F\u{E0000}-\u{E01EF}]+$/u.test(t)),
      '⟦ZWSP⟧',
      '⟦VS_SMUGGLE⟧',
      '⟦BIDI⟧'
    ])
  ];

  // Also highlight any ⟦UNICODE_TAG:...⟧ tokens
  const escaped = terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const patternParts = ['⟦UNICODE_TAG:[^⟧]*⟧', ...escaped];
  const regex = new RegExp(`(${patternParts.join('|')})`, 'gi');
  const segments = visible.split(regex);

  return segments.map((part, idx) => {
    if (!part) return null;
    const isHit =
      part.startsWith('⟦') ||
      terms.some((t) => t.toLowerCase() === part.toLowerCase());
    if (isHit) {
      return (
        <mark
          key={idx}
          className="rounded bg-rose-500/25 px-0.5 text-rose-200 ring-1 ring-rose-500/40"
        >
          {part}
        </mark>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

const RiskGauge: React.FC<{ score: number; severity: FirewallEvent['severity'] }> = ({
  score,
  severity
}) => {
  const radius = 26;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference;
  const strokeColor =
    score >= 75
      ? '#f43f5e'
      : score >= 50
        ? '#fb923c'
        : score >= 25
          ? '#facc15'
          : '#10b981';

  return (
    <div className="flex items-center gap-3.5">
      <div className="relative flex h-16 w-16 items-center justify-center">
        <svg className="h-16 w-16 -rotate-90" viewBox="0 0 64 64">
          <circle
            cx="32"
            cy="32"
            r={radius}
            fill="none"
            stroke="#27272a"
            strokeWidth="5"
          />
          <circle
            cx="32"
            cy="32"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth="5"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
          />
        </svg>
        <span className="absolute font-mono text-sm font-bold text-zinc-100">{score}</span>
      </div>
      <div>
        <div className="text-[11px] uppercase tracking-wider text-zinc-500">Risk Score</div>
        <div className="mt-0.5 font-mono text-xs font-semibold text-zinc-200">{severity}</div>
        <div className="mt-0.5 text-[10px] text-zinc-500">0–100 local heuristic scale</div>
      </div>
    </div>
  );
};

export const EventInspector: React.FC<EventInspectorProps> = ({ event, onClose }) => {
  const [copied, setCopied] = useState(false);

  if (!event) {
    return (
      <aside className="flex h-full flex-col items-center justify-center border-l border-zinc-800/80 bg-[#0B0B0E] p-6 text-center">
        <Fingerprint className="h-7 w-7 text-zinc-700" />
        <p className="mt-3 text-xs font-medium text-zinc-400">Select a hop to inspect</p>
        <p className="mt-1 max-w-[220px] text-[11px] leading-relaxed text-zinc-600">
          Click any node in the kill-chain flow to inspect payloads, matched rules, and taint
          provenance.
        </p>
      </aside>
    );
  }

  const isBlocked = event.status === 'BLOCKED';
  const isTainted = event.status === 'TAINTED';

  const handleCopyJson = () => {
    void navigator.clipboard?.writeText(JSON.stringify(event, null, 2));
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1400);
  };

  return (
    <aside className="flex h-full flex-col border-l border-zinc-800/80 bg-[#0B0B0E]">
      {/* Drawer Header */}
      <div className="flex items-center justify-between border-b border-zinc-800/80 px-4 py-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs font-semibold text-zinc-100 truncate">
              {event.fromAgent}
              {event.toAgent ? ` → ${event.toAgent}` : ` → ${event.toolName}`}
            </span>
          </div>
          <div className="mt-0.5 flex items-center gap-2 font-mono text-[10px] text-zinc-500">
            <span>{event.id}</span>
            <span>•</span>
            <span className="inline-flex items-center gap-1">
              <Clock className="h-2.5 w-2.5" />
              {event.durationMs.toFixed(2)}ms
            </span>
          </div>
        </div>
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={handleCopyJson}
            title="Copy event JSON"
            className="inline-flex items-center gap-1 rounded border border-zinc-800 bg-zinc-950 px-2 py-1 font-mono text-[10px] text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-200"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" />
                <span className="text-emerald-300">Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                <span>JSON</span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-zinc-500 transition-colors hover:bg-zinc-800 hover:text-zinc-200"
            aria-label="Close inspector"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 space-y-5 overflow-y-auto p-4">
        {/* Decision Banner */}
        <div
          className={`rounded-lg border p-3 ${
            isBlocked
              ? 'border-rose-500/40 bg-rose-500/10'
              : isTainted
                ? 'border-amber-500/35 bg-amber-500/10'
                : 'border-emerald-500/30 bg-emerald-500/10'
          }`}
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5">
              {isBlocked ? (
                <ShieldAlert className="h-4 w-4 text-rose-400" />
              ) : isTainted ? (
                <AlertTriangle className="h-4 w-4 text-amber-400" />
              ) : (
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
              )}
              <span
                className={`font-mono text-xs font-bold uppercase ${
                  isBlocked
                    ? 'text-rose-300'
                    : isTainted
                      ? 'text-amber-300'
                      : 'text-emerald-300'
                }`}
              >
                {event.action}
              </span>
            </div>
            <span className="rounded border border-zinc-700/80 bg-zinc-950/80 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
              {event.ruleId}
            </span>
          </div>
          <p className="mt-2 text-xs leading-relaxed text-zinc-200">{event.reason}</p>
        </div>

        {/* Risk Score & Metadata */}
        <div className="flex items-center justify-between rounded-lg border border-zinc-800/80 bg-[#0E0E12] p-3">
          <RiskGauge score={event.riskScore} severity={event.severity} />
          <div className="space-y-1 text-right font-mono text-[10px]">
            <div className="text-zinc-500">
              TIER: <span className="text-zinc-200">{event.trustTier}</span>
            </div>
            <div className="text-zinc-500">
              TOOL: <span className="text-zinc-200">{event.toolName}</span>
            </div>
            <div className="text-zinc-500">
              DEPTH: <span className="text-zinc-200">{event.delegationDepth}</span>
            </div>
          </div>
        </div>

        {/* Taint Provenance Chain */}
        <div>
          <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
            <GitBranch className="h-3.5 w-3.5 text-amber-400" />
            <span>Taint Provenance Chain</span>
          </div>
          {event.taintChain.length > 0 ? (
            <div className="rounded-lg border border-zinc-800/80 bg-[#0E0E12] p-3">
              <div className="flex flex-wrap items-center gap-1.5">
                {event.taintChain.map((node, i) => (
                  <React.Fragment key={`${node}-${i}`}>
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
                        i === 0
                          ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                          : 'border-zinc-700 bg-zinc-900 text-zinc-200'
                      }`}
                    >
                      {node}
                    </span>
                    {i < event.taintChain.length - 1 && (
                      <ArrowRight className="h-3 w-3 text-zinc-600" />
                    )}
                  </React.Fragment>
                ))}
              </div>
              {event.provenance[0] && (
                <div className="mt-2.5 border-t border-zinc-800/70 pt-2 font-mono text-[10px] text-zinc-500">
                  Origin: <span className="text-zinc-300">{event.provenance[0].sourceTool}</span> via{' '}
                  <span className="text-zinc-300">{event.provenance[0].sourceAgent}</span>
                </div>
              )}
            </div>
          ) : (
            <div className="rounded-lg border border-zinc-800/70 bg-[#0E0E12] px-3 py-2 text-xs text-zinc-500">
              Clean context — no untrusted taint lineage.
            </div>
          )}
        </div>

        {/* Scanner Findings */}
        <div>
          <div className="mb-2 flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
            <span>Heuristic Findings</span>
            <span className="font-mono text-zinc-500">{event.findings.length}</span>
          </div>
          {event.findings.length > 0 ? (
            <div className="space-y-2">
              {event.findings.map((finding, idx) => (
                <div
                  key={`${finding.ruleId}-${idx}`}
                  className="rounded-lg border border-zinc-800/90 bg-[#0E0E12] p-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                        {finding.ruleId}
                      </span>
                      <span className="text-xs font-medium text-zinc-200">{finding.title}</span>
                    </div>
                    <span className="font-mono text-[10px] text-rose-400">
                      +{finding.scoreContribution}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-zinc-400">
                    {finding.description}
                  </p>
                  {finding.decodedHint && (
                    <div className="mt-2 rounded border border-amber-500/30 bg-amber-950/20 px-2 py-1.5 font-mono text-[10px] text-amber-200">
                      <span className="text-amber-400">Decoded Hidden Text: </span>
                      {finding.decodedHint}
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="rounded-lg border border-zinc-800/70 bg-[#0E0E12] px-3 py-2 text-xs text-zinc-500">
              No promptware or worm signatures detected.
            </div>
          )}
        </div>

        {/* Highlighted Raw Payload */}
        <div>
          <div className="mb-2 flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
            <span>Inspected Payload</span>
            <span className="font-mono text-[10px] text-zinc-500">
              {event.payloadRaw.length} chars
            </span>
          </div>
          <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-zinc-800/90 bg-[#070709] p-3 font-mono text-[11px] leading-relaxed text-zinc-300">
            {renderHighlightedPayload(event.payloadRaw, event.findings)}
          </pre>
        </div>
      </div>
    </aside>
  );
};
