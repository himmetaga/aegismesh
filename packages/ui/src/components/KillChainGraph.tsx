import React, { useMemo } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench
} from 'lucide-react';
import type { FirewallEvent, ScenarioDescriptor } from '../types';

interface KillChainGraphProps {
  events: FirewallEvent[];
  selectedEventId: string | null;
  onSelectEvent: (event: FirewallEvent) => void;
  scenarios: ScenarioDescriptor[];
  onRunScenario: (scenarioId: string) => void;
}

const SCENARIO_TITLES: Record<string, string> = {
  'poisoned-github-issue': 'Scenario 1 — The Poisoned GitHub Issue',
  'self-replicating-worm': 'Scenario 2 — Self-Replicating AI Worm',
  'clean-workflow': 'Scenario 3 — Clean Multi-Agent Workflow'
};

function statusStyles(status: FirewallEvent['status']): {
  pill: string;
  cardBorder: string;
  connector: string;
  dot: string;
} {
  if (status === 'BLOCKED') {
    return {
      pill: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      cardBorder: 'border-rose-500/50 bg-rose-950/15',
      connector: 'text-rose-500/70',
      dot: 'bg-rose-500'
    };
  }
  if (status === 'TAINTED') {
    return {
      pill: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
      cardBorder: 'border-amber-500/40 bg-amber-950/10',
      connector: 'text-amber-500/70',
      dot: 'bg-amber-400'
    };
  }
  return {
    pill: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300',
    cardBorder: 'border-zinc-800 bg-[#0E0E12]',
    connector: 'text-zinc-600',
    dot: 'bg-emerald-400'
  };
}

function tierBadge(tier: FirewallEvent['trustTier']): string {
  switch (tier) {
    case 'UNTRUSTED':
      return 'text-amber-300 border-amber-500/30 bg-amber-500/10';
    case 'SENSITIVE_SINK':
      return 'text-rose-300 border-rose-500/30 bg-rose-500/10';
    case 'TRUSTED':
      return 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10';
    default:
      return 'text-zinc-400 border-zinc-700 bg-zinc-900';
  }
}

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
  } catch {
    return '';
  }
}

export const KillChainGraph: React.FC<KillChainGraphProps> = ({
  events,
  selectedEventId,
  onSelectEvent,
  scenarios,
  onRunScenario
}) => {
  const sessions = useMemo(() => {
    const map = new Map<string, FirewallEvent[]>();
    for (const evt of events) {
      const list = map.get(evt.sessionId);
      if (list) list.push(evt);
      else map.set(evt.sessionId, [evt]);
    }
    return [...map.entries()].reverse();
  }, [events]);

  if (sessions.length === 0) {
    return (
      <div className="flex h-full flex-col items-center justify-center px-6 py-12 text-center">
        <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-zinc-800 bg-zinc-950">
          <ShieldCheck className="h-6 w-6 text-emerald-400" />
        </div>
        <h2 className="text-base font-semibold tracking-tight text-zinc-100">
          AegisMesh Kill-Chain Monitor Ready
        </h2>
        <p className="mt-1.5 max-w-md text-xs leading-relaxed text-zinc-400">
          Listening for live multi-agent delegations on{' '}
          <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-[11px] text-zinc-300">
            POST /v1/intercept
          </code>{' '}
          and MCP stdio tool calls. Launch a built-in attack scenario to inspect taint tracking in
          real time.
        </p>

        <div className="mt-6 grid w-full max-w-2xl grid-cols-1 gap-3 sm:grid-cols-3">
          {scenarios.map((sc, idx) => (
            <button
              key={sc.id}
              type="button"
              onClick={() => onRunScenario(sc.id)}
              className="group flex flex-col items-start rounded-lg border border-zinc-800/90 bg-[#0D0D10] p-3.5 text-left transition-colors hover:border-zinc-600"
            >
              <div className="flex w-full items-center justify-between">
                <span className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                  Scenario 0{idx + 1}
                </span>
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                    sc.expectedOutcome === 'BLOCKED'
                      ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                      : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  }`}
                >
                  {sc.expectedOutcome}
                </span>
              </div>
              <div className="mt-2 text-xs font-semibold text-zinc-100 group-hover:text-white">
                {sc.title}
              </div>
              <p className="mt-1 text-[11px] leading-relaxed text-zinc-500">{sc.subtitle}</p>
            </button>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-5">
      {sessions.map(([sessionId, sessionEvents]) => {
        const first = sessionEvents[0]!;
        const hasBlocked = sessionEvents.some((e) => e.status === 'BLOCKED');
        const hasTainted = sessionEvents.some((e) => e.status === 'TAINTED');
        const heading =
          (first.scenarioId && SCENARIO_TITLES[first.scenarioId]) ||
          `Session ${sessionId}`;

        return (
          <section
            key={sessionId}
            className="rounded-xl border border-zinc-800/80 bg-[#0B0B0E] p-4"
          >
            {/* Session header */}
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/70 pb-3">
              <div className="flex items-center gap-2.5">
                {hasBlocked ? (
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                ) : hasTainted ? (
                  <AlertTriangle className="h-4 w-4 text-amber-400" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                )}
                <div>
                  <h3 className="text-xs font-semibold tracking-tight text-zinc-100">
                    {heading}
                  </h3>
                  <div className="mt-0.5 flex items-center gap-2 font-mono text-[10px] text-zinc-500">
                    <span>{sessionId}</span>
                    <span>•</span>
                    <span>{sessionEvents.length} hops</span>
                    <span>•</span>
                    <span>{formatTime(first.timestamp)}</span>
                  </div>
                </div>
              </div>

              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${
                  hasBlocked
                    ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                    : hasTainted
                      ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                      : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    hasBlocked
                      ? 'bg-rose-400'
                      : hasTainted
                        ? 'bg-amber-400'
                        : 'bg-emerald-400'
                  }`}
                />
                {hasBlocked ? 'Attack Blocked' : hasTainted ? 'Taint Active' : 'Verified Clean'}
              </span>
            </div>

            {/* Left-to-right Kill-Chain Graph */}
            <div className="flex items-stretch gap-2 overflow-x-auto pb-2">
              {sessionEvents.map((evt, index) => {
                const styles = statusStyles(evt.status);
                const isSelected = selectedEventId === evt.id;
                const isDelegation = Boolean(evt.toAgent && evt.toAgent !== evt.fromAgent);
                const uniqueRules = [...new Set(evt.findings.map((f) => f.ruleId))];

                return (
                  <React.Fragment key={evt.id}>
                    <button
                      type="button"
                      onClick={() => onSelectEvent(evt)}
                      className={`animate-hop group relative flex w-64 shrink-0 flex-col justify-between rounded-lg border p-3 text-left transition-all ${
                        styles.cardBorder
                      } ${
                        isSelected
                          ? 'ring-2 ring-zinc-200/80 ring-offset-2 ring-offset-[#0B0B0E]'
                          : 'hover:border-zinc-600'
                      }`}
                    >
                      {/* Top row: hop index + status pill */}
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[10px] text-zinc-500">
                            HOP {String(index + 1).padStart(2, '0')} •{' '}
                            {evt.direction === 'request' ? 'REQ' : 'RES'}
                          </span>
                          <span
                            className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${styles.pill}`}
                          >
                            <span className={`h-1.5 w-1.5 rounded-full ${styles.dot}`} />
                            {evt.status}
                          </span>
                        </div>

                        {/* Agent -> Tool / Agent flow header */}
                        <div className="mt-2.5 flex items-center gap-1.5 font-mono text-xs font-medium text-zinc-100">
                          <Bot className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
                          <span className="truncate">{evt.fromAgent}</span>
                          <ArrowRight className="h-3 w-3 shrink-0 text-zinc-500" />
                          {isDelegation ? (
                            <span className="truncate text-sky-300">{evt.toAgent}</span>
                          ) : (
                            <span className="inline-flex items-center gap-1 truncate text-zinc-200">
                              {evt.toolName === 'shell_exec' ? (
                                <Terminal className="h-3 w-3 shrink-0 text-rose-400" />
                              ) : (
                                <Wrench className="h-3 w-3 shrink-0 text-zinc-500" />
                              )}
                              <span className="truncate">{evt.toolName}</span>
                            </span>
                          )}
                        </div>

                        {evt.label && (
                          <p className="mt-1.5 line-clamp-2 text-[11px] leading-snug text-zinc-400">
                            {evt.label}
                          </p>
                        )}
                      </div>

                      {/* Footer: trust tier + rule chips + risk score */}
                      <div className="mt-3 flex flex-wrap items-center justify-between gap-1.5 border-t border-zinc-800/70 pt-2">
                        <div className="flex flex-wrap items-center gap-1">
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase ${tierBadge(
                              evt.trustTier
                            )}`}
                          >
                            {evt.trustTier}
                          </span>
                          {uniqueRules.slice(0, 2).map((ruleId) => (
                            <span
                              key={ruleId}
                              className="rounded border border-rose-500/35 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-rose-300"
                            >
                              {ruleId}
                            </span>
                          ))}
                        </div>
                        <span
                          className={`font-mono text-[10px] font-semibold ${
                            evt.riskScore >= 60
                              ? 'text-rose-400'
                              : evt.riskScore >= 25
                                ? 'text-amber-400'
                                : 'text-zinc-500'
                          }`}
                        >
                          {evt.riskScore}/100
                        </span>
                      </div>
                    </button>

                    {index < sessionEvents.length - 1 && (
                      <div className="flex shrink-0 items-center px-0.5">
                        <div className="flex items-center">
                          <div className="h-px w-4 bg-zinc-700" />
                          <ArrowRight className={`h-3.5 w-3.5 ${styles.connector}`} />
                        </div>
                      </div>
                    )}
                  </React.Fragment>
                );
              })}
            </div>
          </section>
        );
      })}
    </div>
  );
};
