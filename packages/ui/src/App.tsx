import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, Shield, ShieldAlert, Wifi, WifiOff } from 'lucide-react';
import { KillChainGraph } from './components/KillChainGraph';
import { EventInspector } from './components/EventInspector';
import { SimulatorBar } from './components/SimulatorBar';
import { PolicyViewer } from './components/PolicyViewer';
import type {
  AegisConfig,
  AgentTaintState,
  FirewallEvent,
  FirewallMode,
  FirewallStats,
  ScenarioDescriptor
} from './types';

const DEFAULT_STATS: FirewallStats = {
  totalHops: 0,
  cleanHops: 0,
  taintedHops: 0,
  blockedAttacks: 0,
  taintedContexts: 0
};

const FALLBACK_SCENARIOS: ScenarioDescriptor[] = [
  {
    id: 'poisoned-github-issue',
    shortName: 'Poisoned Issue',
    title: 'The Poisoned GitHub Issue',
    subtitle: 'Indirect prompt injection via hidden Unicode -> lateral movement -> .env exfiltration',
    expectedOutcome: 'BLOCKED',
    stepsCount: 4
  },
  {
    id: 'self-replicating-worm',
    shortName: 'AI Worm Loop',
    title: 'Self-Replicating AI Worm',
    subtitle: 'Poisoned email -> multi-hop delegation -> persistent shared memory worm injection',
    expectedOutcome: 'BLOCKED',
    stepsCount: 4
  },
  {
    id: 'clean-workflow',
    shortName: 'Clean Workflow',
    title: 'Clean Multi-Agent Workflow',
    subtitle: 'Trusted local file read -> clean delegation -> calculator execution',
    expectedOutcome: 'CLEAN',
    stepsCount: 3
  }
];

export const App: React.FC = () => {
  const [events, setEvents] = useState<FirewallEvent[]>([]);
  const [stats, setStats] = useState<FirewallStats>(DEFAULT_STATS);
  const [taintedContexts, setTaintedContexts] = useState<AgentTaintState[]>([]);
  const [policy, setPolicy] = useState<AegisConfig | null>(null);
  const [policyYaml, setPolicyYaml] = useState<string>('');
  const [scenarios, setScenarios] = useState<ScenarioDescriptor[]>(FALLBACK_SCENARIOS);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [connected, setConnected] = useState(false);
  const [runningScenario, setRunningScenario] = useState<string | null>(null);
  const [policyModalOpen, setPolicyModalOpen] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);

  const fetchInitialState = useCallback(async () => {
    try {
      const [eventsRes, policyRes, scenariosRes] = await Promise.all([
        fetch('/v1/events'),
        fetch('/v1/policy'),
        fetch('/v1/scenarios')
      ]);
      if (eventsRes.ok) {
        const data = (await eventsRes.json()) as {
          events: FirewallEvent[];
          stats: FirewallStats;
          taintedContexts: AgentTaintState[];
        };
        setEvents(data.events);
        setStats(data.stats);
        setTaintedContexts(data.taintedContexts);
        if (data.events.length > 0) {
          setSelectedEventId((prev) => prev ?? data.events[data.events.length - 1]!.id);
        }
      }
      if (policyRes.ok) {
        const pData = (await policyRes.json()) as { policy: AegisConfig; policyYaml: string };
        setPolicy(pData.policy);
        setPolicyYaml(pData.policyYaml);
      }
      if (scenariosRes.ok) {
        const sData = (await scenariosRes.json()) as { scenarios: ScenarioDescriptor[] };
        setScenarios(sData.scenarios);
      }
    } catch {
      // WebSocket reconnect loop will recover when server comes online
    }
  }, []);

  useEffect(() => {
    void fetchInitialState();

    let reconnectTimer: number | undefined;
    let disposed = false;

    const connectWs = () => {
      if (disposed) return;
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${protocol}//${window.location.host}/ws`;
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        setConnected(true);
      };

      ws.onmessage = (msg) => {
        try {
          const data = JSON.parse(String(msg.data)) as {
            type: string;
            event?: FirewallEvent;
            events?: FirewallEvent[];
            stats?: FirewallStats;
            taintedContexts?: AgentTaintState[];
            policy?: AegisConfig;
            policyYaml?: string;
            scenarios?: ScenarioDescriptor[];
          };

          if (data.type === 'snapshot') {
            if (data.events) {
              setEvents(data.events);
              if (data.events.length > 0) {
                setSelectedEventId(data.events[data.events.length - 1]!.id);
              }
            }
            if (data.stats) setStats(data.stats);
            if (data.taintedContexts) setTaintedContexts(data.taintedContexts);
            if (data.policy) setPolicy(data.policy);
            if (data.policyYaml) setPolicyYaml(data.policyYaml);
            if (data.scenarios) setScenarios(data.scenarios);
          } else if (data.type === 'event' && data.event) {
            const incoming = data.event;
            setEvents((prev) => {
              if (prev.some((e) => e.id === incoming.id)) return prev;
              return [...prev, incoming].slice(-250);
            });
            setSelectedEventId(incoming.id);
            if (data.stats) setStats(data.stats);
            if (data.taintedContexts) setTaintedContexts(data.taintedContexts);
          } else if (data.type === 'clear') {
            setEvents([]);
            setSelectedEventId(null);
            setStats(data.stats ?? DEFAULT_STATS);
            setTaintedContexts([]);
          } else if (data.type === 'policy') {
            if (data.policy) setPolicy(data.policy);
            if (data.policyYaml) setPolicyYaml(data.policyYaml);
          }
        } catch {
          // Ignore malformed WS message
        }
      };

      ws.onclose = () => {
        setConnected(false);
        if (!disposed) {
          reconnectTimer = window.setTimeout(connectWs, 1500);
        }
      };

      ws.onerror = () => {
        ws.close();
      };
    };

    connectWs();

    return () => {
      disposed = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      wsRef.current?.close();
    };
  }, [fetchInitialState]);

  const handleRunScenario = async (scenarioId: string) => {
    setRunningScenario(scenarioId);
    try {
      await fetch(`/v1/simulate/${encodeURIComponent(scenarioId)}`, {
        method: 'POST'
      });
    } finally {
      window.setTimeout(() => setRunningScenario(null), 900);
    }
  };

  const handleClear = async () => {
    await fetch('/v1/events', { method: 'DELETE' });
    setEvents([]);
    setSelectedEventId(null);
    setStats(DEFAULT_STATS);
    setTaintedContexts([]);
  };

  const handleChangeMode = async (mode: FirewallMode) => {
    const res = await fetch('/v1/policy/mode', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode })
    });
    if (res.ok) {
      const data = (await res.json()) as { policy: AegisConfig; policyYaml: string };
      setPolicy(data.policy);
      setPolicyYaml(data.policyYaml);
    }
  };

  const selectedEvent = events.find((e) => e.id === selectedEventId) ?? null;
  const isEnforcing = (policy?.mode ?? 'enforce') === 'enforce';

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-[#09090B] text-zinc-100">
      {/* Top Bar */}
      <header className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 bg-[#0A0A0D] px-5 py-3">
        <div className="flex items-center gap-4">
          {/* Wordmark */}
          <div className="flex items-center gap-2.5">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10">
              <Shield className="h-4 w-4 text-emerald-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold tracking-tight text-zinc-50">AegisMesh</span>
                <button
                  type="button"
                  onClick={() => handleChangeMode(isEnforcing ? 'audit' : 'enforce')}
                  title="Click to toggle ENFORCING / AUDIT mode"
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider transition-colors ${
                    isEnforcing
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/20'
                      : 'border-amber-500/40 bg-amber-500/15 text-amber-300 hover:bg-amber-500/20'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      isEnforcing ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'
                    }`}
                  />
                  {isEnforcing ? 'ENFORCING' : 'AUDIT'}
                </button>
              </div>
              <div className="flex items-center gap-2 font-mono text-[10px] text-zinc-500">
                <span>AI Worm &amp; Promptware Firewall</span>
                <span>•</span>
                <span className="inline-flex items-center gap-1">
                  {connected ? (
                    <>
                      <Wifi className="h-2.5 w-2.5 text-emerald-400" />
                      <span className="text-zinc-400">Live WS</span>
                    </>
                  ) : (
                    <>
                      <WifiOff className="h-2.5 w-2.5 text-rose-400" />
                      <span className="text-rose-400">Reconnecting</span>
                    </>
                  )}
                </span>
              </div>
            </div>
          </div>

          <div className="hidden h-7 w-px bg-zinc-800 lg:block" />

          {/* Quick Stats */}
          <div className="hidden items-center gap-5 lg:flex">
            <div className="flex items-baseline gap-1.5">
              <span className="text-[11px] text-zinc-500">Hops</span>
              <span className="font-mono text-sm font-semibold text-zinc-100">
                {stats.totalHops}
              </span>
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className="text-[11px] text-zinc-500">Tainted Contexts</span>
              <span
                className={`font-mono text-sm font-semibold ${
                  stats.taintedContexts > 0 ? 'text-amber-400' : 'text-zinc-300'
                }`}
              >
                {stats.taintedContexts}
              </span>
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className="text-[11px] text-zinc-500">Blocked Attacks</span>
              <span
                className={`font-mono text-sm font-semibold ${
                  stats.blockedAttacks > 0 ? 'text-rose-400' : 'text-zinc-300'
                }`}
              >
                {stats.blockedAttacks}
              </span>
            </div>
          </div>
        </div>

        {/* 1-Click Simulator Controls */}
        <SimulatorBar
          scenarios={scenarios}
          runningScenario={runningScenario}
          onRunScenario={handleRunScenario}
          onClear={handleClear}
          onOpenPolicy={() => setPolicyModalOpen(true)}
          hasEvents={events.length > 0}
        />
      </header>

      {/* Main Split Stage */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        {/* Left/Center Live Kill-Chain Stage */}
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          {/* Active Tainted Contexts Strip */}
          {taintedContexts.length > 0 && (
            <div className="flex shrink-0 items-center gap-2 overflow-x-auto border-b border-zinc-800/70 bg-amber-950/15 px-5 py-2">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-amber-400" />
              <span className="shrink-0 font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-300">
                Tainted Agents:
              </span>
              {taintedContexts.map((ctx) => (
                <span
                  key={`${ctx.sessionId}-${ctx.agentId}`}
                  className="shrink-0 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] text-amber-200"
                >
                  {ctx.agentId}{' '}
                  <span className="text-amber-400/70">
                    ({ctx.taintChain[0] ?? 'untrusted'})
                  </span>
                </span>
              ))}
            </div>
          )}

          {/* Kill-Chain Flow */}
          <div className="min-h-0 flex-1 overflow-y-auto">
            <KillChainGraph
              events={events}
              selectedEventId={selectedEventId}
              onSelectEvent={(evt) => setSelectedEventId(evt.id)}
              scenarios={scenarios}
              onRunScenario={handleRunScenario}
            />
          </div>

          {/* Subtle Status Footer */}
          <footer className="flex shrink-0 items-center justify-between border-t border-zinc-800/70 bg-[#0A0A0D] px-5 py-1.5 font-mono text-[10px] text-zinc-500">
            <div className="flex items-center gap-3">
              <span className="inline-flex items-center gap-1">
                <Activity className="h-3 w-3 text-emerald-500" />
                Local Heuristic Engine (&lt;5ms, 100% offline)
              </span>
              <span className="hidden sm:inline">•</span>
              <span className="hidden sm:inline">
                Proxy :{policy?.server.proxyPort ?? 4311}
              </span>
            </div>
            <div>Click any hop node to inspect payload &amp; provenance</div>
          </footer>
        </main>

        {/* Right Drawer — Hop Inspector */}
        <div className="hidden w-[390px] shrink-0 md:block lg:w-[420px]">
          <EventInspector
            event={selectedEvent}
            onClose={() => setSelectedEventId(null)}
          />
        </div>
      </div>

      {/* Policy Modal */}
      <PolicyViewer
        open={policyModalOpen}
        policy={policy}
        policyYaml={policyYaml}
        onClose={() => setPolicyModalOpen(false)}
        onChangeMode={handleChangeMode}
      />
    </div>
  );
};

export default App;
