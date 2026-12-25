import React from 'react';
import {
  Bug,
  CheckCircle2,
  Download,
  FileCode2,
  Flame,
  FlaskConical,
  Loader2,
  Trash2
} from 'lucide-react';
import type { ScenarioDescriptor } from '../types';

interface SimulatorBarProps {
  scenarios: ScenarioDescriptor[];
  runningScenario: string | null;
  onRunScenario: (scenarioId: string) => void;
  onClear: () => void;
  onOpenPolicy: () => void;
  onOpenTester: () => void;
  hasEvents: boolean;
}

const SCENARIO_META: Record<
  string,
  { icon: React.ComponentType<{ className?: string }>; accent: string }
> = {
  'poisoned-github-issue': {
    icon: Flame,
    accent: 'hover:border-rose-500/50 hover:text-rose-200'
  },
  'self-replicating-worm': {
    icon: Bug,
    accent: 'hover:border-amber-500/50 hover:text-amber-200'
  },
  'clean-workflow': {
    icon: CheckCircle2,
    accent: 'hover:border-emerald-500/50 hover:text-emerald-200'
  }
};

export const SimulatorBar: React.FC<SimulatorBarProps> = ({
  scenarios,
  runningScenario,
  onRunScenario,
  onClear,
  onOpenPolicy,
  onOpenTester,
  hasEvents
}) => {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="hidden text-[11px] font-medium uppercase tracking-wider text-zinc-500 xl:inline">
        Simulate
      </span>
      {scenarios.map((scenario, idx) => {
        const meta = SCENARIO_META[scenario.id] ?? {
          icon: Flame,
          accent: 'hover:border-zinc-600'
        };
        const Icon = meta.icon;
        const isRunning = runningScenario === scenario.id;

        return (
          <button
            key={scenario.id}
            type="button"
            onClick={() => onRunScenario(scenario.id)}
            disabled={runningScenario !== null}
            title={scenario.subtitle}
            className={`inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition-colors disabled:opacity-50 ${meta.accent}`}
          >
            {isRunning ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-zinc-400" />
            ) : (
              <Icon className="h-3.5 w-3.5 text-zinc-400" />
            )}
            <span className="font-mono text-[10px] text-zinc-500">{idx + 1}.</span>
            <span>{scenario.shortName}</span>
          </button>
        );
      })}

      <div className="mx-1 h-4 w-px bg-zinc-800" />

      <button
        type="button"
        onClick={onOpenTester}
        title="Test custom payload against /v1/intercept"
        className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition-colors hover:border-sky-500/50 hover:text-sky-200"
      >
        <FlaskConical className="h-3.5 w-3.5 text-sky-400" />
        <span>Test</span>
      </button>

      <button
        type="button"
        onClick={onOpenPolicy}
        className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs font-medium text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-200"
      >
        <FileCode2 className="h-3.5 w-3.5" />
        <span>Policy</span>
      </button>

      <a
        href="/v1/events/export"
        download="aegis-audit.jsonl"
        title="Export audit log as JSONL"
        className={`inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs font-medium text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-200 ${
          !hasEvents ? 'pointer-events-none opacity-35' : ''
        }`}
      >
        <Download className="h-3.5 w-3.5" />
        <span className="hidden sm:inline">JSONL</span>
      </a>

      <button
        type="button"
        onClick={onClear}
        disabled={!hasEvents}
        className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs font-medium text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-200 disabled:opacity-35"
      >
        <Trash2 className="h-3.5 w-3.5" />
        <span>Clear</span>
      </button>
    </div>
  );
};
