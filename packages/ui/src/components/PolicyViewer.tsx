import React from 'react';
import { Shield, X } from 'lucide-react';
import type { AegisConfig, FirewallMode } from '../types';

interface PolicyViewerProps {
  open: boolean;
  policy: AegisConfig | null;
  policyYaml: string;
  onClose: () => void;
  onChangeMode: (mode: FirewallMode) => void;
}

export const PolicyViewer: React.FC<PolicyViewerProps> = ({
  open,
  policy,
  policyYaml,
  onClose,
  onChangeMode
}) => {
  if (!open || !policy) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border border-zinc-800 bg-[#0B0B0E] shadow-2xl">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Active Firewall Policy (aegis.yaml)</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 overflow-y-auto p-5">
          {/* Mode Switcher */}
          <div className="flex items-center justify-between rounded-lg border border-zinc-800 bg-[#0E0E12] p-3">
            <div>
              <div className="text-xs font-medium text-zinc-200">Enforcement Mode</div>
              <div className="text-[11px] text-zinc-500">
                Enforce actively blocks threats; Audit logs and flags without dropping calls.
              </div>
            </div>
            <div className="flex rounded-md border border-zinc-800 bg-zinc-950 p-0.5">
              {(['enforce', 'audit'] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => onChangeMode(mode)}
                  className={`rounded px-3 py-1 font-mono text-[11px] font-semibold uppercase transition-colors ${
                    policy.mode === mode
                      ? mode === 'enforce'
                        ? 'bg-emerald-500/20 text-emerald-300'
                        : 'bg-amber-500/20 text-amber-300'
                      : 'text-zinc-500 hover:text-zinc-300'
                  }`}
                >
                  {mode}
                </button>
              ))}
            </div>
          </div>

          {/* Quick Rules Summary */}
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <div className="rounded-lg border border-zinc-800/80 bg-[#0E0E12] p-2.5">
              <div className="text-[10px] uppercase text-zinc-500">Risk Threshold</div>
              <div className="mt-1 font-mono text-sm font-semibold text-zinc-100">
                {policy.rules.riskScoreThreshold}/100
              </div>
            </div>
            <div className="rounded-lg border border-zinc-800/80 bg-[#0E0E12] p-2.5">
              <div className="text-[10px] uppercase text-zinc-500">Max Depth</div>
              <div className="mt-1 font-mono text-sm font-semibold text-zinc-100">
                {policy.rules.maxDelegationDepth} hops
              </div>
            </div>
            <div className="rounded-lg border border-zinc-800/80 bg-[#0E0E12] p-2.5">
              <div className="text-[10px] uppercase text-zinc-500">Worm Repeats</div>
              <div className="mt-1 font-mono text-sm font-semibold text-zinc-100">
                ≤ {policy.rules.maxIdenticalPayloadRepeats}
              </div>
            </div>
            <div className="rounded-lg border border-zinc-800/80 bg-[#0E0E12] p-2.5">
              <div className="text-[10px] uppercase text-zinc-500">Sink Guard</div>
              <div className="mt-1 font-mono text-sm font-semibold text-emerald-400">
                {policy.rules.blockSensitiveSinkWhenTainted ? 'STRICT' : 'OFF'}
              </div>
            </div>
          </div>

          {/* Raw YAML */}
          <div>
            <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              Declarative YAML Specification
            </div>
            <pre className="max-h-80 overflow-auto rounded-lg border border-zinc-800 bg-[#070709] p-3.5 font-mono text-[11px] leading-relaxed text-zinc-300">
              {policyYaml}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
};
