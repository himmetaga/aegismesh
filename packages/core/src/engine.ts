import crypto from 'node:crypto';
import { DEFAULT_CONFIG, serializeConfigYaml, type AegisConfig } from './config/index.js';
import { TaintTracker } from './taint/index.js';
import { PromptwareScanner, serializePayload } from './scanner/index.js';
import { PolicyEvaluator } from './policy/index.js';
import { AuditLogger } from './audit/index.js';
import { AttackSimulator } from './simulator/index.js';
import type {
  EventStatus,
  FirewallEvent,
  FirewallMode,
  FirewallStats,
  InterceptRequest,
  PolicyDecision
} from './types.js';

export interface FirewallEngineOptions {
  config?: AegisConfig;
  auditLogPath?: string | null;
}

export class FirewallEngine {
  public readonly taintTracker: TaintTracker;
  public readonly scanner: PromptwareScanner;
  public readonly policyEvaluator: PolicyEvaluator;
  public readonly auditLogger: AuditLogger;
  public readonly simulator: AttackSimulator;
  private config: AegisConfig;

  constructor(options: FirewallEngineOptions = {}) {
    this.config = options.config ? structuredClone(options.config) : structuredClone(DEFAULT_CONFIG);
    this.taintTracker = new TaintTracker();
    this.scanner = new PromptwareScanner();
    this.policyEvaluator = new PolicyEvaluator(this.config, this.taintTracker, this.scanner);
    this.auditLogger = new AuditLogger({ logFilePath: options.auditLogPath ?? null });
    this.simulator = new AttackSimulator();
  }

  public getConfig(): AegisConfig {
    return this.config;
  }

  public getPolicyYaml(): string {
    return serializeConfigYaml(this.config);
  }

  public setMode(mode: FirewallMode): AegisConfig {
    this.config = { ...this.config, mode };
    this.policyEvaluator.updateConfig(this.config);
    this.auditLogger.emit('config', this.config);
    return this.config;
  }

  public intercept(request: InterceptRequest): { decision: PolicyDecision; event: FirewallEvent } {
    const { decision, scan, delegationDepth } = this.policyEvaluator.evaluate(request);
    const payloadRaw = serializePayload(request.payload);
    const payloadPreview =
      payloadRaw.length > 180 ? `${payloadRaw.slice(0, 177)}...` : payloadRaw;

    const status: EventStatus =
      decision.action === 'BLOCK'
        ? 'BLOCKED'
        : decision.tainted || decision.action === 'FLAG'
          ? 'TAINTED'
          : 'CLEAN';

    const state = this.taintTracker.getState(
      request.sessionId,
      request.toAgent && decision.action !== 'BLOCK' ? request.toAgent : request.fromAgent
    );
    const fromState = this.taintTracker.getState(request.sessionId, request.fromAgent);
    const provenance =
      state.provenance.length > 0 ? [...state.provenance] : [...fromState.provenance];

    const event: FirewallEvent = {
      id: `evt_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      sessionId: request.sessionId,
      fromAgent: request.fromAgent,
      toAgent: request.toAgent,
      toolName: request.toolName,
      direction: request.direction,
      trustTier: decision.trustTier,
      status,
      action: decision.action,
      ruleId: decision.ruleId,
      reason: decision.reason,
      riskScore: decision.riskScore,
      severity: decision.severity,
      tainted: decision.tainted,
      taintChain: decision.taintChain,
      provenance,
      findings: decision.findings,
      payloadPreview,
      payloadRaw,
      delegationDepth,
      durationMs: scan.durationMs,
      scenarioId: request.scenarioId,
      label: request.label,
      source: request.source ?? 'http-proxy'
    };

    this.auditLogger.record(event);
    return { decision, event };
  }

  public getStats(): FirewallStats {
    const events = this.auditLogger.getEvents();
    let cleanHops = 0;
    let taintedHops = 0;
    let blockedAttacks = 0;

    for (const evt of events) {
      if (evt.status === 'BLOCKED') blockedAttacks += 1;
      else if (evt.status === 'TAINTED') taintedHops += 1;
      else cleanHops += 1;
    }

    return {
      totalHops: events.length,
      cleanHops,
      taintedHops,
      blockedAttacks,
      taintedContexts: this.taintTracker.getTaintedContexts().length
    };
  }

  public clearAll(): void {
    this.taintTracker.clear();
    this.scanner.clearRepetitionHistory();
    this.auditLogger.clear();
  }
}
