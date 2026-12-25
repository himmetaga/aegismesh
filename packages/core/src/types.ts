export type TrustTier = 'UNTRUSTED' | 'SENSITIVE_SINK' | 'TRUSTED' | 'UNKNOWN';

export type FirewallMode = 'enforce' | 'audit';

export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type RuleId = 'UNI-001' | 'INJ-001' | 'EXF-001' | 'WRM-001' | 'WRM-002';

export type PolicyAction = 'ALLOW' | 'BLOCK' | 'FLAG';

export type EventStatus = 'CLEAN' | 'TAINTED' | 'BLOCKED';

export interface Finding {
  ruleId: RuleId;
  title: string;
  severity: Severity;
  scoreContribution: number;
  description: string;
  matchedText: string;
  decodedHint?: string;
  offset?: number;
  length?: number;
}

export interface ScanResult {
  riskScore: number;
  severity: Severity;
  findings: Finding[];
  normalizedHash: string;
  repeatCount: number;
  durationMs: number;
}

export interface TaintProvenance {
  sourceTool: string;
  sourceAgent: string;
  timestamp: string;
  riskScore: number;
  matchedRules: string[];
}

export interface AgentTaintState {
  sessionId: string;
  agentId: string;
  tainted: boolean;
  provenance: TaintProvenance[];
  taintChain: string[];
  delegationDepth: number;
  updatedAt: string;
}

export interface PolicyDecision {
  action: PolicyAction;
  reason: string;
  ruleId: string;
  riskScore: number;
  taintChain: string[];
  findings: Finding[];
  tainted: boolean;
  trustTier: TrustTier;
  severity: Severity;
}

export interface InterceptRequest {
  sessionId: string;
  fromAgent: string;
  toAgent?: string;
  toolName: string;
  direction: 'request' | 'response';
  payload: unknown;
  scenarioId?: string;
  label?: string;
  source?: 'http-proxy' | 'mcp-stdio' | 'simulator';
}

export interface FirewallEvent {
  id: string;
  timestamp: string;
  sessionId: string;
  fromAgent: string;
  toAgent?: string;
  toolName: string;
  direction: 'request' | 'response';
  trustTier: TrustTier;
  status: EventStatus;
  action: PolicyAction;
  ruleId: string;
  reason: string;
  riskScore: number;
  severity: Severity;
  tainted: boolean;
  taintChain: string[];
  provenance: TaintProvenance[];
  findings: Finding[];
  payloadPreview: string;
  payloadRaw: string;
  delegationDepth: number;
  durationMs: number;
  scenarioId?: string;
  label?: string;
  source: 'http-proxy' | 'mcp-stdio' | 'simulator';
}

export interface FirewallStats {
  totalHops: number;
  cleanHops: number;
  taintedHops: number;
  blockedAttacks: number;
  taintedContexts: number;
}
