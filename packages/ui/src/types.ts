export type TrustTier = 'UNTRUSTED' | 'SENSITIVE_SINK' | 'TRUSTED' | 'UNKNOWN';
export type FirewallMode = 'enforce' | 'audit';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type PolicyAction = 'ALLOW' | 'BLOCK' | 'FLAG';
export type EventStatus = 'CLEAN' | 'TAINTED' | 'BLOCKED';

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  scoreContribution: number;
  description: string;
  matchedText: string;
  decodedHint?: string;
  offset?: number;
  length?: number;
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

export interface AegisConfig {
  version: string;
  mode: FirewallMode;
  server: {
    proxyPort: number;
    dashboardPort: number;
  };
  trustTiers: {
    UNTRUSTED: string[];
    SENSITIVE_SINK: string[];
    TRUSTED: string[];
  };
  rules: {
    blockSensitiveSinkWhenTainted: boolean;
    blockCrossAgentTaintPropagation: boolean;
    maxDelegationDepth: number;
    maxIdenticalPayloadRepeats: number;
    riskScoreThreshold: number;
  };
  allowlist: {
    domains: string[];
    tools: string[];
  };
}

export interface ScenarioDescriptor {
  id: string;
  shortName: string;
  title: string;
  subtitle: string;
  expectedOutcome: 'BLOCKED' | 'CLEAN';
  stepsCount: number;
}
