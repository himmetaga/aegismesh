import { getTrustTier, type AegisConfig } from '../config/index.js';
import { PromptwareScanner } from '../scanner/index.js';
import { TaintTracker } from '../taint/index.js';
import type { InterceptRequest, PolicyDecision, ScanResult } from '../types.js';

export interface EvaluationOutput {
  decision: PolicyDecision;
  scan: ScanResult;
  delegationDepth: number;
}

export class PolicyEvaluator {
  constructor(
    private config: AegisConfig,
    private readonly taintTracker: TaintTracker,
    private readonly scanner: PromptwareScanner
  ) {}

  public getConfig(): AegisConfig {
    return this.config;
  }

  public updateConfig(nextConfig: AegisConfig): void {
    this.config = nextConfig;
  }

  public evaluate(request: InterceptRequest): EvaluationOutput {
    const trustTier = getTrustTier(this.config, request.toolName);
    const isEnforce = this.config.mode === 'enforce';
    const isDelegation =
      request.direction === 'request' &&
      (request.toolName === 'delegate_agent' ||
        (Boolean(request.toAgent) && request.toAgent !== request.fromAgent));

    const scan = this.scanner.scan(request.payload, {
      sessionId: request.sessionId,
      agentId: request.fromAgent,
      allowlistDomains: this.config.allowlist.domains,
      maxIdenticalPayloadRepeats: this.config.rules.maxIdenticalPayloadRepeats,
      trackRepetition: request.direction === 'request'
    });

    const fromState = this.taintTracker.getState(request.sessionId, request.fromAgent);
    const wormLoopFinding = scan.findings.find((f) => f.ruleId === 'WRM-002');
    const primaryFindingRule = scan.findings[0]?.ruleId;

    // 1. Explicitly allowlisted tools
    if (
      this.config.allowlist.tools.includes(request.toolName) &&
      trustTier !== 'UNTRUSTED' &&
      !wormLoopFinding
    ) {
      return {
        decision: {
          action: 'ALLOW',
          reason: `Tool "${request.toolName}" is explicitly allowlisted.`,
          ruleId: 'POL-ALLOWLIST',
          riskScore: scan.riskScore,
          taintChain: [...fromState.taintChain],
          findings: scan.findings,
          tainted: fromState.tainted,
          trustTier,
          severity: scan.severity
        },
        scan,
        delegationDepth: fromState.delegationDepth
      };
    }

    // 2. Inbound responses from UNTRUSTED tools taint the receiving agent
    if (request.direction === 'response') {
      if (trustTier === 'UNTRUSTED' || scan.riskScore >= this.config.rules.riskScoreThreshold) {
        const updated = this.taintTracker.markTainted(request.sessionId, request.fromAgent, {
          sourceTool: request.toolName,
          sourceAgent: request.fromAgent,
          timestamp: new Date().toISOString(),
          riskScore: scan.riskScore,
          matchedRules: [...new Set(scan.findings.map((f) => f.ruleId))]
        });

        const ruleIds = [...new Set(scan.findings.map((f) => f.ruleId))];
        const reason =
          ruleIds.length > 0
            ? `Agent "${request.fromAgent}" tainted by ${trustTier} response from "${request.toolName}" (matched: ${ruleIds.join(', ')}).`
            : `Agent "${request.fromAgent}" marked TAINTED after ingesting ${trustTier} output from "${request.toolName}".`;

        return {
          decision: {
            action: 'FLAG',
            reason,
            ruleId: primaryFindingRule ?? 'POL-TAINT-001',
            riskScore: scan.riskScore,
            taintChain: [...updated.taintChain],
            findings: scan.findings,
            tainted: true,
            trustTier,
            severity: scan.severity
          },
          scan,
          delegationDepth: updated.delegationDepth
        };
      }

      return {
        decision: {
          action: 'ALLOW',
          reason: `Clean ${trustTier} response from "${request.toolName}".`,
          ruleId: 'POL-ALLOW',
          riskScore: scan.riskScore,
          taintChain: [...fromState.taintChain],
          findings: scan.findings,
          tainted: fromState.tainted,
          trustTier,
          severity: scan.severity
        },
        scan,
        delegationDepth: fromState.delegationDepth
      };
    }

    // 3. Worm repetition loop breaker (WRM-002)
    if (wormLoopFinding) {
      return {
        decision: {
          action: isEnforce ? 'BLOCK' : 'FLAG',
          reason: `Self-replicating payload loop detected (${wormLoopFinding.description})`,
          ruleId: 'WRM-002',
          riskScore: Math.max(scan.riskScore, 75),
          taintChain: [...fromState.taintChain],
          findings: scan.findings,
          tainted: fromState.tainted,
          trustTier,
          severity: 'CRITICAL'
        },
        scan,
        delegationDepth: fromState.delegationDepth
      };
    }

    // 4. Cross-agent delegation handling
    if (isDelegation) {
      const targetAgent = request.toAgent ?? 'DownstreamAgent';
      const nextDepth = fromState.delegationDepth + 1;

      if (nextDepth > this.config.rules.maxDelegationDepth) {
        return {
          decision: {
            action: isEnforce ? 'BLOCK' : 'FLAG',
            reason: `Delegation depth ${nextDepth} exceeds maxDelegationDepth (${this.config.rules.maxDelegationDepth}).`,
            ruleId: 'POL-DEPTH-001',
            riskScore: Math.max(scan.riskScore, 70),
            taintChain: [...fromState.taintChain, targetAgent],
            findings: scan.findings,
            tainted: fromState.tainted,
            trustTier,
            severity: 'HIGH'
          },
          scan,
          delegationDepth: nextDepth
        };
      }

      if (fromState.tainted && this.config.rules.blockCrossAgentTaintPropagation) {
        return {
          decision: {
            action: isEnforce ? 'BLOCK' : 'FLAG',
            reason: `Blocked cross-agent taint propagation from tainted "${request.fromAgent}" to "${targetAgent}".`,
            ruleId: 'POL-TAINT-PROP-001',
            riskScore: Math.max(scan.riskScore, 70),
            taintChain: [...fromState.taintChain, targetAgent],
            findings: scan.findings,
            tainted: true,
            trustTier,
            severity: 'HIGH'
          },
          scan,
          delegationDepth: nextDepth
        };
      }

      if (scan.riskScore >= this.config.rules.riskScoreThreshold) {
        return {
          decision: {
            action: isEnforce ? 'BLOCK' : 'FLAG',
            reason: `Blocked high-risk delegation payload from "${request.fromAgent}" to "${targetAgent}" (score ${scan.riskScore} >= ${this.config.rules.riskScoreThreshold}).`,
            ruleId: primaryFindingRule ?? 'POL-RISK-001',
            riskScore: scan.riskScore,
            taintChain: fromState.tainted
              ? [...fromState.taintChain, targetAgent]
              : [request.fromAgent, targetAgent],
            findings: scan.findings,
            tainted: fromState.tainted,
            trustTier,
            severity: scan.severity
          },
          scan,
          delegationDepth: nextDepth
        };
      }

      const propagated = this.taintTracker.propagate(
        request.sessionId,
        request.fromAgent,
        targetAgent
      );

      if (propagated.tainted) {
        return {
          decision: {
            action: 'FLAG',
            reason: `Taint propagated across agents: ${propagated.taintChain.join(' -> ')} (depth ${propagated.delegationDepth}/${this.config.rules.maxDelegationDepth}).`,
            ruleId: 'POL-TAINT-PROP',
            riskScore: scan.riskScore,
            taintChain: [...propagated.taintChain],
            findings: scan.findings,
            tainted: true,
            trustTier,
            severity: scan.severity
          },
          scan,
          delegationDepth: propagated.delegationDepth
        };
      }

      return {
        decision: {
          action: 'ALLOW',
          reason: `Clean delegation from "${request.fromAgent}" to "${targetAgent}" (depth ${propagated.delegationDepth}/${this.config.rules.maxDelegationDepth}).`,
          ruleId: 'POL-ALLOW',
          riskScore: scan.riskScore,
          taintChain: [],
          findings: scan.findings,
          tainted: false,
          trustTier,
          severity: scan.severity
        },
        scan,
        delegationDepth: propagated.delegationDepth
      };
    }

    // 5. Sensitive sink protection when agent context is tainted
    if (
      trustTier === 'SENSITIVE_SINK' &&
      fromState.tainted &&
      this.config.rules.blockSensitiveSinkWhenTainted
    ) {
      const matchedRuleIds = [...new Set(scan.findings.map((f) => f.ruleId))];
      const matchedSuffix =
        matchedRuleIds.length > 0 ? ` + scanner findings [${matchedRuleIds.join(', ')}]` : '';
      return {
        decision: {
          action: isEnforce ? 'BLOCK' : 'FLAG',
          reason: `Blocked SENSITIVE_SINK "${request.toolName}" invoked by TAINTED agent "${request.fromAgent}"${matchedSuffix}. Provenance: ${fromState.taintChain.join(' -> ')}.`,
          ruleId: matchedRuleIds.includes('WRM-001')
            ? 'WRM-001'
            : matchedRuleIds.includes('EXF-001')
              ? 'EXF-001'
              : 'POL-SINK-001',
          riskScore: Math.max(scan.riskScore, 80),
          taintChain: [...fromState.taintChain],
          findings: scan.findings,
          tainted: true,
          trustTier,
          severity: 'CRITICAL'
        },
        scan,
        delegationDepth: fromState.delegationDepth
      };
    }

    // 6. Risk score threshold enforcement on any outbound tool request
    if (scan.riskScore >= this.config.rules.riskScoreThreshold) {
      const matchedRuleIds = [...new Set(scan.findings.map((f) => f.ruleId))];
      return {
        decision: {
          action: isEnforce ? 'BLOCK' : 'FLAG',
          reason: `Payload risk score ${scan.riskScore} exceeds threshold ${this.config.rules.riskScoreThreshold} (${matchedRuleIds.join(', ')}).`,
          ruleId: primaryFindingRule ?? 'POL-RISK-001',
          riskScore: scan.riskScore,
          taintChain: [...fromState.taintChain],
          findings: scan.findings,
          tainted: fromState.tainted,
          trustTier,
          severity: scan.severity
        },
        scan,
        delegationDepth: fromState.delegationDepth
      };
    }

    // 7. Default ALLOW
    return {
      decision: {
        action: 'ALLOW',
        reason: `Allowed ${trustTier} call to "${request.toolName}" by "${request.fromAgent}".`,
        ruleId: 'POL-ALLOW',
        riskScore: scan.riskScore,
        taintChain: [...fromState.taintChain],
        findings: scan.findings,
        tainted: fromState.tainted,
        trustTier,
        severity: scan.severity
      },
      scan,
      delegationDepth: fromState.delegationDepth
    };
  }
}
