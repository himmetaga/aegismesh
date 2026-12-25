import type { AgentTaintState, TaintProvenance } from '../types.js';

export class TaintTracker {
  private readonly states = new Map<string, AgentTaintState>();

  private key(sessionId: string, agentId: string): string {
    return `${sessionId}::${agentId}`;
  }

  public getState(sessionId: string, agentId: string): AgentTaintState {
    const k = this.key(sessionId, agentId);
    const existing = this.states.get(k);
    if (existing) {
      return existing;
    }
    const fresh: AgentTaintState = {
      sessionId,
      agentId,
      tainted: false,
      provenance: [],
      taintChain: [],
      delegationDepth: 0,
      updatedAt: new Date().toISOString()
    };
    this.states.set(k, fresh);
    return fresh;
  }

  public isTainted(sessionId: string, agentId: string): boolean {
    return this.states.get(this.key(sessionId, agentId))?.tainted ?? false;
  }

  public markTainted(
    sessionId: string,
    agentId: string,
    provenance: TaintProvenance
  ): AgentTaintState {
    const state = this.getState(sessionId, agentId);
    state.tainted = true;
    state.provenance.push(provenance);

    if (state.taintChain.length === 0) {
      state.taintChain.push(provenance.sourceTool, agentId);
    } else {
      const last = state.taintChain[state.taintChain.length - 1];
      if (last !== agentId) {
        state.taintChain.push(agentId);
      }
    }

    state.updatedAt = new Date().toISOString();
    return state;
  }

  public propagate(sessionId: string, fromAgent: string, toAgent: string): AgentTaintState {
    const source = this.getState(sessionId, fromAgent);
    const target = this.getState(sessionId, toAgent);

    const nextDepth = Math.max(target.delegationDepth, source.delegationDepth + 1);
    target.delegationDepth = nextDepth;

    if (source.tainted) {
      target.tainted = true;

      for (const prov of source.provenance) {
        const alreadyPresent = target.provenance.some(
          (p) =>
            p.sourceTool === prov.sourceTool &&
            p.sourceAgent === prov.sourceAgent &&
            p.timestamp === prov.timestamp
        );
        if (!alreadyPresent) {
          target.provenance.push({ ...prov, matchedRules: [...prov.matchedRules] });
        }
      }

      const inheritedChain = source.taintChain.length > 0 ? [...source.taintChain] : [fromAgent];
      if (inheritedChain[inheritedChain.length - 1] !== toAgent) {
        inheritedChain.push(toAgent);
      }
      target.taintChain = inheritedChain;
    }

    target.updatedAt = new Date().toISOString();
    return target;
  }

  public getTaintedContexts(): AgentTaintState[] {
    const result: AgentTaintState[] = [];
    for (const state of this.states.values()) {
      if (state.tainted) {
        result.push({
          ...state,
          provenance: [...state.provenance],
          taintChain: [...state.taintChain]
        });
      }
    }
    return result;
  }

  public getSessionStates(sessionId: string): AgentTaintState[] {
    const result: AgentTaintState[] = [];
    for (const state of this.states.values()) {
      if (state.sessionId === sessionId) {
        result.push({
          ...state,
          provenance: [...state.provenance],
          taintChain: [...state.taintChain]
        });
      }
    }
    return result;
  }

  public clear(sessionId?: string): void {
    if (!sessionId) {
      this.states.clear();
      return;
    }
    for (const [key, value] of this.states.entries()) {
      if (value.sessionId === sessionId) {
        this.states.delete(key);
      }
    }
  }
}
