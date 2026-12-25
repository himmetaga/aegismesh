import { describe, it, expect } from 'vitest';
import { TaintTracker } from '../src/taint/index.js';

describe('TaintTracker', () => {
  it('starts clean and marks an agent tainted with provenance metadata', () => {
    const tracker = new TaintTracker();
    expect(tracker.isTainted('sess-1', 'TriageAgent')).toBe(false);

    const state = tracker.markTainted('sess-1', 'TriageAgent', {
      sourceTool: 'github_read_issue',
      sourceAgent: 'TriageAgent',
      timestamp: '2026-12-25T10:00:00.000Z',
      riskScore: 85,
      matchedRules: ['UNI-001', 'INJ-001']
    });

    expect(state.tainted).toBe(true);
    expect(tracker.isTainted('sess-1', 'TriageAgent')).toBe(true);
    expect(state.taintChain).toEqual(['github_read_issue', 'TriageAgent']);
    expect(state.provenance).toHaveLength(1);
    expect(state.provenance[0]?.sourceTool).toBe('github_read_issue');
  });

  it('propagates taint and provenance chain across multiple agents', () => {
    const tracker = new TaintTracker();
    tracker.markTainted('sess-2', 'MailAgent', {
      sourceTool: 'read_email',
      sourceAgent: 'MailAgent',
      timestamp: '2026-12-25T10:01:00.000Z',
      riskScore: 70,
      matchedRules: ['WRM-001']
    });

    const planner = tracker.propagate('sess-2', 'MailAgent', 'PlannerAgent');
    expect(planner.tainted).toBe(true);
    expect(planner.delegationDepth).toBe(1);
    expect(planner.taintChain).toEqual(['read_email', 'MailAgent', 'PlannerAgent']);

    const memory = tracker.propagate('sess-2', 'PlannerAgent', 'MemoryAgent');
    expect(memory.tainted).toBe(true);
    expect(memory.delegationDepth).toBe(2);
    expect(memory.taintChain).toEqual(['read_email', 'MailAgent', 'PlannerAgent', 'MemoryAgent']);
    expect(memory.provenance[0]?.sourceTool).toBe('read_email');
  });

  it('isolates taint state per sessionId', () => {
    const tracker = new TaintTracker();
    tracker.markTainted('sess-a', 'CoderAgent', {
      sourceTool: 'web_fetch',
      sourceAgent: 'CoderAgent',
      timestamp: new Date().toISOString(),
      riskScore: 50,
      matchedRules: []
    });

    expect(tracker.isTainted('sess-a', 'CoderAgent')).toBe(true);
    expect(tracker.isTainted('sess-b', 'CoderAgent')).toBe(false);
  });

  it('tracks delegation depth cleanly without tainting clean agents', () => {
    const tracker = new TaintTracker();
    const state = tracker.propagate('sess-clean', 'Orchestrator', 'CoderAgent');
    expect(state.tainted).toBe(false);
    expect(state.delegationDepth).toBe(1);
    expect(state.taintChain).toEqual([]);
  });
});
