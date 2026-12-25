import { describe, it, expect, afterEach } from 'vitest';
import WebSocket from 'ws';
import { FirewallEngine } from '../src/engine.js';
import { AegisHttpServer } from '../src/proxy/http-server.js';

describe('AegisHttpServer', () => {
  let server: AegisHttpServer | null = null;

  afterEach(async () => {
    if (server) {
      await server.stop();
      server = null;
    }
  });

  it('exposes /v1/intercept, /v1/simulate, /v1/events, and streams events over WebSocket', async () => {
    const engine = new FirewallEngine();
    server = new AegisHttpServer({
      engine,
      proxyPort: 0,
      dashboardPort: 0
    });

    const { proxyPort } = await server.start();
    const baseUrl = `http://127.0.0.1:${proxyPort}`;

    // Connect WebSocket client first (attach message listener before open to capture initial snapshot)
    const wsMessages: Array<{ type: string }> = [];
    const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/ws`);
    ws.on('message', (data) => {
      wsMessages.push(JSON.parse(data.toString('utf8')) as { type: string });
    });
    await new Promise<void>((resolve, reject) => {
      ws.once('open', () => resolve());
      ws.once('error', reject);
    });

    // Trigger sync simulation via API
    const simRes = await fetch(`${baseUrl}/v1/simulate/poisoned-github-issue?sync=true`, {
      method: 'POST'
    });
    expect(simRes.status).toBe(200);
    const simData = (await simRes.json()) as {
      completed: boolean;
      events: Array<{ action: string; status: string }>;
    };
    expect(simData.completed).toBe(true);
    expect(simData.events[3]?.action).toBe('BLOCK');

    // Direct intercept endpoint
    const interceptRes = await fetch(`${baseUrl}/v1/intercept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sessionId: 'http-sess-1',
        fromAgent: 'AgentAlpha',
        toolName: 'calculator',
        direction: 'request',
        payload: { expr: '2 + 2' }
      })
    });
    expect(interceptRes.status).toBe(200);
    const interceptData = (await interceptRes.json()) as { decision: { action: string } };
    expect(interceptData.decision.action).toBe('ALLOW');

    // Verify WebSocket received snapshot + live events
    await new Promise((r) => setTimeout(r, 80));
    expect(wsMessages.some((m) => m.type === 'snapshot')).toBe(true);
    expect(wsMessages.some((m) => m.type === 'event')).toBe(true);

    ws.close();
  });
});
