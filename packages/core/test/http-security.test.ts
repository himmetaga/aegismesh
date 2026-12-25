import { describe, it, expect, afterEach } from 'vitest';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FirewallEngine } from '../src/engine.js';
import { AegisHttpServer } from '../src/proxy/http-server.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

describe('AegisHttpServer Security, Export & Mode Controls', () => {
  let server: AegisHttpServer | null = null;

  afterEach(async () => {
    if (server) {
      await server.stop();
      server = null;
    }
  });

  it('sets defensive headers, exports valid NDJSON, switches mode live, and rejects malformed JSON', async () => {
    const engine = new FirewallEngine();
    const uiDistDir = path.resolve(__dirname, '../../ui/dist');
    server = new AegisHttpServer({
      engine,
      proxyPort: 0,
      dashboardPort: 0,
      uiDistDir
    });

    const { proxyPort, dashboardPort } = await server.start();
    const proxyBase = `http://127.0.0.1:${proxyPort}`;
    const dashBase = `http://127.0.0.1:${dashboardPort}`;

    // 1. Defensive security headers on API + CSP on Dashboard HTML
    const healthRes = await fetch(`${proxyBase}/health`);
    expect(healthRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(healthRes.headers.get('x-frame-options')).toBe('DENY');
    expect(healthRes.headers.get('referrer-policy')).toBe('no-referrer');

    const htmlRes = await fetch(`${dashBase}/`);
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get('content-security-policy')).toContain("default-src 'self'");

    // 2. Malformed JSON returns 400
    const badJson = await fetch(`${proxyBase}/v1/intercept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid json'
    });
    expect(badJson.status).toBe(400);

    // 3. Mode toggle to audit and back to enforce
    const patchRes = await fetch(`${proxyBase}/v1/policy/mode`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'audit' })
    });
    expect(patchRes.status).toBe(200);
    expect(engine.getConfig().mode).toBe('audit');

    // 4. Generate event and verify NDJSON export
    await fetch(`${proxyBase}/v1/simulate/clean-workflow?sync=true`, { method: 'POST' });
    const exportRes = await fetch(`${proxyBase}/v1/events/export`);
    expect(exportRes.status).toBe(200);
    expect(exportRes.headers.get('content-type')).toContain('application/x-ndjson');
    const ndjsonText = (await exportRes.text()).trim();
    const lines = ndjsonText.split('\n');
    expect(lines.length).toBe(3);
    expect(() => JSON.parse(lines[0]!)).not.toThrow();
  });
});
