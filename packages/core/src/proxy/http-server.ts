import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { WebSocketServer, WebSocket } from 'ws';
import { z } from 'zod';
import { FirewallEngine } from '../engine.js';
import { resolveScenarioId } from '../simulator/index.js';
import type { FirewallEvent } from '../types.js';

const MAX_BODY_BYTES = 2 * 1024 * 1024;

const InterceptBodySchema = z.object({
  sessionId: z.string().min(1),
  fromAgent: z.string().min(1),
  toAgent: z.string().optional(),
  toolName: z.string().min(1),
  direction: z.enum(['request', 'response']),
  payload: z.unknown(),
  label: z.string().optional()
});

const ModePatchSchema = z.object({
  mode: z.enum(['enforce', 'audit'])
});

const TelemetryEventSchema = z.object({
  id: z.string().min(1),
  timestamp: z.string().min(1),
  sessionId: z.string().min(1),
  fromAgent: z.string().min(1),
  toAgent: z.string().optional(),
  toolName: z.string().min(1),
  direction: z.enum(['request', 'response']),
  trustTier: z.enum(['UNTRUSTED', 'SENSITIVE_SINK', 'TRUSTED', 'UNKNOWN']),
  status: z.enum(['CLEAN', 'TAINTED', 'BLOCKED']),
  action: z.enum(['ALLOW', 'BLOCK', 'FLAG']),
  ruleId: z.string().min(1),
  reason: z.string(),
  riskScore: z.number().min(0).max(100),
  severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
  tainted: z.boolean(),
  taintChain: z.array(z.string()),
  provenance: z.array(
    z.object({
      sourceTool: z.string(),
      sourceAgent: z.string(),
      timestamp: z.string(),
      riskScore: z.number(),
      matchedRules: z.array(z.string())
    })
  ),
  findings: z.array(
    z.object({
      ruleId: z.enum(['UNI-001', 'INJ-001', 'EXF-001', 'WRM-001', 'WRM-002']),
      title: z.string(),
      severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
      scoreContribution: z.number(),
      description: z.string(),
      matchedText: z.string(),
      decodedHint: z.string().optional(),
      offset: z.number().optional(),
      length: z.number().optional()
    })
  ),
  payloadPreview: z.string(),
  payloadRaw: z.string(),
  delegationDepth: z.number(),
  durationMs: z.number(),
  scenarioId: z.string().optional(),
  label: z.string().optional(),
  source: z.enum(['http-proxy', 'mcp-stdio', 'simulator'])
});

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.txt': 'text/plain; charset=utf-8'
};

export interface AegisServerOptions {
  engine: FirewallEngine;
  proxyPort?: number;
  dashboardPort?: number;
  uiDistDir?: string | null;
  host?: string;
}

export class AegisHttpServer {
  private readonly engine: FirewallEngine;
  private readonly host: string;
  private readonly proxyPort: number;
  private readonly dashboardPort: number;
  private readonly uiDistDir: string | null;
  private proxyServer: http.Server | null = null;
  private dashboardServer: http.Server | null = null;
  private readonly wsServers: WebSocketServer[] = [];
  private readonly startedAt = Date.now();
  private activeProxyPort = 0;
  private activeDashboardPort = 0;

  constructor(options: AegisServerOptions) {
    this.engine = options.engine;
    const cfg = this.engine.getConfig();
    this.host = options.host ?? '127.0.0.1';
    this.proxyPort = options.proxyPort ?? cfg.server.proxyPort;
    this.dashboardPort = options.dashboardPort ?? cfg.server.dashboardPort;
    this.uiDistDir = options.uiDistDir ?? null;

    this.engine.auditLogger.on('event', this.handleFirewallEvent);
    this.engine.auditLogger.on('clear', this.handleClear);
    this.engine.auditLogger.on('config', this.handleConfigUpdate);
  }

  public getPorts(): { proxyPort: number; dashboardPort: number } {
    return {
      proxyPort: this.activeProxyPort,
      dashboardPort: this.activeDashboardPort
    };
  }

  public async start(): Promise<{ proxyPort: number; dashboardPort: number }> {
    const shareServer = this.dashboardPort > 0 && this.dashboardPort === this.proxyPort;

    this.proxyServer = http.createServer((req, res) => {
      void this.handleRequest(req, res, shareServer);
    });
    this.attachWebSocket(this.proxyServer);

    this.activeProxyPort = await this.listenServer(this.proxyServer, this.proxyPort);

    if (!shareServer) {
      this.dashboardServer = http.createServer((req, res) => {
        void this.handleRequest(req, res, true);
      });
      this.attachWebSocket(this.dashboardServer);
      this.activeDashboardPort = await this.listenServer(
        this.dashboardServer,
        this.dashboardPort
      );
    } else {
      this.activeDashboardPort = this.activeProxyPort;
    }

    return this.getPorts();
  }

  public async stop(): Promise<void> {
    this.engine.auditLogger.off('event', this.handleFirewallEvent);
    this.engine.auditLogger.off('clear', this.handleClear);
    this.engine.auditLogger.off('config', this.handleConfigUpdate);

    for (const wss of this.wsServers) {
      for (const client of wss.clients) {
        client.terminate();
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    }
    this.wsServers.length = 0;

    if (this.proxyServer) {
      await new Promise<void>((resolve) => this.proxyServer!.close(() => resolve()));
      this.proxyServer = null;
    }
    if (this.dashboardServer) {
      await new Promise<void>((resolve) => this.dashboardServer!.close(() => resolve()));
      this.dashboardServer = null;
    }
  }

  private listenServer(server: http.Server, port: number): Promise<number> {
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, this.host, () => {
        server.off('error', reject);
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          resolve(addr.port);
        } else {
          resolve(port);
        }
      });
    });
  }

  private attachWebSocket(server: http.Server): void {
    const wss = new WebSocketServer({ server, path: '/ws' });
    wss.on('connection', (socket: WebSocket) => {
      const snapshot = {
        type: 'snapshot',
        events: this.engine.auditLogger.getEvents(250),
        stats: this.engine.getStats(),
        taintedContexts: this.engine.taintTracker.getTaintedContexts(),
        policy: this.engine.getConfig(),
        policyYaml: this.engine.getPolicyYaml(),
        scenarios: this.engine.simulator.listScenarios()
      };
      if (socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify(snapshot));
      }
    });
    this.wsServers.push(wss);
  }

  private broadcast(message: unknown): void {
    const raw = JSON.stringify(message);
    for (const wss of this.wsServers) {
      for (const client of wss.clients) {
        if (client.readyState === WebSocket.OPEN) {
          client.send(raw);
        }
      }
    }
  }

  private handleFirewallEvent = (event: FirewallEvent): void => {
    this.broadcast({
      type: 'event',
      event,
      stats: this.engine.getStats(),
      taintedContexts: this.engine.taintTracker.getTaintedContexts()
    });
  };

  private handleClear = (): void => {
    this.broadcast({
      type: 'clear',
      stats: this.engine.getStats(),
      taintedContexts: []
    });
  };

  private handleConfigUpdate = (): void => {
    this.broadcast({
      type: 'policy',
      policy: this.engine.getConfig(),
      policyYaml: this.engine.getPolicyYaml()
    });
  };

  private async handleRequest(
    req: IncomingMessage,
    res: ServerResponse,
    serveStatic: boolean
  ): Promise<void> {
    this.setCorsHeaders(res);

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
    const pathname = url.pathname;

    try {
      if (pathname === '/health' && req.method === 'GET') {
        this.sendJson(res, 200, {
          status: 'ok',
          service: 'aegismesh',
          version: '1.0.0',
          mode: this.engine.getConfig().mode,
          uptimeMs: Date.now() - this.startedAt,
          ports: this.getPorts()
        });
        return;
      }

      if (pathname === '/v1/intercept' && req.method === 'POST') {
        const body = await this.readJsonBody(req);
        const parsed = InterceptBodySchema.safeParse(body);
        if (!parsed.success) {
          this.sendJson(res, 400, {
            error: 'Invalid intercept request payload',
            details: parsed.error.flatten()
          });
          return;
        }
        const { decision, event } = this.engine.intercept({
          ...parsed.data,
          payload: parsed.data.payload ?? '',
          source: 'http-proxy'
        });
        this.sendJson(res, 200, { decision, event });
        return;
      }

      if (pathname === '/v1/events' && req.method === 'GET') {
        this.sendJson(res, 200, {
          events: this.engine.auditLogger.getEvents(250),
          stats: this.engine.getStats(),
          taintedContexts: this.engine.taintTracker.getTaintedContexts()
        });
        return;
      }

      if (pathname === '/v1/events' && req.method === 'DELETE') {
        this.engine.clearAll();
        this.sendJson(res, 200, { cleared: true, stats: this.engine.getStats() });
        return;
      }

      if (pathname === '/v1/events/export' && req.method === 'GET') {
        const events = this.engine.auditLogger.getEvents();
        const ndjson = events.map((e) => JSON.stringify(e)).join('\n') + (events.length ? '\n' : '');
        res.writeHead(200, {
          'Content-Type': 'application/x-ndjson; charset=utf-8',
          'Content-Disposition': 'attachment; filename="aegis-audit.jsonl"',
          'Content-Length': Buffer.byteLength(ndjson)
        });
        res.end(ndjson);
        return;
      }

      if (pathname === '/v1/telemetry' && req.method === 'POST') {
        const body = await this.readJsonBody(req);
        const parsed = TelemetryEventSchema.safeParse(body);
        if (!parsed.success) {
          this.sendJson(res, 400, {
            error: 'Invalid telemetry event payload',
            details: parsed.error.flatten()
          });
          return;
        }
        this.engine.auditLogger.record(parsed.data);
        this.sendJson(res, 202, { accepted: true, id: parsed.data.id });
        return;
      }

      if (pathname === '/v1/policy' && req.method === 'GET') {
        this.sendJson(res, 200, {
          policy: this.engine.getConfig(),
          policyYaml: this.engine.getPolicyYaml()
        });
        return;
      }

      if (pathname === '/v1/policy/mode' && req.method === 'PATCH') {
        const body = await this.readJsonBody(req);
        const parsed = ModePatchSchema.safeParse(body);
        if (!parsed.success) {
          this.sendJson(res, 400, { error: 'Invalid mode. Expected "enforce" or "audit".' });
          return;
        }
        const updated = this.engine.setMode(parsed.data.mode);
        this.sendJson(res, 200, { policy: updated, policyYaml: this.engine.getPolicyYaml() });
        return;
      }

      if (pathname === '/v1/scenarios' && req.method === 'GET') {
        this.sendJson(res, 200, { scenarios: this.engine.simulator.listScenarios() });
        return;
      }

      if (pathname.startsWith('/v1/simulate/') && req.method === 'POST') {
        const rawScenarioId = decodeURIComponent(pathname.slice('/v1/simulate/'.length));
        const resolved = resolveScenarioId(rawScenarioId);
        if (!resolved) {
          this.sendJson(res, 404, {
            error: `Unknown scenario "${rawScenarioId}"`,
            available: this.engine.simulator.listScenarios().map((s) => s.id)
          });
          return;
        }

        const syncMode = url.searchParams.get('sync') === 'true';
        if (syncMode) {
          const result = await this.engine.simulator.runScenario(
            resolved,
            (r) => this.engine.intercept(r).event,
            { stepDelayMs: 0 }
          );
          this.sendJson(res, 200, {
            started: true,
            completed: true,
            scenarioId: result.scenarioId,
            sessionId: result.sessionId,
            events: result.events
          });
          return;
        }

        void this.engine.simulator.runScenario(
          resolved,
          (r) => this.engine.intercept(r).event
        );
        this.sendJson(res, 202, {
          started: true,
          scenarioId: resolved
        });
        return;
      }

      if (serveStatic) {
        this.serveDashboardAsset(pathname, res);
        return;
      }

      this.sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Internal server error';
      const status = message === 'Payload too large' ? 413 : message === 'Invalid JSON body' ? 400 : 500;
      this.sendJson(res, status, { error: message });
    }
  }

  private serveDashboardAsset(pathname: string, res: ServerResponse): void {
    if (!this.uiDistDir || !fs.existsSync(this.uiDistDir)) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><body style="background:#09090B;color:#FAFAFA;font-family:monospace;padding:32px;"><h1>AegisMesh Firewall</h1><p>UI assets not built yet. Run <code>npm run build</code>.</p></body></html>'
      );
      return;
    }

    const rootDir = path.resolve(this.uiDistDir);
    const relativePath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const candidate = path.resolve(rootDir, relativePath);

    // Prevent directory traversal outside uiDistDir
    if (!candidate.startsWith(rootDir)) {
      this.sendJson(res, 403, { error: 'Forbidden' });
      return;
    }

    let targetFile = candidate;
    if (!fs.existsSync(targetFile) || fs.statSync(targetFile).isDirectory()) {
      targetFile = path.join(rootDir, 'index.html');
    }

    if (!fs.existsSync(targetFile)) {
      this.sendJson(res, 404, { error: 'Dashboard index.html not found' });
      return;
    }

    const ext = path.extname(targetFile).toLowerCase();
    const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
    const headers: Record<string, string> = { 'Content-Type': contentType };
    if (ext === '.html') {
      headers['Content-Security-Policy'] =
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss: http://127.0.0.1:* http://localhost:*; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'";
    }
    res.writeHead(200, headers);
    fs.createReadStream(targetFile).pipe(res);
  }

  private readJsonBody(req: IncomingMessage): Promise<unknown> {
    return new Promise((resolve, reject) => {
      let size = 0;
      const chunks: Buffer[] = [];

      req.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          req.destroy();
          reject(new Error('Payload too large'));
          return;
        }
        chunks.push(chunk);
      });

      req.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        if (!raw) {
          resolve({});
          return;
        }
        try {
          resolve(JSON.parse(raw));
        } catch {
          reject(new Error('Invalid JSON body'));
        }
      });

      req.on('error', reject);
    });
  }

  private setCorsHeaders(res: ServerResponse): void {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
  }

  private sendJson(res: ServerResponse, statusCode: number, data: unknown): void {
    const body = JSON.stringify(data);
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(body)
    });
    res.end(body);
  }
}
