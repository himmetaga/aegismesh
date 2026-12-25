import { spawn, type ChildProcess } from 'node:child_process';
import type { Readable, Writable } from 'node:stream';
import { FirewallEngine } from '../engine.js';
import type { FirewallEvent } from '../types.js';

export const AEGIS_JSONRPC_BLOCKED_CODE = -32001;

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: unknown;
}

interface PendingToolCall {
  toolName: string;
  sessionId: string;
  agentId: string;
}

export interface McpStdioProxyOptions {
  engine: FirewallEngine;
  sessionId?: string;
  agentId?: string;
  clientIn: Readable;
  clientOut: Writable;
  serverIn: Writable;
  serverOut: Readable;
  logStream?: Writable;
  reportUrl?: string;
}

export class McpStdioProxy {
  private readonly engine: FirewallEngine;
  private readonly defaultSessionId: string;
  private readonly defaultAgentId: string;
  private readonly clientIn: Readable;
  private readonly clientOut: Writable;
  private readonly serverIn: Writable;
  private readonly serverOut: Readable;
  private readonly logStream?: Writable;
  private readonly reportUrl?: string;
  private readonly pendingCalls = new Map<string, PendingToolCall>();
  private clientBuffer = '';
  private serverBuffer = '';
  private attached = false;

  constructor(options: McpStdioProxyOptions) {
    this.engine = options.engine;
    this.defaultSessionId = options.sessionId ?? 'mcp-stdio-session';
    this.defaultAgentId = options.agentId ?? 'MCPClientAgent';
    this.clientIn = options.clientIn;
    this.clientOut = options.clientOut;
    this.serverIn = options.serverIn;
    this.serverOut = options.serverOut;
    this.logStream = options.logStream;
    this.reportUrl = options.reportUrl ? options.reportUrl.replace(/\/+$/, '') : undefined;
  }

  public start(): void {
    if (this.attached) return;
    this.attached = true;

    this.clientIn.on('data', this.onClientData);
    this.serverOut.on('data', this.onServerData);
    if (this.reportUrl) {
      this.engine.auditLogger.on('event', this.forwardTelemetry);
    }
  }

  public stop(): void {
    if (!this.attached) return;
    this.attached = false;

    this.clientIn.off('data', this.onClientData);
    this.serverOut.off('data', this.onServerData);
    if (this.reportUrl) {
      this.engine.auditLogger.off('event', this.forwardTelemetry);
    }
  }

  private forwardTelemetry = (event: FirewallEvent): void => {
    if (!this.reportUrl) return;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1200);
    fetch(`${this.reportUrl}/v1/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(event),
      signal: controller.signal
    })
      .catch(() => {
        // Non-blocking telemetry: never disrupt MCP stdio transport
      })
      .finally(() => {
        clearTimeout(timer);
      });
  };

  private log(message: string): void {
    if (this.logStream) {
      this.logStream.write(`[AegisMesh MCP] ${message}\n`);
    }
  }

  private onClientData = (chunk: Buffer | string): void => {
    this.clientBuffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    const lines = this.clientBuffer.split(/\r?\n/);
    this.clientBuffer = lines.pop() ?? '';

    for (const line of lines) {
      if (!line.trim()) continue;
      this.handleClientLine(line);
    }
  };

  private onServerData = (chunk: Buffer | string): void => {
    this.serverBuffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    const lines = this.serverBuffer.split(/\r?\n/);
    this.serverBuffer = lines.pop() ?? '';

    for (const line of lines) {
      if (!line.trim()) continue;
      this.handleServerLine(line);
    }
  };

  private handleClientLine(rawLine: string): void {
    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(rawLine) as JsonRpcMessage;
    } catch {
      this.serverIn.write(`${rawLine}\n`);
      return;
    }

    if (msg.method === 'tools/call' && msg.params && typeof msg.params === 'object') {
      const toolName =
        typeof msg.params.name === 'string' ? msg.params.name : 'unknown_tool';
      const args = msg.params.arguments ?? {};
      const meta =
        msg.params._meta && typeof msg.params._meta === 'object'
          ? (msg.params._meta as Record<string, unknown>)
          : {};
      const sessionId =
        typeof meta.sessionId === 'string' ? meta.sessionId : this.defaultSessionId;
      const agentId =
        typeof meta.agentId === 'string' ? meta.agentId : this.defaultAgentId;
      const toAgent = typeof meta.toAgent === 'string' ? meta.toAgent : undefined;

      const { decision } = this.engine.intercept({
        sessionId,
        fromAgent: agentId,
        toAgent,
        toolName,
        direction: 'request',
        payload: args,
        source: 'mcp-stdio'
      });

      if (decision.action === 'BLOCK') {
        this.log(`BLOCKED tools/call "${toolName}" [${decision.ruleId}]: ${decision.reason}`);
        if (msg.id !== undefined) {
          const errorResponse = {
            jsonrpc: '2.0',
            id: msg.id,
            error: {
              code: AEGIS_JSONRPC_BLOCKED_CODE,
              message: `Blocked by AegisMesh Firewall: ${decision.reason}`,
              data: {
                ruleId: decision.ruleId,
                reason: decision.reason,
                riskScore: decision.riskScore,
                taintChain: decision.taintChain,
                findings: decision.findings
              }
            }
          };
          this.clientOut.write(`${JSON.stringify(errorResponse)}\n`);
        }
        return;
      }

      if (msg.id !== undefined && msg.id !== null) {
        this.pendingCalls.set(String(msg.id), { toolName, sessionId, agentId });
      }
    }

    this.serverIn.write(`${rawLine}\n`);
  }

  private handleServerLine(rawLine: string): void {
    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(rawLine) as JsonRpcMessage;
    } catch {
      this.clientOut.write(`${rawLine}\n`);
      return;
    }

    if (msg.id !== undefined && msg.id !== null) {
      const key = String(msg.id);
      const pending = this.pendingCalls.get(key);
      if (pending) {
        this.pendingCalls.delete(key);
        if (msg.result !== undefined) {
          const { decision } = this.engine.intercept({
            sessionId: pending.sessionId,
            fromAgent: pending.agentId,
            toolName: pending.toolName,
            direction: 'response',
            payload: msg.result,
            source: 'mcp-stdio'
          });

          if (decision.action === 'BLOCK') {
            this.log(
              `BLOCKED tools/call response "${pending.toolName}" [${decision.ruleId}]: ${decision.reason}`
            );
            const errorResponse = {
              jsonrpc: '2.0',
              id: msg.id,
              error: {
                code: AEGIS_JSONRPC_BLOCKED_CODE,
                message: `Blocked by AegisMesh Firewall: ${decision.reason}`,
                data: {
                  ruleId: decision.ruleId,
                  reason: decision.reason,
                  riskScore: decision.riskScore,
                  taintChain: decision.taintChain
                }
              }
            };
            this.clientOut.write(`${JSON.stringify(errorResponse)}\n`);
            return;
          }
        }
      }
    }

    this.clientOut.write(`${rawLine}\n`);
  }
}

export interface SpawnWrappedMcpOptions {
  command: string;
  args: string[];
  engine: FirewallEngine;
  sessionId?: string;
  agentId?: string;
  clientIn?: Readable;
  clientOut?: Writable;
  logStream?: Writable;
  reportUrl?: string;
}

export function spawnWrappedMcpServer(options: SpawnWrappedMcpOptions): {
  child: ChildProcess;
  proxy: McpStdioProxy;
} {
  // Avoid shell: true when spawning direct executables (e.g. node.exe or paths with spaces).
  // Only use shell on Windows for bare .cmd shims like `npx` / `npm` where Windows requires cmd.exe.
  const isWin = process.platform === 'win32';
  const needsWindowsShell =
    isWin && !/[\\/]/.test(options.command) && !/\.exe$/i.test(options.command);

  const child = spawn(options.command, options.args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: needsWindowsShell
  });

  if (!child.stdin || !child.stdout) {
    throw new Error(`Failed to attach stdio pipes to MCP command: ${options.command}`);
  }

  const logStream = options.logStream ?? process.stderr;
  if (child.stderr) {
    child.stderr.on('data', (chunk: Buffer) => {
      logStream.write(chunk);
    });
  }

  const proxy = new McpStdioProxy({
    engine: options.engine,
    sessionId: options.sessionId,
    agentId: options.agentId,
    clientIn: options.clientIn ?? process.stdin,
    clientOut: options.clientOut ?? process.stdout,
    serverIn: child.stdin,
    serverOut: child.stdout,
    logStream,
    reportUrl: options.reportUrl
  });

  proxy.start();

  child.on('exit', () => {
    proxy.stop();
  });

  return { child, proxy };
}
