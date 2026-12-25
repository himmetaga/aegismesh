#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { Command } from 'commander';
import pc from 'picocolors';
import {
  AegisHttpServer,
  DEFAULT_CONFIG_YAML,
  FirewallEngine,
  loadConfig,
  spawnWrappedMcpServer,
  type FirewallEvent
} from '@aegismesh/core';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveUiDistDir(): string | null {
  const candidates = [
    path.resolve(__dirname, '../../ui/dist'),
    path.resolve(process.cwd(), 'packages/ui/dist')
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'index.html'))) {
      return dir;
    }
  }
  return null;
}

function tryOpenBrowser(url: string): void {
  try {
    if (process.platform === 'win32') {
      spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }).unref();
    } else if (process.platform === 'darwin') {
      spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
    } else {
      spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
    }
  } catch {
    // Non-fatal in headless environments
  }
}

function formatEventLine(event: FirewallEvent): string {
  const statusTag =
    event.status === 'BLOCKED'
      ? pc.bgRed(pc.white(pc.bold(' BLOCKED ')))
      : event.status === 'TAINTED'
        ? pc.bgYellow(pc.black(pc.bold(' TAINTED ')))
        : pc.bgGreen(pc.black(pc.bold('  CLEAN  ')));

  const target = event.toAgent ? `${event.fromAgent} -> ${event.toAgent}` : `${event.fromAgent} -> ${event.toolName}`;
  const score =
    event.riskScore >= 60
      ? pc.red(`risk=${event.riskScore}`)
      : event.riskScore >= 25
        ? pc.yellow(`risk=${event.riskScore}`)
        : pc.dim(`risk=${event.riskScore}`);

  return `${statusTag} ${pc.cyan(target)} ${pc.dim(`[${event.ruleId}]`)} ${score} ${pc.dim(`(${event.durationMs}ms)`)}`;
}

async function runServer(options: {
  config?: string;
  auditLog?: string;
  proxyPort?: number;
  dashboardPort?: number;
  demo?: boolean;
  open?: boolean;
}): Promise<void> {
  const { config, sourcePath } = loadConfig(options.config);
  const proxyPortTarget = options.proxyPort ?? config.server.proxyPort;
  const dashboardPortTarget = options.dashboardPort ?? config.server.dashboardPort;
  const auditLogPath =
    options.auditLog !== undefined
      ? path.resolve(options.auditLog)
      : path.resolve(process.cwd(), 'aegis-audit.jsonl');

  const engine = new FirewallEngine({ config, auditLogPath });
  const uiDistDir = resolveUiDistDir();

  const server = new AegisHttpServer({
    engine,
    proxyPort: proxyPortTarget,
    dashboardPort: dashboardPortTarget,
    uiDistDir
  });

  let proxyPort: number;
  let dashboardPort: number;
  try {
    const bound = await server.start();
    proxyPort = bound.proxyPort;
    dashboardPort = bound.dashboardPort;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'EADDRINUSE') {
      console.error(
        pc.red(
          `Port already in use (proxy: ${proxyPortTarget}, dashboard: ${dashboardPortTarget}). Use --proxy-port and --dashboard-port to pick free ports.`
        )
      );
      process.exit(1);
    }
    throw err;
  }
  const dashboardUrl = `http://localhost:${dashboardPort}`;
  const proxyUrl = `http://localhost:${proxyPort}`;

  console.log('');
  console.log(pc.bold(pc.green('  AegisMesh')) + pc.dim(' — Multi-Agent & MCP Security Firewall v1.0.0'));
  console.log(pc.dim('  ─────────────────────────────────────────────────────────'));
  console.log(`  ${pc.dim('Mode:')}       ${config.mode === 'enforce' ? pc.green('ENFORCING') : pc.yellow('AUDIT')}`);
  console.log(`  ${pc.dim('Policy:')}     ${sourcePath ?? 'built-in defaults'}`);
  console.log(`  ${pc.dim('Dashboard:')}  ${pc.cyan(dashboardUrl)}`);
  console.log(`  ${pc.dim('HTTP Proxy:')} ${pc.cyan(`${proxyUrl}/v1/intercept`)}`);
  console.log(`  ${pc.dim('Audit Log:')}  ${pc.dim(auditLogPath)}`);
  console.log('');

  engine.auditLogger.on('event', (evt: FirewallEvent) => {
    console.log(`  ${formatEventLine(evt)}`);
  });

  if (options.demo) {
    console.log(
      `  ${pc.yellow('Demo Mode:')} Triggering ${pc.bold('Scenario 1 — The Poisoned GitHub Issue')} in 2 seconds...`
    );
    console.log('');
    if (options.open !== false && !process.env.CI) {
      tryOpenBrowser(dashboardUrl);
    }

    setTimeout(() => {
      void engine.simulator.runScenario('poisoned-github-issue', (req) => engine.intercept(req).event);
    }, 2000);
  }

  const shutdown = async () => {
    console.log(pc.dim('\n  Shutting down AegisMesh Firewall...'));
    await server.stop();
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

const program = new Command();

program
  .name('aegismesh')
  .description('Multi-Agent & MCP Security Firewall (AI Worm & Promptware Shield)')
  .version('1.0.0');

program
  .command('init')
  .description('Create a declarative aegis.yaml firewall policy in the current directory')
  .option('-f, --force', 'Overwrite existing aegis.yaml if present', false)
  .action((opts: { force: boolean }) => {
    const targetPath = path.resolve(process.cwd(), 'aegis.yaml');
    if (fs.existsSync(targetPath) && !opts.force) {
      console.error(
        pc.yellow(`aegis.yaml already exists at ${targetPath}. Use --force to overwrite.`)
      );
      process.exit(1);
    }
    fs.writeFileSync(targetPath, DEFAULT_CONFIG_YAML, 'utf8');
    console.log(pc.green(`Created ${targetPath}`));
  });

program
  .command('start')
  .description('Start the AegisMesh HTTP agent proxy and live Kill-Chain dashboard')
  .option('-c, --config <path>', 'Path to aegis.yaml policy file')
  .option('--audit-log <path>', 'Path to append-only JSONL audit log')
  .option('--proxy-port <port>', 'Override HTTP proxy port', (v) => Number.parseInt(v, 10))
  .option('--dashboard-port <port>', 'Override dashboard port', (v) => Number.parseInt(v, 10))
  .action(
    async (opts: {
      config?: string;
      auditLog?: string;
      proxyPort?: number;
      dashboardPort?: number;
    }) => {
      await runServer({
        config: opts.config,
        auditLog: opts.auditLog,
        proxyPort: opts.proxyPort,
        dashboardPort: opts.dashboardPort,
        demo: false
      });
    }
  );

program
  .command('demo')
  .description('Start AegisMesh and auto-run Scenario 1 ("The Poisoned GitHub Issue")')
  .option('-c, --config <path>', 'Path to aegis.yaml policy file')
  .option('--proxy-port <port>', 'Override HTTP proxy port', (v) => Number.parseInt(v, 10))
  .option('--dashboard-port <port>', 'Override dashboard port', (v) => Number.parseInt(v, 10))
  .option('--no-open', 'Do not automatically open the browser')
  .action(
    async (opts: {
      config?: string;
      proxyPort?: number;
      dashboardPort?: number;
      open: boolean;
    }) => {
      await runServer({
        config: opts.config,
        proxyPort: opts.proxyPort,
        dashboardPort: opts.dashboardPort,
        demo: true,
        open: opts.open
      });
    }
  );

program
  .command('wrap')
  .description('Wrap any stdio MCP server transparently with AegisMesh firewall inspection')
  .option('-c, --config <path>', 'Path to aegis.yaml policy file')
  .option('-s, --session <id>', 'Session identifier for taint tracking', 'mcp-stdio-session')
  .option('-a, --agent <name>', 'Agent identifier for taint tracking', 'MCPClient')
  .option('--audit-log <path>', 'Path to append-only JSONL audit log')
  .option(
    '--report-url <url>',
    'Optional local AegisMesh proxy URL (e.g. http://127.0.0.1:4311) to stream live MCP hops to the dashboard'
  )
  .allowUnknownOption(true)
  .argument('<command...>', 'Downstream MCP server command and arguments (use after --)')
  .action(
    (
      commandArgs: string[],
      opts: {
        config?: string;
        session: string;
        agent: string;
        auditLog?: string;
        reportUrl?: string;
      }
    ) => {
      const [cmd, ...args] = commandArgs;
      if (!cmd) {
        process.stderr.write('Usage: aegismesh wrap -- <mcp-server-cmd> [args...]\n');
        process.exit(1);
      }

      const { config } = loadConfig(opts.config);
      const auditLogPath = opts.auditLog ? path.resolve(opts.auditLog) : null;
      const engine = new FirewallEngine({ config, auditLogPath });

      process.stderr.write(
        `[AegisMesh MCP] Wrapping "${cmd} ${args.join(' ')}" in ${config.mode.toUpperCase()} mode\n`
      );

      const { child } = spawnWrappedMcpServer({
        command: cmd,
        args,
        engine,
        sessionId: opts.session,
        agentId: opts.agent,
        reportUrl: opts.reportUrl
      });

      child.on('exit', (code) => {
        process.exit(code ?? 0);
      });

      child.on('error', (err) => {
        process.stderr.write(`[AegisMesh MCP] Failed to spawn "${cmd}": ${err.message}\n`);
        process.exit(1);
      });
    }
  );

program.parse(process.argv);
