import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import type { FirewallEvent } from '../types.js';

export interface AuditLoggerOptions {
  logFilePath?: string | null;
  maxMemoryEvents?: number;
}

export class AuditLogger extends EventEmitter {
  private readonly events: FirewallEvent[] = [];
  private readonly maxMemoryEvents: number;
  private readonly logFilePath: string | null;

  constructor(options: AuditLoggerOptions = {}) {
    super();
    this.maxMemoryEvents = options.maxMemoryEvents ?? 1000;
    this.logFilePath = options.logFilePath === undefined ? null : options.logFilePath;

    if (this.logFilePath) {
      const dir = path.dirname(this.logFilePath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    }
  }

  public record(event: FirewallEvent): void {
    this.events.push(event);
    if (this.events.length > this.maxMemoryEvents) {
      this.events.shift();
    }

    if (this.logFilePath) {
      const line = `${JSON.stringify(event)}\n`;
      fs.promises.appendFile(this.logFilePath, line, 'utf8').catch(() => {
        // Non-fatal: never crash firewall pipeline on disk write errors
      });
    }

    this.emit('event', event);
  }

  public getEvents(limit?: number): FirewallEvent[] {
    if (limit !== undefined && limit > 0) {
      return this.events.slice(-limit);
    }
    return [...this.events];
  }

  public clear(): void {
    this.events.length = 0;
    this.emit('clear');
  }
}
