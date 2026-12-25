import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { AegisConfigSchema, DEFAULT_CONFIG, type AegisConfig } from './schema.js';
import type { TrustTier } from '../types.js';

export function parseConfigYaml(yamlContent: string): AegisConfig {
  const parsed = YAML.parse(yamlContent);
  return AegisConfigSchema.parse(parsed ?? {});
}

export function serializeConfigYaml(config: AegisConfig): string {
  return YAML.stringify(config, { indent: 2 });
}

export function loadConfig(configPath?: string): { config: AegisConfig; sourcePath: string | null } {
  const candidates = configPath
    ? [path.resolve(configPath)]
    : [
        path.resolve(process.cwd(), 'aegis.yaml'),
        path.resolve(process.cwd(), 'aegis.yml'),
        path.resolve(process.cwd(), 'aegis.example.yaml')
      ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      const content = fs.readFileSync(candidate, 'utf8');
      return {
        config: parseConfigYaml(content),
        sourcePath: candidate
      };
    }
  }

  if (configPath) {
    throw new Error(`AegisMesh config file not found: ${path.resolve(configPath)}`);
  }

  return {
    config: structuredClone(DEFAULT_CONFIG),
    sourcePath: null
  };
}

export function getTrustTier(config: AegisConfig, toolName: string): TrustTier {
  if (config.trustTiers.UNTRUSTED.includes(toolName)) {
    return 'UNTRUSTED';
  }
  if (config.trustTiers.SENSITIVE_SINK.includes(toolName)) {
    return 'SENSITIVE_SINK';
  }
  if (config.trustTiers.TRUSTED.includes(toolName)) {
    return 'TRUSTED';
  }
  return 'UNKNOWN';
}
