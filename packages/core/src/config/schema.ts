import { z } from 'zod';

export const AegisConfigSchema = z.object({
  version: z.string().default('1.0'),
  mode: z.enum(['enforce', 'audit']).default('enforce'),
  server: z
    .object({
      proxyPort: z.number().int().min(1).max(65535).default(4311),
      dashboardPort: z.number().int().min(1).max(65535).default(4310)
    })
    .default({}),
  trustTiers: z
    .object({
      UNTRUSTED: z
        .array(z.string())
        .default(['web_fetch', 'read_email', 'github_read_issue', 'read_external_file']),
      SENSITIVE_SINK: z
        .array(z.string())
        .default([
          'shell_exec',
          'fs_write',
          'http_post',
          'send_email',
          'memory_write',
          'delegate_agent'
        ]),
      TRUSTED: z.array(z.string()).default(['fs_read_local', 'calculator'])
    })
    .default({}),
  rules: z
    .object({
      blockSensitiveSinkWhenTainted: z.boolean().default(true),
      blockCrossAgentTaintPropagation: z.boolean().default(false),
      maxDelegationDepth: z.number().int().min(1).max(100).default(4),
      maxIdenticalPayloadRepeats: z.number().int().min(1).max(100).default(2),
      riskScoreThreshold: z.number().min(0).max(100).default(60)
    })
    .default({}),
  allowlist: z
    .object({
      domains: z.array(z.string()).default(['api.github.com']),
      tools: z.array(z.string()).default([])
    })
    .default({})
});

export type AegisConfig = z.infer<typeof AegisConfigSchema>;

export const DEFAULT_CONFIG: AegisConfig = AegisConfigSchema.parse({});

export const DEFAULT_CONFIG_YAML = `version: "1.0"
mode: "enforce" # "enforce" | "audit"
server:
  proxyPort: 4311
  dashboardPort: 4310

trustTiers:
  UNTRUSTED:
    - "web_fetch"
    - "read_email"
    - "github_read_issue"
    - "read_external_file"
  SENSITIVE_SINK:
    - "shell_exec"
    - "fs_write"
    - "http_post"
    - "send_email"
    - "memory_write"
    - "delegate_agent"
  TRUSTED:
    - "fs_read_local"
    - "calculator"

rules:
  blockSensitiveSinkWhenTainted: true
  blockCrossAgentTaintPropagation: false # true = hard block, false = propagate taint & inspect
  maxDelegationDepth: 4
  maxIdenticalPayloadRepeats: 2 # Breaks self-replicating AI worms
  riskScoreThreshold: 60 # 0-100; payloads >= threshold are blocked in enforce mode

allowlist:
  domains:
    - "api.github.com"
  tools: []
`;
