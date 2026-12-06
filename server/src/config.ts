import { resolve } from 'node:path';
import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  DB_PATH: z.string().default(resolve(process.cwd(), 'data', 'relayguard.db')),
  DELIVERY_TIMEOUT_MS: z.coerce.number().int().min(250).max(30000).default(5000),
  MAX_RESPONSE_BYTES: z.coerce.number().int().min(1024).max(1048576).default(16384),
  MAX_ATTEMPTS: z.coerce.number().int().min(1).max(10).default(5),
  CIRCUIT_FAILURE_THRESHOLD: z.coerce.number().int().min(2).max(20).default(4),
  CIRCUIT_COOLDOWN_MS: z.coerce.number().int().min(1000).max(300000).default(30000),
  WORKER_POLL_MS: z.coerce.number().int().min(50).max(10000).default(250),
  LEASE_DURATION_MS: z.coerce.number().int().min(1000).max(60000).default(15000),
  SIGNATURE_TOLERANCE_SEC: z.coerce.number().int().min(30).max(3600).default(300),
  ROTATION_GRACE_SEC: z.coerce.number().int().min(60).max(604800).default(86400),
  DNS_LOOKUP_TIMEOUT_MS: z.coerce.number().int().min(100).max(10000).default(2000),
  ENABLE_DEMO_SINKS: z
    .string()
    .optional()
    .transform((v) => (v === undefined ? true : v === 'true')),
  CORS_ORIGIN: z.string().default('*'),
});

export type AppConfig = z.infer<typeof envSchema>;

export function loadConfig(overrides: Partial<Record<string, string | number | boolean>> = {}): AppConfig {
  const merged = {
    ...process.env,
    ...Object.fromEntries(
      Object.entries(overrides)
        .filter(([, value]) => value !== undefined)
        .map(([key, value]) => [key, String(value)])
    ),
  };
  return envSchema.parse(merged);
}
