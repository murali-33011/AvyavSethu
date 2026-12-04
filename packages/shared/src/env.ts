import { config as loadDotenv } from 'dotenv';
import { resolve } from 'node:path';
import { z } from 'zod';
loadDotenv({path:resolve(process.cwd(),'.env')});
loadDotenv({path:resolve(process.cwd(),'../../.env')});

const booleanString = z.enum(['true', 'false']).default('true').transform((v) => v === 'true');
const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  SETHU_MODE: z.enum(['live', 'mock', 'record', 'replay']).default('live'),
  SETHU_API_BASE: z.string().url(),
  SETHU_API_KEY: z.string().optional().default(''),
  SETHU_ISSUANCE_ENABLED: booleanString.default(false),
  SETHU_STATUS_WRITES_ENABLED: booleanString.default(false),
  SETHU_PRESENTATIONS_ENABLED: booleanString.default(false),
  DATABASE_URL: z.string().min(1),
  DATABASE_ADMIN_URL: z.string().min(1),
  APP_DB_PASSWORD: z.string().min(16),
  AGENTS_MODE: z.enum(['stub', 'live']).default('stub'),
  AGENTS_BASE_URL: z.string().url().default('http://agents:8100'),
  AGENTS_SHARED_SECRET: z.string().min(32),
  SIGNER_KEK: z.string().min(32),
  PLEDGE_PSEUDONYM_KEY: z.string().min(32),
  SESSION_SECRET: z.string().min(32),
  PRESENTER_PIN: z.string().min(6),
  CREDENTIAL_BUDGET: z.coerce.number().int().positive().max(400).default(400),
  DEMO_ATTACKS_ENABLED: booleanString
}).superRefine((v, ctx) => {
  if (v.SETHU_MODE === 'live' && !v.SETHU_API_KEY) ctx.addIssue({ code: 'custom', path: ['SETHU_API_KEY'], message: 'Required when SETHU_MODE=live' });
  if (v.NODE_ENV === 'production' && v.SETHU_MODE === 'live' && !v.PRESENTER_PIN) ctx.addIssue({ code: 'custom', path: ['PRESENTER_PIN'], message: 'Required in production' });
});

export type AppEnv = z.infer<typeof schema>;
export function loadEnv(source: NodeJS.ProcessEnv = process.env): AppEnv {
  const parsed = schema.safeParse(source);
  if (!parsed.success) {
    const missing = [...new Set(parsed.error.issues.map((i) => i.path.join('.')))].join(', ');
    throw new Error(`Invalid environment configuration. Check: ${missing}`);
  }
  return parsed.data;
}
