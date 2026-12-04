import { readFile } from 'node:fs/promises';
import { loadEnv } from '../packages/shared/src/env.ts';
import { SethuClient } from '../packages/sethu-client/src/client.ts';
import { parseIdentityConfig, runPreflight } from '../packages/sethu-client/src/preflight.ts';

const env = loadEnv();
const configPath = new URL('../config/sethu.ids.json', import.meta.url);
let raw;
try {
  raw = JSON.parse(await readFile(configPath, 'utf8'));
} catch {
  console.error('Preflight blocked: config/sethu.ids.json is missing or invalid. Obtain the provisioned 15-DID, 10-schema manifest from the SETHU team; do not create live identities here.');
  process.exit(2);
}
const config = parseIdentityConfig(raw);
const client = new SethuClient({ baseUrl: env.SETHU_API_BASE, apiKey: env.SETHU_API_KEY, mode: env.SETHU_MODE });
const report = await runPreflight(client, config);
console.log(JSON.stringify(report, null, 2));
if (!report.ready) process.exit(1);
