import { loadEnv } from '../packages/shared/src/env.ts';
import { SethuClient } from '../packages/sethu-client/src/client.ts';

const env = loadEnv();
const client = new SethuClient({ baseUrl: env.SETHU_API_BASE, apiKey: env.SETHU_API_KEY, mode: env.SETHU_MODE });
try {
  const health = await fetch(new URL('/health', env.SETHU_API_BASE), { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(10_000) });
  console.log(`SETHU platform health: HTTP ${health.status}`);
  if (!health.ok) process.exitCode = 1;
  if (env.SETHU_MODE === 'live') {
    // Authenticated, read-only request. No DID/schema/credential is created.
    const dids = await client.request('GET', '/v1/dids');
    console.log(`Authenticated team wallet: HTTP ${dids.call.status}`);
  }
} catch (error) {
  if (error && typeof error === 'object' && 'status' in error && error.status === 401) {
    console.error('SETHU returned HTTP 401. Stop; do not retry or request another key.');
    process.exitCode = 2;
  } else {
    console.error(error instanceof Error ? error.message : 'SETHU smoke check failed.');
    process.exitCode = 1;
  }
}
