import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
const roots = ['apps','packages','services','contracts','config','docs','scripts','infra'];
const ignored = new Set(['node_modules','.git','dist','coverage']);
const patterns = [/sk_sethu_[A-Za-z0-9_-]+/, /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, /(?:SETHU_API_KEY|AGENTS_SHARED_SECRET|SESSION_SECRET|SIGNER_KEK|PLEDGE_PSEUDONYM_KEY|DATABASE_ADMIN_URL)\s*[:=]\s*(["'])(?:(?!\1).){12,}\1/];
const findings = [];
async function walk(path) {
  let entries; try { entries = await readdir(path, { withFileTypes: true }); } catch { return; }
  for (const entry of entries) {
    if (ignored.has(entry.name)) continue;
    const file = join(path, entry.name);
    if (entry.isDirectory()) await walk(file);
    else if (/\.(?:ts|tsx|js|mjs|json|ya?ml|sql|md|env|txt)$/.test(entry.name) && entry.name !== '.env.example') {
      const body = await readFile(file, 'utf8');
      if (patterns.some((pattern) => pattern.test(body))) findings.push(file);
    }
  }
}
for (const root of roots) await walk(root);
if (findings.length) { console.error(`Potential secret material detected in ${findings.length} file(s):\n${findings.join('\n')}`); process.exit(1); }
console.log('Secret scan passed.');
