import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const root = process.cwd();
const manifest = JSON.parse(readFileSync(join(root, 'config/sethu.ids.json'), 'utf8'));
const dids = Object.values(manifest.dids);
assert.equal(dids.length, 20, 'configured SETHU roster must contain the 15 original identities and five additional holders');
assert.equal(new Set(dids.map((item) => item.did)).size, 20, 'all configured SETHU DIDs must be unique');
assert.ok(dids.every((item) => typeof item.did === 'string' && item.did.startsWith('did:sethu:')), 'every roster entry must contain a SETHU DID');
assert.ok(dids.every((item) => ['issuer', 'holder', 'verifier'].includes(item.role)), 'every roster entry must declare a supported role');
assert.equal(manifest.issuerApprovals.length, 10, 'exactly ten issuer/schema requests are expected');
assert.deepEqual([...Object.keys(manifest.schemas)].sort(), ['S1','S10','S2','S3','S4','S5','S6','S7','S8','S9'].sort());
assert.equal(manifest.dids.D6?.did, 'did:sethu:bde01df17859cd82628ccba4d0104262', 'D6 must be the supplied Witness/Auditor issuer');
assert.ok(manifest.issuerApprovals.every((x) => x.status === 'Approved'), 'all ten issuer approvals passed live preflight');
for (const [key, schema] of Object.entries(manifest.schemas)) {
  assert.ok(manifest.dids[schema.issuer], `${key} references an issuer present in the configured DID roster`);
  const path = join(root, `config/schemas/${key.toLowerCase()}.json`);
  assert.ok(statSync(path).isFile(), `${key} schema file exists`);
  const doc = JSON.parse(readFileSync(path, 'utf8'));
  assert.ok(doc.properties && Object.keys(doc.properties).length > 0, `${key} schema has claim properties`);
  assert.ok(Array.isArray(doc.required), `${key} schema declares required claims`);
}
for (const dir of ['apps','packages','config','infra','scripts']) {
  const walk = (path) => {
    for (const name of readdirSync(path)) {
      if (name === 'node_modules' || name === 'dist') continue;
      const file = join(path, name);
      if (statSync(file).isDirectory()) walk(file);
      else if (name !== 'contract-test.mjs' && /\.(ts|tsx|json|sql|mjs)$/.test(name)) {
        const source = readFileSync(file, 'utf8');
        assert.ok(!/D16|D17|D18/.test(source), `${file} must not invent D16-D18`);
      }
    }
  };
  walk(join(root, dir));
}
console.log('Contract checks passed: 20 configured SETHU DIDs, unique identities, supported roles, D6 issuer, ten schemas, and ten approved issuer/schema mappings.');
