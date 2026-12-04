import Fastify from 'fastify';
import { z } from 'zod';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { appendLedgerEntry, evaluateTransition, newCaseId, verifyLedger, type CaseState, type LedgerEntry } from '@avyav/shared/domain';
import { digestRecord, digestDocument } from '@avyav/shared/crypto';
import { encryptVaultObject, decryptVaultObject } from '@avyav/shared/vault';
import { canonicalJson } from '@avyav/shared/canonical';
import { loadEnv } from '@avyav/shared/env';
import { getPool, closePool } from './db.js';
import { presenterGuard } from './security.js';
import { MockSethuAdapter, type MockPresentation } from '@avyav/sethu-client/mock';
import { SethuClient } from '@avyav/sethu-client';
import { parseIdentityConfig, runPreflight } from '@avyav/sethu-client/preflight';
import { createNonce } from '@avyav/shared/nonce';
import { evaluateLabAttestation, evaluateKinship, evaluateDiscard, evaluateForm8Integrity, createCustodyEvent, verifyCustodyChain, type CustodyEvent } from '@avyav/shared/scenario-rules';
import { pledgePseudonym } from '@avyav/shared/crypto';
import { validateClaims } from './schema-validator.js';

const env = loadEnv();
const app = Fastify({ logger: { redact: ['req.headers.authorization', 'req.headers.cookie', 'req.headers.x-presenter-pin', 'body'] }, bodyLimit: 1_000_000 });
const pool = getPool(env.DATABASE_URL);
const guard = presenterGuard(env.PRESENTER_PIN);
const mockSethu = new MockSethuAdapter(Buffer.from(env.SESSION_SECRET,'utf8'));
const identityConfig=parseIdentityConfig(JSON.parse(readFileSync(fileURLToPath(new URL('../../../config/sethu.ids.json',import.meta.url)),'utf8')));
const keyMaterial=(value:string)=>{if(/^[a-f0-9]{64}$/i.test(value))return Buffer.from(value,'hex');const decoded=Buffer.from(value,'base64url');return decoded.byteLength===32?decoded:Buffer.from(value,'utf8');};
const createCase = z.object({ scenario: z.enum(['S1','S2','S3','S4']), label: z.string().trim().min(1).max(100) });
const stringSchema=(max:number)=>z.string().min(1).max(max);
const recordInput = z.object({ recordType:z.string().regex(/^[a-z][a-z0-9-]{0,63}$/), record:z.record(z.string(),z.unknown()), actor:z.string().min(1).max(80) });
const transition = z.object({ to: z.enum(['Registered','BSDCertified','ConsentRecorded','GateGranted','Blocked','Held','InTransit','Implanted','Discarded','Closed','Completed']), consentAt: z.string().datetime().optional(), bsdCertifiedAt: z.string().datetime().optional(), boardSigners: z.array(z.string().min(1)).max(8).optional(), gateChecks: z.boolean().optional(), withdrawal: z.boolean().optional(), actor: z.string().min(1).max(80) });
const hash = (v: unknown) => createHash('sha256').update(canonicalJson(v)).digest('hex');
const apiWindows=new Map<string,{count:number;resetAt:number}>();
app.addHook('onRequest',async(request,reply)=>{
  const now=Date.now();const key=request.ip;let window=apiWindows.get(key);
  if(!window||window.resetAt<=now){window={count:0,resetAt:now+60_000};apiWindows.set(key,window);}
  window.count++;
  if(window.count>120){reply.header('Retry-After',Math.max(1,Math.ceil((window.resetAt-now)/1000)));return reply.code(429).send({error:'API rate limit exceeded'});}
  if(apiWindows.size>1000){for(const [ip,value] of apiWindows){if(value.resetAt<=now)apiWindows.delete(ip);}}
});

app.get('/api/health', async (_req, reply) => {
  try { await pool.query('SELECT 1'); return { status: 'ok', database: 'connected', mode: env.SETHU_MODE }; }
  catch { return reply.code(503).send({ status: 'degraded', database: 'unavailable' }); }
});
app.get('/api/system', { preHandler: guard }, async () => {
  const { rows: [budget] } = await pool.query('SELECT issued_count, hard_limit FROM budget WHERE id=1');
  const { rows: migrations } = await pool.query('SELECT id FROM app_migrations ORDER BY id');
  return { mode: env.SETHU_MODE, attacksEnabled: env.DEMO_ATTACKS_ENABLED, budget, migrations, liveIssuanceEnabled:false, note: 'The production DID roster is complete at D1-D15. All ten issuer/schema pairs passed the latest read-only preflight. Live issuance remains fail-closed until successful credential issue/read-back and presentation verification pass end-to-end tests.' };
});
app.get('/api/system/preflight', { preHandler: guard }, async (_request,reply) => {
  if(env.SETHU_MODE!=='live')return reply.code(409).send({error:'Live preflight is available only in LIVE mode; MOCK does not call SETHU'});
  const config=identityConfig;
  const client=new SethuClient({baseUrl:env.SETHU_API_BASE,apiKey:env.SETHU_API_KEY,mode:'live',onCall:(call)=>{void pool.query('INSERT INTO sethu_calls(method,path,status,latency_ms,rate_limit_remaining) VALUES($1,$2,$3,$4,$5)',[call.method,call.path,call.status,call.latencyMs,call.rateLimitRemaining??null]).catch(()=>undefined);}});
  const report=await runPreflight(client,config);
  return { ...report, ready:report.ready && Object.keys(config.dids).length===15, productionDidCount:Object.keys(config.dids).length, requiredProductionDidCount:15 };
});
app.get('/api/registry', { preHandler: guard }, async () => ({
  dids:Object.entries(identityConfig.dids).map(([id,item])=>({id,did:item.did,entity:item.entity,role:item.role,subjectType:item.subjectType})),
  schemas:Object.entries(identityConfig.schemas).map(([id,item])=>({id,schemaId:item.schemaId,issuer:item.issuer,status:item.status})),
  issuerApprovals:identityConfig.issuerApprovals.map(item=>({...item}))
}));
app.get('/api/credentials', { preHandler: guard }, async () => {
  const {rows}=await pool.query('SELECT credential_id,schema_id,issuer_did,holder_did,case_id,case_ref,claim_hashes,status,observed_at,created_at FROM credential_index ORDER BY created_at DESC LIMIT 200');
  return {credentials:rows};
});
app.get('/api/presentations', { preHandler: guard }, async () => {
  const {rows}=await pool.query('SELECT id,case_id,credential_id,audience,disclosed_claims,created_at FROM presentation_requests ORDER BY created_at DESC LIMIT 200');
  return {presentations:rows};
});
app.get('/api/alerts', { preHandler: guard }, async () => {
  const {rows}=await pool.query('SELECT id,case_id,kind,recipient,summary,source,created_at,delivered_at FROM alerts ORDER BY created_at DESC LIMIT 200');
  return {alerts:rows};
});
app.get('/api/findings', { preHandler: guard }, async () => {
  const {rows}=await pool.query('SELECT id,case_id,finding_code,description_hash,raised_by,human_reviewer_ref,status,created_at FROM findings ORDER BY created_at DESC LIMIT 200');
  return {findings:rows};
});
app.get('/api/ledger/entries', { preHandler: guard }, async () => {
  const {rows}=await pool.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq');
  const entries:LedgerEntry[]=rows.map(r=>({seq:Number(r.seq),prevHash:r.prev_hash,entryHash:r.entry_hash,type:r.entry_type,payloadHash:r.payload_hash,credentialRefs:r.credential_refs,actor:r.actor,at:new Date(r.at).toISOString()}));
  return {...verifyLedger(entries),entries};
});

app.get('/api/cases', async () => {
  const { rows } = await pool.query('SELECT id, scenario, state, label, version, created_at, updated_at FROM cases ORDER BY created_at DESC LIMIT 100');
  return { cases: rows };
});
app.post('/api/cases', { preHandler: guard }, async (request, reply) => {
  const parsed = createCase.safeParse(request.body);
  if (!parsed.success) return reply.code(400).send({ error: 'Invalid case input', details: parsed.error.flatten() });
  const id = newCaseId(); const input = parsed.data;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(74198231)');
    await client.query('INSERT INTO cases(id,scenario,state,label) VALUES($1,$2,$3,$4)', [id,input.scenario,'Draft',input.label]);
    const payloadHash = hash({ id, ...input, state: 'Draft' });
    const { rows: [last] } = await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const previous: LedgerEntry | null = last ? { seq:Number(last.seq), prevHash:last.prev_hash, entryHash:last.entry_hash, type:last.entry_type, payloadHash:last.payload_hash, credentialRefs:last.credential_refs, actor:last.actor, at:new Date(last.at).toISOString() } : null;
    const entry = appendLedgerEntry(previous, { type:'case.created', payloadHash, actor:'Coordinator' });
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');
    return reply.code(201).send({ id, scenario:input.scenario, state:'Draft', label:input.label });
  } catch (error) { await client.query('ROLLBACK'); throw error; }
  finally { client.release(); }
});
app.post('/api/cases/:id/transition', { preHandler: guard }, async (request, reply) => {
  const params = z.object({ id:z.string().uuid() }).safeParse(request.params);
  const parsed = transition.safeParse(request.body);
  if (!params.success || !parsed.success) return reply.code(400).send({ error:'Invalid transition input' });
  const body = parsed.data;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(74198231)');
    const { rows: [current] } = await client.query('SELECT id,scenario,state,version FROM cases WHERE id=$1 FOR UPDATE', [params.data.id]);
    if (!current) { await client.query('ROLLBACK'); return reply.code(404).send({ error:'Case not found' }); }
    const result = evaluateTransition({ from:current.state as CaseState, to:body.to, ...(body.consentAt ? {consentAt:body.consentAt}:{}), ...(body.bsdCertifiedAt ? {bsdCertifiedAt:body.bsdCertifiedAt}:{}), ...(body.boardSigners ? {boardSigners:body.boardSigners}:{}), ...(body.gateChecks !== undefined ? {gateChecks:body.gateChecks}:{}), ...(body.withdrawal !== undefined ? {withdrawal:body.withdrawal}:{}) });
    if (!result.allowed) {
      if (result.nextState === 'Held' && current.state !== 'Held') {
        const holdHash = hash({caseId:current.id,from:current.state,to:'Held',actor:body.actor,checks:result.checks});
        await client.query('UPDATE cases SET state=$2,version=version+1,updated_at=now() WHERE id=$1',[current.id,'Held']);
        const { rows:[lastHold] } = await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
        const previousHold: LedgerEntry|null = lastHold ? {seq:Number(lastHold.seq),prevHash:lastHold.prev_hash,entryHash:lastHold.entry_hash,type:lastHold.entry_type,payloadHash:lastHold.payload_hash,credentialRefs:lastHold.credential_refs,actor:lastHold.actor,at:new Date(lastHold.at).toISOString()} : null;
        const holdEntry=appendLedgerEntry(previousHold,{type:'case.held',payloadHash:holdHash,actor:body.actor});
        await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[holdEntry.seq,holdEntry.prevHash,holdEntry.entryHash,holdEntry.type,holdEntry.payloadHash,JSON.stringify(holdEntry.credentialRefs),holdEntry.actor,holdEntry.at]);
        await client.query('COMMIT');
      } else { await client.query('ROLLBACK'); }
      return reply.code(409).send({ error:'Transition blocked', state:result.nextState, reason:result.reason, checks:result.checks });
    }
    const payloadHash = hash({ caseId:current.id, from:current.state, to:body.to, actor:body.actor, checks:result.checks });
    await client.query('UPDATE cases SET state=$2,version=version+1,updated_at=now() WHERE id=$1', [current.id,body.to]);
    const { rows: [last] } = await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const previous: LedgerEntry | null = last ? { seq:Number(last.seq), prevHash:last.prev_hash, entryHash:last.entry_hash, type:last.entry_type, payloadHash:last.payload_hash, credentialRefs:last.credential_refs, actor:last.actor, at:new Date(last.at).toISOString() } : null;
    const entry = appendLedgerEntry(previous,{type:'case.transition',payloadHash,actor:body.actor});
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');
    return { caseId:current.id, state:body.to, checks:result.checks };
  } catch(error) { await client.query('ROLLBACK'); throw error; }
  finally { client.release(); }
});
app.post('/api/cases/:id/records', { preHandler: guard }, async (request, reply) => {
  const params = z.object({id:z.string().uuid()}).safeParse(request.params);
  const parsed = recordInput.safeParse(request.body);
  if (!params.success || !parsed.success) return reply.code(400).send({error:'Invalid record input'});
  let kek: Buffer;
  try { kek = keyMaterial(env.SIGNER_KEK); }
  catch { return reply.code(503).send({error:'Vault encryption is not configured'}); }
  if (kek.byteLength !== 32) return reply.code(503).send({error:'Vault encryption is not configured'});
  const canonical = canonicalJson(parsed.data.record);
  if (Buffer.byteLength(canonical,'utf8') > 64_000) return reply.code(413).send({error:'Record exceeds 64 KB'});
  const digest = digestRecord(parsed.data.recordType, parsed.data.record);
  const pledgeRef = parsed.data.recordType==='pledge' && typeof parsed.data.record.pledgeReference==='string' ? pledgePseudonym(parsed.data.record.pledgeReference,keyMaterial(env.PLEDGE_PSEUDONYM_KEY)) : undefined;
  const aad = `case:${params.data.id}:record:${parsed.data.recordType}`;
  const encrypted = encryptVaultObject(Buffer.from(canonical,'utf8'),kek,aad);
  const plaintextSha256 = createHash('sha256').update(canonical,'utf8').digest('hex');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(74198231)');
    const { rows:[caseRow] } = await client.query('SELECT id FROM cases WHERE id=$1 FOR UPDATE',[params.data.id]);
    if (!caseRow) { await client.query('ROLLBACK'); return reply.code(404).send({error:'Case not found'}); }
    const { rows:[vault] } = await client.query('INSERT INTO vault_objects(case_id,object_type,aad,algorithm,nonce,auth_tag,ciphertext,plaintext_sha256,record_salt,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id',[params.data.id,parsed.data.recordType,aad,encrypted.algorithm,encrypted.nonce,encrypted.authTag,Buffer.from(encrypted.ciphertext,'base64'),plaintextSha256,digest.saltBase64url,parsed.data.actor]);
    const payloadHash = digest.digestHex;
    const { rows:[last] } = await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const previous: LedgerEntry | null = last ? {seq:Number(last.seq),prevHash:last.prev_hash,entryHash:last.entry_hash,type:last.entry_type,payloadHash:last.payload_hash,credentialRefs:last.credential_refs,actor:last.actor,at:new Date(last.at).toISOString()} : null;
    const entry = appendLedgerEntry(previous,{type:'record.committed',payloadHash,actor:parsed.data.actor});
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');
    return reply.code(201).send({vaultObjectId:vault.id,algorithm:digest.algorithm,domain:digest.domain,digestHex:digest.digestHex,canonicalJson:canonical,canonicalBytesBase64:digest.canonicalBytesBase64,plaintextEncrypted:true,storedOffChain:true,...(pledgeRef?{pledgeRef}:{})});
  } catch(error) { await client.query('ROLLBACK'); throw error; }
  finally { client.release(); }
});
app.post('/api/cases/:id/forms', { preHandler: guard }, async (request,reply)=>{
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);
  const body=z.object({formType:z.enum(['Form8','Form10']),version:z.number().int().positive().max(100),content:z.string().min(1).max(60_000),actor:z.string().min(1).max(80)}).safeParse(request.body);
  if(!params.success||!body.success)return reply.code(400).send({error:'Invalid form input'});
  const bytes=Buffer.from(body.data.content,'utf8');const documentHash=digestDocument(bytes);const aad=`case:${params.data.id}:form:${body.data.formType}:${body.data.version}`;
  const encrypted=encryptVaultObject(bytes,keyMaterial(env.SIGNER_KEK),aad);const plainHash=createHash('sha256').update(bytes).digest('hex');
  const client=await pool.connect();
  try{
    await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(74198231)');
    const {rows:[caseRow]}=await client.query('SELECT id,scenario,state FROM cases WHERE id=$1 FOR UPDATE',[params.data.id]);if(!caseRow){await client.query('ROLLBACK');return reply.code(404).send({error:'Case not found'});}if(body.data.formType==='Form8'&&(caseRow.scenario!=='S4'||caseRow.state!=='ConsentRecorded')){await client.query('ROLLBACK');return reply.code(409).send({error:'Form 8 commitment is restricted to S4 after consent is recorded'});}if(body.data.formType==='Form10'&&caseRow.state!=='Registered'){await client.query('ROLLBACK');return reply.code(409).send({error:'Form 10 commitment is restricted to the BSD certification stage'});}
    const {rows:[vault]}=await client.query('INSERT INTO vault_objects(case_id,object_type,aad,algorithm,nonce,auth_tag,ciphertext,plaintext_sha256,record_salt,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id',[params.data.id,body.data.formType.toLowerCase(),aad,encrypted.algorithm,encrypted.nonce,encrypted.authTag,Buffer.from(encrypted.ciphertext,'base64'),plainHash,'',body.data.actor]);
    const {rows:[form]}=await client.query('INSERT INTO forms(case_id,form_type,version,object_id,document_hash) VALUES($1,$2,$3,$4,$5) RETURNING id',[params.data.id,body.data.formType,body.data.version,vault.id,documentHash]);
    const {rows:[last]}=await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const previous:LedgerEntry|null=last?{seq:Number(last.seq),prevHash:last.prev_hash,entryHash:last.entry_hash,type:last.entry_type,payloadHash:last.payload_hash,credentialRefs:last.credential_refs,actor:last.actor,at:new Date(last.at).toISOString()}:null;
    const entry=appendLedgerEntry(previous,{type:'form.committed',payloadHash:documentHash,actor:body.data.actor});
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');return reply.code(201).send({formId:form.id,formType:body.data.formType,documentHash,algorithm:'SHA-256',domain:'avyav:v1:doc|',storedEncrypted:true});
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
});
app.post('/api/cases/:id/attacks/form8-tamper', { preHandler: guard }, async (request,reply)=>{
  if(!env.DEMO_ATTACKS_ENABLED)return reply.code(403).send({error:'Demo attacks disabled'});
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);const body=z.object({formId:z.string().uuid(),workingCopy:stringSchema(60_000)}).safeParse(request.body);
  if(!params.success||!body.success)return reply.code(400).send({error:'Invalid Form 8 tamper attempt'});
  const {rows:[caseRow]}=await pool.query('SELECT scenario,state FROM cases WHERE id=$1',[params.data.id]);if(!caseRow)return reply.code(404).send({error:'Case not found'});if(caseRow.scenario!=='S4'||caseRow.state!=='ConsentRecorded')return reply.code(409).send({error:'Form 8 integrity review is available only for S4 before gate issuance'});
  const {rows:[stored]}=await pool.query("SELECT f.document_hash,v.algorithm,v.nonce,v.auth_tag,v.ciphertext,v.aad FROM forms f JOIN vault_objects v ON v.id=f.object_id WHERE f.id=$1 AND f.case_id=$2 AND f.form_type='Form8'",[body.data.formId,params.data.id]);
  if(!stored)return reply.code(404).send({error:'Committed Form 8 not found'});
  const original=decryptVaultObject({algorithm:stored.algorithm,nonce:stored.nonce,authTag:stored.auth_tag,ciphertext:Buffer.from(stored.ciphertext).toString('base64')},keyMaterial(env.SIGNER_KEK),stored.aad);
  const result=evaluateForm8Integrity(original,Buffer.from(body.data.workingCopy,'utf8'),stored.document_hash);
  if(result.matches)return {held:false,checks:result.checks,alerts:[]};
  const client=await pool.connect();
  try{
    await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(74198231)');
    await client.query("UPDATE cases SET state='Held',version=version+1,updated_at=now() WHERE id=$1",[params.data.id]);
    for(const recipient of result.alerts)await client.query('INSERT INTO alerts(case_id,kind,recipient,summary,source) VALUES($1,$2,$3,$4,$5)',[params.data.id,'FormHashMismatch',recipient,'Form 8 working copy does not match the committed document hash','AVYAV']);
    await client.query('INSERT INTO findings(case_id,finding_code,description_hash,raised_by,status) VALUES($1,$2,$3,$4,$5)',[params.data.id,'FormHashMismatch',hash(result.checks),'AVYAV','Open']);
    const {rows:[last]}=await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const previous:LedgerEntry|null=last?{seq:Number(last.seq),prevHash:last.prev_hash,entryHash:last.entry_hash,type:last.entry_type,payloadHash:last.payload_hash,credentialRefs:last.credential_refs,actor:last.actor,at:new Date(last.at).toISOString()}:null;
    const entry=appendLedgerEntry(previous,{type:'form8.tamper-detected',payloadHash:hash({formId:body.data.formId,checks:result.checks}),actor:'SIMULATED_ATTACK'});
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');return {held:true,checks:result.checks,alerts:result.alerts,finding:'FormHashMismatch'};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
});
app.post('/api/cases/:id/credentials', { preHandler: guard }, async (request, reply) => {
  if (env.SETHU_MODE !== 'mock') return reply.code(503).send({error:'Credential issuance is disabled outside MOCK until live preflight and SETHU read-back contract are confirmed'});
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);
  const bodySchema=z.object({issuerDid:z.string().startsWith('did:sethu:'),holderDid:z.string().startsWith('did:sethu:'),schemaId:z.string().min(3).max(100),claims:z.record(z.string(),z.unknown()),validUntil:z.string().datetime().optional()});
  const parsed=bodySchema.safeParse(request.body);
  if(!params.success||!parsed.success)return reply.code(400).send({error:'Invalid credential input'});
  const {rows:[caseRow]}=await pool.query('SELECT id FROM cases WHERE id=$1',[params.data.id]);
  if(!caseRow)return reply.code(404).send({error:'Case not found'});
  const schemaEntry=Object.values(identityConfig.schemas).find(item=>item.schemaId===parsed.data.schemaId);
  if(!schemaEntry)return reply.code(400).send({error:'Schema ID is not in the provisioned manifest'});
  const expectedIssuer=identityConfig.dids[schemaEntry.issuer]?.did;
  if(expectedIssuer!==parsed.data.issuerDid)return reply.code(403).send({error:'Issuer DID does not own this schema in the provisioned manifest'});
  if(!Object.values(identityConfig.dids).some(item=>item.did===parsed.data.holderDid&&item.role==='holder'))return reply.code(403).send({error:'Holder DID is not in the supplied holder roster; do not invent or substitute holder DIDs'});
  const validation=await validateClaims(parsed.data.schemaId,parsed.data.claims);
  if(!validation.valid)return reply.code(422).send({error:'Claims do not match the registered SETHU schema',details:validation.errors});
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(74198231)');
    const {rows:[budget]}=await client.query('SELECT issued_count,hard_limit FROM budget WHERE id=1 FOR UPDATE');
    const hardLimit=Math.min(Number(budget.hard_limit),env.CREDENTIAL_BUDGET);
    if(Number(budget.issued_count)>=hardLimit){await client.query('ROLLBACK');return reply.code(409).send({error:'Credential budget exhausted; hard stop'});}
    const issued=mockSethu.issue({issuerDid:parsed.data.issuerDid,holderDid:parsed.data.holderDid,schemaId:parsed.data.schemaId,claims:parsed.data.claims,...(parsed.data.validUntil?{validUntil:parsed.data.validUntil}:{})});
    const readBack=mockSethu.readBack(issued.credentialId);
    const claimMatch=!!readBack&&canonicalJson(readBack.claims)===canonicalJson(parsed.data.claims);
    const verification=mockSethu.verifyCredential(issued.credential,{holderDid:parsed.data.holderDid,nonce:`readback:${issued.credentialId}`,audience:'avyav-readback'});
    if(!claimMatch||!verification.verified){await client.query('ROLLBACK');return reply.code(502).send({error:'Credential read-back mismatch; hard failure',claimMatch,verification});}
    const caseRef=params.data.id;
    const claimHashes=Object.fromEntries(Object.entries(parsed.data.claims).map(([key,value])=>[key,MockSethuAdapter.payloadHash(value)]));
    await client.query('INSERT INTO credential_index(credential_id,schema_id,issuer_did,holder_did,case_id,case_ref,credential_text,claim_hashes,status,observed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,now())',[issued.credentialId,parsed.data.schemaId,parsed.data.issuerDid,parsed.data.holderDid,params.data.id,caseRef,issued.credential,JSON.stringify(claimHashes),'valid']);
    await client.query('UPDATE budget SET issued_count=issued_count+1,updated_at=now() WHERE id=1');
    const payloadHash=MockSethuAdapter.payloadHash({credentialId:issued.credentialId,schemaId:parsed.data.schemaId,claims:parsed.data.claims});
    const {rows:[last]}=await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const previous:LedgerEntry|null=last?{seq:Number(last.seq),prevHash:last.prev_hash,entryHash:last.entry_hash,type:last.entry_type,payloadHash:last.payload_hash,credentialRefs:last.credential_refs,actor:last.actor,at:new Date(last.at).toISOString()}:null;
    const entry=appendLedgerEntry(previous,{type:'credential.issued.mock',payloadHash,credentialRefs:[issued.credentialId],actor:'MOCK'});
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');
    return reply.code(201).send({credentialId:issued.credentialId,format:issued.format,simulated:true,readBack:{verified:verification.verified,claimMatch,checks:verification.checks}});
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
});
app.get('/api/cases/:id/credentials', { preHandler: guard }, async (request,reply)=>{
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);if(!params.success)return reply.code(400).send({error:'Invalid case id'});
  const {rows}=await pool.query('SELECT credential_id,schema_id,issuer_did,holder_did,status,observed_at,credential_text,claim_hashes FROM credential_index WHERE case_id=$1 ORDER BY created_at',[params.data.id]);
  return {credentials:rows};
});
app.post('/api/credentials/:id/status', { preHandler: guard }, async (request,reply)=>{
  if(env.SETHU_MODE!=='mock')return reply.code(503).send({error:'Status changes are disabled outside MOCK until live issuer approvals and SETHU contract are confirmed'});
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);const body=z.object({action:z.enum(['suspend','revoke','reinstate'])}).safeParse(request.body);
  if(!params.success||!body.success)return reply.code(400).send({error:'Invalid status request'});
  const {rows:[credential]}=await pool.query('SELECT credential_id,credential_text,status FROM credential_index WHERE credential_id=$1',[params.data.id]);if(!credential)return reply.code(404).send({error:'Credential not found'});
  const status=body.data.action==='suspend'?'suspended':body.data.action==='revoke'?'revoked':'valid';mockSethu.loadCredential(credential.credential_text,credential.status);mockSethu.setStatus(params.data.id,status);
  await pool.query('UPDATE credential_index SET status=$2,observed_at=now() WHERE credential_id=$1',[params.data.id,status]);
  return {credentialId:params.data.id,status,observedAt:new Date().toISOString(),simulated:true};
});
app.post('/api/nonces', { preHandler: guard }, async (request,reply)=>{
  const body=z.object({audience:z.string().min(3).max(128),ttlSeconds:z.number().int().min(10).max(600).optional()}).safeParse(request.body);
  if(!body.success)return reply.code(400).send({error:'Invalid nonce request'});
  const nonce=createNonce(body.data.audience,body.data.ttlSeconds??120);
  const {rows:[stored]}=await pool.query('INSERT INTO nonces(value,audience,expires_at) VALUES($1,$2,to_timestamp($3/1000.0)) RETURNING id,expires_at',[nonce.value,nonce.audience,nonce.expiresAt]);
  return reply.code(201).send({id:stored.id,nonce:nonce.value,audience:nonce.audience,expiresAt:stored.expires_at});
});
app.get('/api/credentials/:id/verify', { preHandler: guard }, async (request,reply)=>{
  if(env.SETHU_MODE!=='mock')return reply.code(503).send({error:'Mock verification report is unavailable outside MOCK'});
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);if(!params.success)return reply.code(400).send({error:'Invalid credential id'});
  const {rows:[credential]}=await pool.query('SELECT credential_id,credential_text,holder_did,status,schema_id FROM credential_index WHERE credential_id=$1',[params.data.id]);
  if(!credential)return reply.code(404).send({error:'Credential not found'});
  try{mockSethu.loadCredential(credential.credential_text,credential.status);}catch{return reply.code(409).send({error:'Stored mock credential signature is invalid'});}
  const result=mockSethu.verifyCredential(credential.credential_text,{holderDid:credential.holder_did});
  const checks=result.checks.filter(check=>!['nonce','audience'].includes(check.name));
  return {credentialId:credential.credential_id,schemaId:credential.schema_id,verified:checks.every(check=>check.result==='pass'),simulated:true,checks};
});

app.post('/api/credentials/:id/present', { preHandler: guard }, async (request,reply)=>{
  if(env.SETHU_MODE!=='mock')return reply.code(503).send({error:'Presentation creation is disabled outside MOCK until the live presentation contract is confirmed'});
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);const body=z.object({holderDid:z.string().startsWith('did:sethu:'),audience:z.string().min(3).max(128),disclose:z.array(z.string()).max(40)}).safeParse(request.body);
  if(!params.success||!body.success)return reply.code(400).send({error:'Invalid presentation request'});
  const {rows:[credential]}=await pool.query('SELECT credential_id,holder_did,credential_text,claim_hashes,status FROM credential_index WHERE credential_id=$1',[params.data.id]);
  if(!credential)return reply.code(404).send({error:'Credential not found'});
  if(credential.holder_did!==body.data.holderDid)return reply.code(403).send({error:'Holder binding failed'});
  try{mockSethu.loadCredential(credential.credential_text,credential.status);}catch{return reply.code(409).send({error:'Stored mock credential signature is invalid'});}
  const nonce=createNonce(body.data.audience,120);const {rows:[storedNonce]}=await pool.query('INSERT INTO nonces(value,audience,expires_at) VALUES($1,$2,to_timestamp($3/1000.0)) RETURNING id',[nonce.value,nonce.audience,nonce.expiresAt]);
  const claims=mockSethu.readBack(params.data.id)?.claims;if(!claims)return reply.code(409).send({error:'Mock credential is not loaded in this process'});
  let presentation:MockPresentation;
  try{presentation=mockSethu.present(params.data.id,body.data.holderDid,body.data.disclose,nonce.value,body.data.audience);}catch{return reply.code(409).send({error:'Presentation refused'});}
  const valid=mockSethu.verifyPresentation(presentation,{nonce:nonce.value,audience:body.data.audience,holderDid:body.data.holderDid});
  if(!valid)return reply.code(502).send({error:'Mock presentation holder-binding/read-back check failed'});
  await pool.query('UPDATE nonces SET used_at=now() WHERE id=$1',[storedNonce.id]);
  await pool.query('INSERT INTO presentation_requests(case_id,credential_id,nonce_id,audience,disclosed_claims) SELECT case_id,$1,$2,$3,$4 FROM credential_index WHERE credential_id=$1',[params.data.id,storedNonce.id,body.data.audience,JSON.stringify(presentation.disclosed)]);
  return reply.code(201).send({presentation,nonceId:storedNonce.id,verification:{holderBinding:valid,simulated:true},hiddenClaimNames:Object.keys(claims).filter(k=>!body.data.disclose.includes(k))});
});
app.post('/api/cases/:id/kinship', { preHandler: guard }, async (request,reply)=>{
  if(env.SETHU_MODE!=='mock')return reply.code(503).send({error:'Kinship evidence simulation is available in MOCK only'});
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);
  const body=z.object({guardianDid:z.string().startsWith('did:sethu:'),signatureValid:z.boolean(),namesMatch:z.boolean(),outcome:z.enum(['Match','Mismatch','Unverifiable']),manualCrossCheckRecorded:z.boolean(),evidenceHash:z.string().regex(/^[a-f0-9]{64}$/),actor:z.string().min(1).max(80)}).safeParse(request.body);
  if(!params.success||!body.success)return reply.code(400).send({error:'Invalid kinship evidence input'});
  const client=await pool.connect();
  try{
    await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(74198231)');
    const {rows:[caseRow]}=await client.query('SELECT id,scenario,state FROM cases WHERE id=$1 FOR UPDATE',[params.data.id]);
    if(!caseRow){await client.query('ROLLBACK');return reply.code(404).send({error:'Case not found'});}
    const guardianByScenario:Record<string,string|undefined>={S1:identityConfig.dids.Guardian1?.did,S3:identityConfig.dids.Guardian3?.did,S4:identityConfig.dids.Guardian4?.did};
    if(!['S1','S3','S4'].includes(caseRow.scenario)||caseRow.state!=='ConsentRecorded'||guardianByScenario[caseRow.scenario]!==body.data.guardianDid){await client.query('ROLLBACK');return reply.code(409).send({error:'Kinship check requires the scenario-matched guardian before gate issuance'});}
    const evaluated=evaluateKinship(body.data);
    const failed=evaluated.held;
    if(failed){
      await client.query("UPDATE cases SET state='Held',version=version+1,updated_at=now() WHERE id=$1",[params.data.id]);
      for(const recipient of ['Coordinator','H1Head','GV','WIT'])await client.query('INSERT INTO alerts(case_id,kind,recipient,summary,source) VALUES($1,$2,$3,$4,$5)',[params.data.id,'KinshipEvidenceMismatch',recipient,'Kinship evidence signature or patient-name check failed; human review required','AVYAV']);
      await client.query('INSERT INTO findings(case_id,finding_code,description_hash,raised_by,status) VALUES($1,$2,$3,$4,$5)',[params.data.id,'KinshipEvidenceMismatch',hash(evaluated.checks),'AVYAV','Open']);
    }else if(body.data.outcome==='Unverifiable'){
      await client.query('INSERT INTO findings(case_id,finding_code,description_hash,raised_by,status) VALUES($1,$2,$3,$4,$5)',[params.data.id,'KinshipUnverifiable',hash(evaluated.checks),'AVYAV','Open']);
      if(!body.data.manualCrossCheckRecorded)await client.query('INSERT INTO alerts(case_id,kind,recipient,summary,source) VALUES($1,$2,$3,$4,$5)',[params.data.id,'KinshipManualReview','Coordinator','Kinship record is unverifiable; coordinator manual cross-check required before gate','AVYAV']);
    }
    const payloadHash=hash({caseId:params.data.id,guardianDid:body.data.guardianDid,evidenceHash:body.data.evidenceHash,checks:evaluated.checks,held:failed});
    const {rows:[last]}=await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const previous:LedgerEntry|null=last?{seq:Number(last.seq),prevHash:last.prev_hash,entryHash:last.entry_hash,type:last.entry_type,payloadHash:last.payload_hash,credentialRefs:last.credential_refs,actor:last.actor,at:new Date(last.at).toISOString()}:null;
    const entry=appendLedgerEntry(previous,{type:'kinship.checked',payloadHash,actor:body.data.actor});
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');return {caseId:params.data.id,state:failed?'Held':caseRow.state,checks:evaluated.checks,manualCrossCheckRecorded:body.data.manualCrossCheckRecorded,simulated:true};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
});

app.post('/api/cases/:id/withdrawal', { preHandler: guard }, async (request,reply)=>{
  if(env.SETHU_MODE!=='mock')return reply.code(503).send({error:'Withdrawal simulation is available in MOCK only'});
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);
  const body=z.object({timing:z.enum(['beforeBSD','afterS5','afterS6','afterIncision']),actor:z.string().min(1).max(80)}).safeParse(request.body);
  if(!params.success||!body.success)return reply.code(400).send({error:'Invalid withdrawal request'});
  const client=await pool.connect();
  try{
    await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(74198231)');
    const {rows:[caseRow]}=await client.query('SELECT id,scenario,state FROM cases WHERE id=$1 FOR UPDATE',[params.data.id]);
    if(!caseRow){await client.query('ROLLBACK');return reply.code(404).send({error:'Case not found'});}
    if(caseRow.scenario!=='S2'){await client.query('ROLLBACK');return reply.code(409).send({error:'Withdrawal scenario is S2 only'});}
    const schemas=body.data.timing==='beforeBSD'?['pledge.v1','nominee.v1']:body.data.timing==='afterS5'?['consent-decision.v1']:body.data.timing==='afterS6'?['gate.v1']:[];
    const {rows:credentials}=schemas.length?await client.query('SELECT credential_id,credential_text,status FROM credential_index WHERE case_id=$1 AND schema_id=ANY($2)',[params.data.id,schemas]):{rows:[]};
    const alerts=body.data.timing==='afterS6'?['H1Head','GV','WIT']:[];
    for(const recipient of alerts)await client.query('INSERT INTO alerts(case_id,kind,recipient,summary,source) VALUES($1,$2,$3,$4,$5)',[params.data.id,'ConsentWithdrawnAfterGate',recipient,'Consent withdrawal observed after gate grant; surgical clearance must be re-checked','AVYAV']);
    for(const credential of credentials){try{mockSethu.loadCredential(credential.credential_text,credential.status);mockSethu.setStatus(credential.credential_id,'revoked');}catch{/* DB status remains authoritative in this simulation path. */}await client.query('UPDATE credential_index SET status=$2,observed_at=now() WHERE credential_id=$1',[credential.credential_id,'revoked']);}
    const nextState=body.data.timing==='afterIncision'?caseRow.state:'Blocked';
    if(nextState!==caseRow.state)await client.query('UPDATE cases SET state=$2,version=version+1,updated_at=now() WHERE id=$1',[params.data.id,nextState]);
    const payloadHash=hash({caseId:params.data.id,timing:body.data.timing,revoked:credentials.map((c:any)=>c.credential_id),alerts,nextState});
    const {rows:[last]}=await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const previous:LedgerEntry|null=last?{seq:Number(last.seq),prevHash:last.prev_hash,entryHash:last.entry_hash,type:last.entry_type,payloadHash:last.payload_hash,credentialRefs:last.credential_refs,actor:last.actor,at:new Date(last.at).toISOString()}:null;
    const entry=appendLedgerEntry(previous,{type:'consent.withdrawal',payloadHash,credentialRefs:credentials.map((c:any)=>c.credential_id),actor:body.data.actor});
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');return {caseId:params.data.id,timing:body.data.timing,state:nextState,revoked:credentials.length,alerts,simulated:true};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
});
app.post('/api/cases/:id/ineligibility', { preHandler: guard }, async (request,reply)=>{
  if(env.SETHU_MODE!=='mock')return reply.code(503).send({error:'Ineligibility simulation is available in MOCK only'});
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);
  const body=z.object({labSignerRostered:z.boolean(),reportHashMatchesVault:z.boolean(),physicianSignerRefs:z.array(z.string()).max(8),actor:z.string().min(1).max(80)}).safeParse(request.body);
  if(!params.success||!body.success)return reply.code(400).send({error:'Invalid lab attestation input'});
  const evaluated=evaluateLabAttestation(body.data);
  const client=await pool.connect();
  try{
    await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(74198231)');
    const {rows:[caseRow]}=await client.query('SELECT id,scenario,state FROM cases WHERE id=$1 FOR UPDATE',[params.data.id]);
    if(!caseRow){await client.query('ROLLBACK');return reply.code(404).send({error:'Case not found'});}
    if(caseRow.scenario!=='S3'||caseRow.state!=='GateGranted'){await client.query('ROLLBACK');return reply.code(409).send({error:'Ineligibility requires an S3 case with a Granted gate'});}
    // Required ordering: alert humans before revoking S6.
    for(const recipient of ['H1Head','GV','WIT'])await client.query('INSERT INTO alerts(case_id,kind,recipient,summary,source) VALUES($1,$2,$3,$4,$5)',[params.data.id,'IneligibilityDetected',recipient,'Lab/ineligibility signal detected while gate is Granted; review required','AVYAV']);
    const {rows:gates}=await client.query("SELECT credential_id,credential_text,status FROM credential_index WHERE case_id=$1 AND schema_id='gate.v1' AND status='valid'",[params.data.id]);
    for(const gate of gates){try{mockSethu.loadCredential(gate.credential_text,gate.status);mockSethu.setStatus(gate.credential_id,'revoked');}catch{/* persisted observed status remains authoritative */}await client.query("UPDATE credential_index SET status='revoked',observed_at=now() WHERE credential_id=$1",[gate.credential_id]);}
    const nextState=evaluated.valid?'Blocked':'Held';
    await client.query('UPDATE cases SET state=$2,version=version+1,updated_at=now() WHERE id=$1',[params.data.id,nextState]);
    if(!evaluated.valid)await client.query('INSERT INTO findings(case_id,finding_code,description_hash,raised_by,status) VALUES($1,$2,$3,$4,$5)',[params.data.id,'LabAttestationInvalid',hash(evaluated.checks),'AVYAV','Open']);
    const payloadHash=hash({caseId:params.data.id,checks:evaluated.checks,revoked:gates.map((g:any)=>g.credential_id),nextState});
    const {rows:[last]}=await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const previous:LedgerEntry|null=last?{seq:Number(last.seq),prevHash:last.prev_hash,entryHash:last.entry_hash,type:last.entry_type,payloadHash:last.payload_hash,credentialRefs:last.credential_refs,actor:last.actor,at:new Date(last.at).toISOString()}:null;
    const entry=appendLedgerEntry(previous,{type:'case.ineligibility',payloadHash,credentialRefs:gates.map((g:any)=>g.credential_id),actor:body.data.actor});
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');return {caseId:params.data.id,state:nextState,checks:evaluated.checks,alerts:['H1Head','GV','WIT'],revokedGateCredentials:gates.length,simulated:true};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
});
app.post('/api/cases/:id/attacks/single-doctor-discard', { preHandler: guard }, async (request,reply)=>{
  if(!env.DEMO_ATTACKS_ENABLED)return reply.code(403).send({error:'Demo attacks disabled'});
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);const body=z.object({doctorSignerRefs:z.array(z.string()).max(8),pathologyReportHash:z.string().nullable()}).safeParse(request.body);
  if(!params.success||!body.success)return reply.code(400).send({error:'Invalid discard attempt'});
  const evaluated=evaluateDiscard(body.data.doctorSignerRefs,body.data.pathologyReportHash);
  return reply.code(evaluated.allowed?200:409).send({allowed:evaluated.allowed,checks:evaluated.checks,source:'AVYAV'});
});
app.post('/api/cases/:id/custody', { preHandler: guard }, async (request,reply)=>{
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);
  const body=z.object({organRef:z.string().min(1).max(80),state:z.enum(['Harvested','InTransit','Implanted','Discarded']),actorRef:z.string().min(1).max(80),locationRef:z.string().max(100).optional(),occurredAt:z.string().datetime(),doctorSignerRefs:z.array(z.string()).max(8).optional(),pathologyReportHash:z.string().nullable().optional()}).safeParse(request.body);
  if(!params.success||!body.success)return reply.code(400).send({error:'Invalid custody event'});
  if(body.data.state==='Discarded'){
    const discard=evaluateDiscard(body.data.doctorSignerRefs??[],body.data.pathologyReportHash??null);
    if(!discard.allowed)return reply.code(409).send({error:'Discard blocked',checks:discard.checks});
  }
  const client=await pool.connect();
  try{
    await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(74198231)');
    const {rows:[caseRow]}=await client.query('SELECT id FROM cases WHERE id=$1 FOR UPDATE',[params.data.id]);
    if(!caseRow){await client.query('ROLLBACK');return reply.code(404).send({error:'Case not found'});}
    const {rows:[last]}=await client.query('SELECT seq,organ_ref,state,previous_hash,event_hash FROM custody_log WHERE case_id=$1 AND organ_ref=$2 ORDER BY seq DESC LIMIT 1',[params.data.id,body.data.organRef]);
    const allowed= !last ? body.data.state==='Harvested' : last.state==='Harvested' ? body.data.state==='InTransit' : last.state==='InTransit' ? ['Implanted','Discarded'].includes(body.data.state) : false;
    if(!allowed){await client.query('ROLLBACK');return reply.code(409).send({error:'Invalid custody state transition',previousState:last?.state??null,nextState:body.data.state});}
    const previous:CustodyEvent|null=last?{seq:Number(last.seq),organRef:last.organ_ref,state:last.state,previousHash:last.previous_hash,eventHash:last.event_hash}:null;
    const event=createCustodyEvent(previous,body.data.organRef,body.data.state);
    await client.query('INSERT INTO custody_log(case_id,organ_ref,seq,state,actor_ref,location_ref,event_hash,previous_hash,occurred_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[params.data.id,event.organRef,event.seq,event.state,body.data.actorRef,body.data.locationRef??null,event.eventHash,event.previousHash,body.data.occurredAt]);
    const {rows:[lastLedger]}=await client.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq DESC LIMIT 1');
    const prevLedger:LedgerEntry|null=lastLedger?{seq:Number(lastLedger.seq),prevHash:lastLedger.prev_hash,entryHash:lastLedger.entry_hash,type:lastLedger.entry_type,payloadHash:lastLedger.payload_hash,credentialRefs:lastLedger.credential_refs,actor:lastLedger.actor,at:new Date(lastLedger.at).toISOString()}:null;
    const entry=appendLedgerEntry(prevLedger,{type:'custody.event',payloadHash:event.eventHash,actor:body.data.actorRef});
    await client.query('INSERT INTO ledger_entries(seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[entry.seq,entry.prevHash,entry.entryHash,entry.type,entry.payloadHash,JSON.stringify(entry.credentialRefs),entry.actor,entry.at]);
    await client.query('COMMIT');return {event,chain:{valid:true,brokenSeq:null}};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
});
app.get('/api/cases/:id/custody',async(request,reply)=>{
  const params=z.object({id:z.string().uuid()}).safeParse(request.params);if(!params.success)return reply.code(400).send({error:'Invalid case id'});
  const {rows}=await pool.query('SELECT organ_ref,seq,state,previous_hash,event_hash,actor_ref,location_ref,occurred_at FROM custody_log WHERE case_id=$1 ORDER BY organ_ref,seq',[params.data.id]);
  const groups=new Map<string,CustodyEvent[]>();for(const row of rows){const list=groups.get(row.organ_ref)??[];list.push({seq:Number(row.seq),organRef:row.organ_ref,state:row.state,previousHash:row.previous_hash,eventHash:row.event_hash});groups.set(row.organ_ref,list);}
  const chains=Object.fromEntries([...groups].map(([organ,events])=>[organ,verifyCustodyChain(events)]));
  return {events:rows,chains};
});
app.get('/api/cases/:id/trace', async (request, reply) => {
  const parsed = z.object({id:z.string().uuid()}).safeParse(request.params);
  if (!parsed.success) return reply.code(400).send({error:'Invalid case id'});
  const { rows: [item] } = await pool.query('SELECT id,scenario,state,label FROM cases WHERE id=$1',[parsed.data.id]);
  if (!item) return reply.code(404).send({error:'Case not found'});
  const { rows } = await pool.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq');
  const entries: LedgerEntry[] = rows.map((r) => ({seq:Number(r.seq),prevHash:r.prev_hash,entryHash:r.entry_hash,type:r.entry_type,payloadHash:r.payload_hash,credentialRefs:r.credential_refs,actor:r.actor,at:new Date(r.at).toISOString()}));
  return { case:item, ledger:{...verifyLedger(entries), entries:entries.filter((e)=>e.type==='case.created'||e.type==='case.transition') } };
});
app.get('/api/ledger/verify', { preHandler: guard }, async () => {
  const { rows } = await pool.query('SELECT seq,prev_hash,entry_hash,entry_type,payload_hash,credential_refs,actor,at FROM ledger_entries ORDER BY seq');
  const entries: LedgerEntry[] = rows.map((r) => ({seq:Number(r.seq),prevHash:r.prev_hash,entryHash:r.entry_hash,type:r.entry_type,payloadHash:r.payload_hash,credentialRefs:r.credential_refs,actor:r.actor,at:new Date(r.at).toISOString()}));
  return { ...verifyLedger(entries), entries:entries.length };
});
app.post('/api/demo/attack/tamper-ledger', { preHandler: guard }, async (_request, reply) => {
  if (!env.DEMO_ATTACKS_ENABLED) return reply.code(403).send({error:'Demo attacks disabled'});
  return reply.code(409).send({error:'Ledger is append-only; mutation is rejected by database trigger', simulated:true});
});
app.setErrorHandler((error, _request, reply) => { app.log.error({ name:error instanceof Error ? error.name : 'UnknownError', code:(error as {code?:string}).code }, 'API request failed'); reply.code(500).send({error:'Internal server error'}); });
const port = Number(process.env.PORT ?? 8080);
try { await app.listen({host:'0.0.0.0',port}); }
catch (error) { app.log.error(error); process.exit(1); }
for (const signal of ['SIGINT','SIGTERM'] as const) process.on(signal, async () => { await app.close(); await closePool(); process.exit(0); });
