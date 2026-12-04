import Fastify from 'fastify';
import { createHmac, timingSafeEqual, createHash } from 'node:crypto';
import { z } from 'zod';
import { containsForbiddenContext, contextHash, instructionRefusal } from './guard.js';

const app = Fastify({ logger: false });
declare module 'fastify' { interface FastifyRequest { rawBody: string } }
app.removeContentTypeParser('application/json');
app.addContentTypeParser('application/json', { parseAs: 'string' }, (request, body, done) => {
  const rawBody = Buffer.isBuffer(body) ? body.toString('utf8') : body;
  request.rawBody = rawBody;
  try { done(null, JSON.parse(rawBody)); } catch (error) { done(error as Error); }
});
const secret = process.env.AGENTS_SHARED_SECRET ?? 'dev-only-secret';
const envelope = z.object({ contractVersion: z.literal('1.0'), requestId: z.string().uuid(), agent: z.enum(['AGT-1','AGT-2']), trigger: z.string(), caseRef: z.string().uuid(), scenario: z.string(), asOf: z.string(), context: z.record(z.string(), z.unknown()), untrustedDocuments: z.array(z.object({ docId: z.string(), mime: z.string(), sha256: z.string(), text: z.string().max(20000) })).default([]) });
app.get('/healthz', async () => ({ status: 'ok', mode: 'stub', advisory: true }));
app.get('/v1/manifest', async () => ({ contractVersion: '1.0', agents: ['AGT-1','AGT-2'], mode: 'deterministic', advisory: true }));
app.post('/v1/run', async (request, reply) => {
  const raw = request.rawBody ?? '';
  const timestamp = request.headers['x-avyav-timestamp'];
  const signature = request.headers['x-avyav-signature'];
  const requestId = request.headers['x-request-id'];
  if (typeof timestamp !== 'string' || typeof signature !== 'string' || typeof requestId !== 'string' || !/^\d+$/.test(timestamp) || Math.abs(Date.now()/1000 - Number(timestamp)) > 120) return reply.code(401).send({ error: { code: 'UNAUTHENTICATED', message: 'Invalid signature or timestamp' } });
  const expected = createHmac('sha256', secret).update(`${timestamp}.${raw}`).digest();
  let supplied: Buffer; try { supplied = Buffer.from(signature, 'hex'); } catch { supplied = Buffer.alloc(0); }
  if (supplied.length !== expected.length || !timingSafeEqual(expected, supplied)) return reply.code(401).send({ error: { code: 'UNAUTHENTICATED', message: 'Invalid signature or timestamp' } });
  const parsed = envelope.safeParse(request.body);
  if (!parsed.success) return reply.code(400).send({ error: { code: 'SCHEMA_VIOLATION', message: 'Request does not match contract v1.0' } });
  if (parsed.data.requestId !== requestId) return reply.code(400).send({ error: { code: 'REQUEST_ID_MISMATCH', message: 'Request ID mismatch' } });
  if (containsForbiddenContext(parsed.data.context)) return reply.code(422).send({ error: { code: 'FORBIDDEN_CONTEXT', message: 'Context contains forbidden data' } });
  const inputHash = contextHash(parsed.data.context);
  const refusals = parsed.data.trigger === 'a1.instruction' ? instructionRefusal(String((parsed.data.context as Record<string, unknown>).instruction ?? '')) : [];
  return { contractVersion: '1.0', requestId, agent: parsed.data.agent, trigger: parsed.data.trigger, status: 'ok', advisory: true, checks: [], findings: [], anomalies: [], refusals, proposedAlerts: [], note: { text: 'Deterministic advisory stub: no configured checks for this trigger.', noteSha256: createHash('sha256').update('Deterministic advisory stub: no configured checks for this trigger.').digest('hex') }, report: null, reportHash: null, meta: { mode: 'deterministic', model: null, promptVersion: '1.0.0', latencyMs: 0, inputHash } };
});
const port = Number(process.env.PORT ?? 8100);
await app.listen({ host: '0.0.0.0', port });
