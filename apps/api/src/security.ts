import { createHmac, timingSafeEqual } from 'node:crypto';
export function safeEqual(a: string, b: string): boolean {
  const ah = createHmac('sha256', 'avyav-compare-v1').update(a).digest();
  const bh = createHmac('sha256', 'avyav-compare-v1').update(b).digest();
  return timingSafeEqual(ah, bh);
}
const failures=new Map<string,{count:number;resetAt:number}>();
export function presenterGuard(pin: string) {
  return async (request: { headers: Record<string, unknown>; ip?:string }, reply: { header?: (k: string, v: string) => unknown; code: (n: number) => { send: (v: unknown) => unknown } }) => {
    const ip=request.ip??'unknown';const now=Date.now();let state=failures.get(ip);
    if(state&&state.resetAt<=now){failures.delete(ip);state=undefined;}
    if(state&&state.count>=5){reply.header?.('Retry-After',String(Math.max(1,Math.ceil((state.resetAt-now)/1000))));return reply.code(429).send({error:'Presenter authentication temporarily rate limited'});}
    const supplied = typeof request.headers['x-presenter-pin'] === 'string' ? request.headers['x-presenter-pin'] : '';
    if (!pin || !safeEqual(supplied, pin)) {
      const current=state??{count:0,resetAt:now+300_000};current.count++;failures.set(ip,current);
      return reply.code(401).send({ error: 'Presenter authentication required' });
    }
    failures.delete(ip);
  };
}
