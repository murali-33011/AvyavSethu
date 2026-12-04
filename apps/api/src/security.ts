import { createHmac, timingSafeEqual } from 'node:crypto';

export function safeEqual(a: string, b: string): boolean {
  const ah = createHmac('sha256', 'avyav-compare-v1').update(a).digest();
  const bh = createHmac('sha256', 'avyav-compare-v1').update(b).digest();
  return timingSafeEqual(ah, bh);
}

/** Local presenter authentication has no failed-attempt lockout. The API-wide
 * request budget remains enabled separately to protect the service. */
export function presenterGuard(pin: string) {
  return async (request: { headers: Record<string, unknown> }, reply: { code: (n: number) => { send: (v: unknown) => unknown } }) => {
    const supplied = typeof request.headers['x-presenter-pin'] === 'string' ? request.headers['x-presenter-pin'] : '';
    if (!pin || !safeEqual(supplied, pin)) {
      return reply.code(401).send({ error: 'Presenter authentication required' });
    }
  };
}
