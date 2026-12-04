import { describe, expect, it } from 'vitest';
import { presenterGuard, safeEqual } from './security.js';

describe('presenter PIN comparison',()=>{
  it('accepts equal values',()=>expect(safeEqual('demo-pin','demo-pin')).toBe(true));
  it('rejects different values',()=>expect(safeEqual('demo-pin','wrong')).toBe(false));
  it('does not lock out repeated attempts or return 429',async()=>{
    const guard=presenterGuard('demo-pin');
    for(let i=0;i<25;i++){
      let status=0;let payload:unknown;
      await guard({headers:{'x-presenter-pin':'wrong'}},{code(n){status=n;return{send(value){payload=value;return value}}}});
      expect(status).toBe(401);
      expect(payload).toEqual({error:'Presenter authentication required'});
    }
  });
  it('accepts the correct PIN after repeated failures',async()=>{
    const guard=presenterGuard('demo-pin');
    let rejected=false;
    await guard({headers:{'x-presenter-pin':'wrong'}},{code(){rejected=true;return{send(){return undefined}}}});
    rejected=false;
    await guard({headers:{'x-presenter-pin':'demo-pin'}},{code(){rejected=true;return{send(){return undefined}}}});
    expect(rejected).toBe(false);
  });
});
