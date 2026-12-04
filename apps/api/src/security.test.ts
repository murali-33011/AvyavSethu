import { describe, expect, it } from 'vitest';
import { safeEqual } from './security.js';
describe('presenter PIN comparison',()=>{it('accepts equal values',()=>expect(safeEqual('demo-pin','demo-pin')).toBe(true));it('rejects different values',()=>expect(safeEqual('demo-pin','wrong')).toBe(false));});
