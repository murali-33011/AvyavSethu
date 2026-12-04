import { describe, expect, it } from 'vitest';
import { canonicalJson } from './canonical.js';
describe('canonicalJson', () => {
  it('sorts object keys recursively and preserves array order', () => {
    expect(canonicalJson({ z: 1, a: { y: true, b: 2 }, list: [3, 1] })).toBe('{"a":{"b":2,"y":true},"list":[3,1],"z":1}');
  });
  it('normalises negative zero and rejects undefined', () => {
    expect(canonicalJson(-0)).toBe('0');
    expect(() => canonicalJson({ x: undefined })).toThrow();
  });
});
