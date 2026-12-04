import { describe, expect, it } from 'vitest';
import { SCENARIOS, completedStages } from './scenarios.js';
describe('scenario navigation metadata',()=>{
  it('defines the four required scenario tracks',()=>expect(Object.keys(SCENARIOS)).toEqual(['S1','S2','S3','S4']));
  it('maps case state to completed workflow stages',()=>{expect(completedStages('Draft')).toBe(0);expect(completedStages('BSDCertified')).toBe(2);expect(completedStages('GateGranted')).toBe(4);});
});
