import { describe, expect, it } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FixtureTape } from './fixtures.js';
describe('SETHU record/replay tape',()=>{
  it('records a response without storing the request and consumes it once on replay',async()=>{const dir=await mkdtemp(join(tmpdir(),'sethu-fixture-'));const file=join(dir,'tape.jsonl');try{const record=new FixtureTape('record',file);const response=await record.execute('verify',{credential:'synthetic-secret'},async()=>({verified:true}));expect(response).toEqual({verified:true});const replay=new FixtureTape('replay',file);expect(await replay.execute('verify',{credential:'synthetic-secret'})).toEqual({verified:true});await expect(replay.execute('verify',{credential:'synthetic-secret'})).rejects.toThrow('No replay fixture');}finally{await rm(dir,{recursive:true,force:true});}});
});
