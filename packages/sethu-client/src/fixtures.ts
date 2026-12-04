import { appendFile, mkdir, readFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { createHash } from 'node:crypto';
import { canonicalJson } from '@avyav/shared/canonical';

type FixtureEntry={operation:string;requestHash:string;response:unknown;recordedAt:string};
const hash=(v:unknown)=>createHash('sha256').update(canonicalJson(v)).digest('hex');
/** Record/replay tape stores response fixtures only. Requests are represented by hashes, never raw PII or auth headers. */
export class FixtureTape {
  constructor(private readonly mode:'record'|'replay',private readonly path:string){}
  async execute<T>(operation:string,request:unknown,live?:()=>Promise<T>):Promise<T>{
    const requestHash=hash(request);
    if(this.mode==='record'){
      if(!live)throw new Error('Record mode requires a live operation');
      const response=await live();
      const entry:FixtureEntry={operation,requestHash,response,recordedAt:new Date().toISOString()};
      await mkdir(dirname(this.path),{recursive:true});
      await appendFile(this.path,`${JSON.stringify(entry)}\n`,{mode:0o600});
      return response;
    }
    const raw=await readFile(this.path,'utf8').catch(()=> '');
    const entries=raw.split('\n').filter(Boolean).map((line)=>JSON.parse(line) as FixtureEntry);
    const index=entries.findIndex(e=>e.operation===operation&&e.requestHash===requestHash);
    if(index<0)throw new Error(`No replay fixture for ${operation} (${requestHash.slice(0,12)})`);
    const [entry]=entries.splice(index,1);
    // Rewriting the tape consumes a fixture so the same response cannot be replayed accidentally.
    const {writeFile}=await import('node:fs/promises');
    await writeFile(this.path,entries.map(e=>JSON.stringify(e)).join('\n')+(entries.length?'\n':''),{mode:0o600});
    return entry!.response as T;
  }
}
