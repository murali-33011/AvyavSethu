import { Ajv2020, type ErrorObject } from 'ajv/dist/2020.js';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
const ajv=new Ajv2020({allErrors:true,strict:false,validateFormats:true});
ajv.addFormat('date',{type:'string',validate:(value:string)=>/^\d{4}-\d{2}-\d{2}$/.test(value)&&!Number.isNaN(Date.parse(`${value}T00:00:00Z`))});
const files:Record<string,string>={
  'pledge.v1':'s1.json','nominee.v1':'s2.json','role-authorisation.v1':'s3.json','bsd-certification.v1':'s4.json',
  'consent-decision.v1':'s5.json','gate.v1':'s6.json','organ-passport.v1':'s7.json','allocation-record.v1':'s8.json',
  'final-disposition.v1':'s9.json','audit-attestation.v1':'s10.json'
};
const validators=new Map<string,ReturnType<typeof ajv.compile>>();
export async function validateClaims(schemaId:string,claims:Record<string,unknown>):Promise<{valid:boolean;errors:string[]}> {
  const file=files[schemaId];if(!file)return{valid:false,errors:['Unknown registered schema ID']};
  let validate=validators.get(schemaId);
  if(!validate){const path=fileURLToPath(new URL(`../../../config/schemas/${file}`,import.meta.url));const schema=JSON.parse(await readFile(path,'utf8')) as object;validate=ajv.compile(schema);validators.set(schemaId,validate);}
  const valid=validate(claims);
  return {valid:!!valid,errors:(validate.errors??[]).map((e:ErrorObject)=>`${e.instancePath||'/'} ${e.message??'invalid'}`)};
}
