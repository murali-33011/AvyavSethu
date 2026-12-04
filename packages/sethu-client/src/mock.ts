import { createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalJson } from '@avyav/shared/canonical';

export interface MockCredentialPayload { credentialId:string; issuerDid:string; holderDid:string; schemaId:string; claims:Record<string,unknown>; issuedAt:string; validUntil:string|null }
export interface MockVerification { simulated:true; verified:boolean; credentialId:string|null; checks:Array<{name:string;result:'pass'|'fail';reason:string}> }
export interface MockPresentation { format:'AVYAV-MOCK-PRESENTATION/1'; credentialId:string; holderDid:string; nonce:string; audience:string; disclosed:Record<string,unknown>; signature:string }
const encode=(v:unknown)=>Buffer.from(canonicalJson(v),'utf8').toString('base64url');
const decode=(v:string)=>JSON.parse(Buffer.from(v,'base64url').toString('utf8')) as unknown;

/** Explicitly simulated Ed25519 adapter. It is not an SD-JWT VC and must never be shown as SETHU. */
export class MockSethuAdapter {
  private readonly privateKey:KeyObject;
  private readonly publicKey:KeyObject;
  private readonly credentials=new Map<string,{payload:MockCredentialPayload;token:string;status:'valid'|'suspended'|'revoked'}>();
  constructor(seed?:Uint8Array) {
    if(seed&&seed.byteLength>=32){const derived=createHmac('sha256',Buffer.from(seed)).update('avyav:mock-ed25519:v1').digest();const der=Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),derived]);this.privateKey=createPrivateKey({key:der,format:'der',type:'pkcs8'});this.publicKey=createPublicKey(this.privateKey);}
    else {const pair=generateKeyPairSync('ed25519');this.privateKey=pair.privateKey;this.publicKey=pair.publicKey;}
  }
  issue(input:{issuerDid:string;holderDid:string;schemaId:string;claims:Record<string,unknown>;validUntil?:string}):{credentialId:string;credential:string;format:'AVYAV-MOCK-ED25519/1'} {
    const payload:MockCredentialPayload={credentialId:randomUUID(),issuerDid:input.issuerDid,holderDid:input.holderDid,schemaId:input.schemaId,claims:input.claims,issuedAt:new Date().toISOString(),validUntil:input.validUntil??null};
    const body=encode(payload);const signature=sign(null,Buffer.from(body),this.privateKey).toString('base64url');const credential=`mockvc.${body}.${signature}`;
    this.credentials.set(payload.credentialId,{payload,token:credential,status:'valid'});
    return {credentialId:payload.credentialId,credential,format:'AVYAV-MOCK-ED25519/1'};
  }
  verifyCredential(token:string,options:{holderDid?:string;nonce?:string;audience?:string}={}):MockVerification {
    const parts=token.split('.');let payload:MockCredentialPayload|null=null;let signatureValid=false;
    try { if(parts.length===3&&parts[0]==='mockvc'){payload=decode(parts[1]!) as MockCredentialPayload;signatureValid=verify(null,Buffer.from(parts[1]!),this.publicKey,Buffer.from(parts[2]!,'base64url'));} } catch { payload=null; }
    const stored=payload?this.credentials.get(payload.credentialId):undefined;
    const expiryOk=!!payload&&(!payload.validUntil||Date.parse(payload.validUntil)>Date.now());
    const holderOk=!options.holderDid||(payload?.holderDid===options.holderDid);
    const checks:MockVerification['checks']=[
      {name:'issuer_signature',result:signatureValid?'pass':'fail',reason:signatureValid?'Mock Ed25519 signature verified':'Mock credential signature is invalid'},
      {name:'schema_shape',result:payload?.schemaId?'pass':'fail',reason:payload?.schemaId?'Schema identifier is present':'Schema identifier is missing'},
      {name:'issuer_binding',result:payload?.issuerDid?'pass':'fail',reason:payload?.issuerDid?'Issuer DID is present':'Issuer DID is missing'},
      {name:'holder_binding',result:holderOk?'pass':'fail',reason:holderOk?'Holder DID matches':'Holder DID does not match'},
      {name:'expiry',result:expiryOk?'pass':'fail',reason:expiryOk?'Credential is within its validity window':'Credential is expired or malformed'},
      {name:'status',result:stored?.status==='valid'?'pass':'fail',reason:stored?.status==='valid'?'Credential is active':`Credential status is ${stored?.status??'unknown'}`},
      {name:'nonce',result:options.nonce?'pass':'fail',reason:options.nonce?'Nonce supplied to mock verifier':'Nonce is required for presentation verification'},
      {name:'audience',result:options.audience?'pass':'fail',reason:options.audience?'Audience supplied to mock verifier':'Audience is required for presentation verification'}
    ];
    return {simulated:true,verified:checks.every(c=>c.result==='pass'),credentialId:payload?.credentialId??null,checks};
  }
  present(credentialId:string,holderDid:string,disclose:string[],nonce:string,audience:string):MockPresentation {
    const stored=this.credentials.get(credentialId);if(!stored||stored.status!=='valid')throw new Error('Mock credential is unavailable or inactive');
    if(stored.payload.holderDid!==holderDid)throw new Error('Mock holder binding failed');
    const disclosed:Record<string,unknown>={};for(const key of disclose){if(Object.hasOwn(stored.payload.claims,key))disclosed[key]=stored.payload.claims[key];}
    const unsigned={format:'AVYAV-MOCK-PRESENTATION/1' as const,credentialId,holderDid,nonce,audience,disclosed};
    return {...unsigned,signature:sign(null,Buffer.from(canonicalJson(unsigned)),this.privateKey).toString('base64url')};
  }
  verifyPresentation(presentation:MockPresentation,expected:{nonce:string;audience:string;holderDid:string}):boolean {
    const {signature,...unsigned}=presentation;
    return presentation.nonce===expected.nonce&&presentation.audience===expected.audience&&presentation.holderDid===expected.holderDid&&verify(null,Buffer.from(canonicalJson(unsigned)),this.publicKey,Buffer.from(signature,'base64url'));
  }
  loadCredential(token:string,status:'valid'|'suspended'|'revoked'='valid'):MockCredentialPayload {const parts=token.split('.');if(parts.length!==3||parts[0]!=='mockvc'||!verify(null,Buffer.from(parts[1]!),this.publicKey,Buffer.from(parts[2]!,'base64url')))throw new Error('Mock credential signature invalid');const payload=decode(parts[1]!) as MockCredentialPayload;this.credentials.set(payload.credentialId,{payload,token,status});return payload;}
  setStatus(credentialId:string,status:'suspended'|'revoked'|'valid'):void {const item=this.credentials.get(credentialId);if(!item)throw new Error('Mock credential not found');item.status=status;}
  readBack(credentialId:string):MockCredentialPayload|null {return this.credentials.get(credentialId)?.payload??null;}
  static payloadHash(payload:unknown):string {return createHash('sha256').update(canonicalJson(payload)).digest('hex');}
}
