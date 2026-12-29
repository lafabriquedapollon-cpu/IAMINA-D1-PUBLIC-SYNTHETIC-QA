// Browser test ONLY. Inputs are ephemeral synthetic PRF substitutes generated
// by the isolated test runner, not WebAuthn proof and not a receipt/grant.
import {prepareNewProductKeyEnvelope,openExistingProductKeyEnvelope} from './product_key_envelope.mjs';
import {openProductEncryptedStore} from './product_encrypted_store.mjs';

const A=900001,B=900002;
const CA='a'.repeat(64),CB='b'.repeat(64);
const enc=new TextEncoder();
const payloadA=enc.encode('dummy-dek-reopen-alpha');
const payloadB=enc.encode('dummy-dek-reopen-beta');
function assert(ok){if(!ok)throw new Error('TEST_ASSERTION');}
const same=(a,b)=>a?.byteLength===b.byteLength&&a.every((x,i)=>x===b[i]);
async function refuses(operation){
  let ok=false;try{await operation();}catch(_){ok=true;}assert(ok);
}
function host(owner,credential,secret,generation=1){
  let active=true,last=null;
  const syntheticMaterial=async()=>{
    last={owner,generation,credentialFingerprint:credential,prf:new Uint8Array(secret)};
    return last;
  };
  return {
    // Cryptographic unit fixture, not an authorization assertion.
    takeVerifiedPrf:syntheticMaterial,
    takePrfForExplicitPreparation:syntheticMaterial,
    isCurrent:value=>active&&value===last,
    invalidate:()=>{active=false;},
  };
}
async function rawEnvelopes(){
  return new Promise((resolve,reject)=>{
    const req=indexedDB.open('iamina-product-record-key-envelope-candidate-v1',1);
    req.onerror=()=>reject(new Error('TEST_ENVELOPE_DB'));
    req.onsuccess=()=>{
      const db=req.result,tx=db.transaction('wrapped_record_keys','readonly');
      const r=tx.objectStore('wrapped_record_keys').getAll();
      tx.oncomplete=()=>{db.close();resolve(r.result);};
      tx.onerror=()=>{db.close();reject(new Error('TEST_ENVELOPE_READ'));};
    };
  });
}
function hasBytes(haystack,needle){
  for(let i=0;i<=haystack.length-needle.length;i++){
    let yes=true;for(let j=0;j<needle.length;j++)if(haystack[i+j]!==needle[j]){yes=false;break;}
    if(yes)return true;
  }return false;
}
async function write(owner,credential,secret,payload){
  const envelope=await prepareNewProductKeyEnvelope({trustedHost:host(owner,credential,secret)});
  const binding=await envelope.sessionProvider.acquireCurrent();
  assert(binding.key instanceof CryptoKey&&!binding.key.extractable&&binding.key.algorithm.name==='AES-GCM');
  const storage=await openProductEncryptedStore({sessionProvider:envelope.sessionProvider});
  try{
    await storage.write('shared-id',payload);
    assert(same(await storage.read('shared-id'),payload));
  }finally{storage.lock();envelope.lock();}
}
async function read(owner,credential,secret,payload,generation=2){
  const envelope=await openExistingProductKeyEnvelope({trustedHost:host(owner,credential,secret,generation)});
  const storage=await openProductEncryptedStore({sessionProvider:envelope.sessionProvider});
  try{assert(same(await storage.read('shared-id'),payload));}
  finally{storage.lock();envelope.lock();}
}

export async function writePhase(input){
  const passed=[];
  const proofOnly=host(A,CA,input.a);
  delete proofOnly.takePrfForExplicitPreparation;
  await refuses(()=>prepareNewProductKeyEnvelope({trustedHost:proofOnly}));
  passed.push('PROOF_ONLY_HOST_CANNOT_PREPARE');
  await write(A,CA,input.a,payloadA);
  passed.push('A_WRAPPED_DEK_AND_RECORD');
  const before=await rawEnvelopes();
  assert(before.length===1&&Object.keys(before[0]).sort().join(',')===
    'credentialFingerprint,owner,salt,version,wrapped'&&
    before[0].wrapped.length===40&&before[0].salt.length===32&&
    !hasBytes(before[0].wrapped,new Uint8Array(input.a)));
  passed.push('WRAPPED_KEY_ONLY_AT_REST');
  await refuses(()=>prepareNewProductKeyEnvelope({trustedHost:host(A,CA,input.a)}));
  const after=await rawEnvelopes();
  assert(after.length===1&&same(after[0].wrapped,before[0].wrapped)&&same(after[0].salt,before[0].salt));
  passed.push('DUPLICATE_REFUSES_WITHOUT_OVERWRITE');
  await write(B,CB,input.b,payloadB);
  passed.push('B_INDEPENDENT_WRAPPED_DEK');
  return passed;
}

export async function reopenPhase(input){
  const passed=[];
  await read(A,CA,input.a,payloadA);
  passed.push('A_TAB_REOPEN_UNWRAP_READ');
  await read(B,CB,input.b,payloadB);
  await read(A,CA,input.a,payloadA);
  passed.push('B_A_TAB_REOPEN_EXACT');
  await refuses(()=>openExistingProductKeyEnvelope({trustedHost:host(A,CA,input.wrong)}));
  await refuses(()=>openExistingProductKeyEnvelope({trustedHost:host(A,CB,input.a)}));
  await refuses(()=>openExistingProductKeyEnvelope({trustedHost:host(900003,CA,input.a)}));
  passed.push('WRONG_PRF_CREDENTIAL_MISSING_REFUSED');
  const h=host(A,CA,input.a,3);
  const envelope=await openExistingProductKeyEnvelope({trustedHost:h});
  const storage=await openProductEncryptedStore({sessionProvider:envelope.sessionProvider});
  envelope.lock();
  await refuses(()=>storage.read('shared-id'));
  await refuses(()=>storage.write('shared-id',payloadB));
  storage.lock();
  passed.push('KEY_LOCK_REFUSES_RECORD_ACCESS');
  const stale=host(A,CA,input.a,4);
  const current=await openExistingProductKeyEnvelope({trustedHost:stale});
  const activeStorage=await openProductEncryptedStore({sessionProvider:current.sessionProvider});
  stale.invalidate();
  await refuses(()=>activeStorage.write('shared-id',payloadB));
  activeStorage.lock();current.lock();
  await read(A,CA,input.a,payloadA,5);
  passed.push('STALE_BINDING_NO_RECORD_CHANGE');
  return passed;
}
