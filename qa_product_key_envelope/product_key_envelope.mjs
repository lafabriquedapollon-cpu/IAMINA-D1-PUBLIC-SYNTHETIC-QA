// Internal product key-envelope storage candidate. No admission, receipt,
// WebAuthn ceremony, key recovery authority or public UI API is implemented here.
// The trusted host must independently verify possession and, before explicit
// creation, the official fresh-provisioning authorization. A receipt alone
// cannot authorize either operation. No authority is inferred by this unit.

const DB='iamina-product-record-key-envelope-candidate-v1';
const STORE='wrapped_record_keys';
const VERSION=1;
const encoder=new TextEncoder();
const refused=()=>new Error('D1_PRODUCT_KEY_ENVELOPE_REFUSED');
const require=ok=>{if(!ok)throw refused();};
const ownerOk=x=>Number.isSafeInteger(x)&&x>0;
const hex64=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);

function openDB(){
  return new Promise((resolve,reject)=>{
    let settled=false;
    const req=indexedDB.open(DB,VERSION);
    const fail=()=>{if(!settled){settled=true;reject(refused());}};
    req.onerror=fail;
    req.onblocked=fail;
    req.onupgradeneeded=event=>{
      if(settled||event.oldVersion!==0||req.result.objectStoreNames.length!==0){
        req.transaction.abort();return;
      }
      req.result.createObjectStore(STORE,{keyPath:'owner'});
    };
    req.onsuccess=()=>{
      const db=req.result;
      if(settled||db.version!==VERSION||db.objectStoreNames.length!==1||
         !db.objectStoreNames.contains(STORE)){db.close();fail();return;}
      settled=true;resolve(db);
    };
  });
}
function transaction(db,mode,current,work){
  current();
  return new Promise((resolve,reject)=>{
    let tx;
    let result;
    const fail=()=>reject(refused());
    try{
      tx=db.transaction(STORE,mode);
      tx.onabort=fail;
      tx.onerror=fail;
      tx.oncomplete=()=>{try{current();resolve(result);}catch(_){fail();}};
      const store=tx.objectStore(STORE);
      require(store.keyPath==='owner');
      const req=work(store);
      req.onsuccess=()=>{
        try{current();result=req.result;}
        catch(_){try{tx.abort();}catch(__){}fail();}
      };
      req.onerror=fail;
    }catch(_){try{tx?.abort();}catch(__){}fail();}
  });
}

/** Trusted host composition, never supplied by untrusted UI or JSON. */
async function acquire(trustedHost,preparation=false){
  require(isSecureContext&&crypto?.subtle&&indexedDB&&trustedHost&&
    typeof trustedHost.isCurrent==='function');
  // Deliberately distinct trusted host entry points. An ordinary proof-only
  // provider cannot accidentally invoke the new-envelope primitive.
  const take=preparation?trustedHost.takePrfForExplicitPreparation:trustedHost.takeVerifiedPrf;
  require(typeof take==='function');
  let possession;
  let material;
  try{
    possession=await take.call(trustedHost);
    require(possession&&ownerOk(possession.owner)&&
      Number.isSafeInteger(possession.generation)&&possession.generation>=0&&
      hex64(possession.credentialFingerprint)&&possession.prf instanceof Uint8Array&&
      possession.prf.byteLength===32&&trustedHost.isCurrent(possession)===true);
    material=new Uint8Array(possession.prf);
    possession.prf.fill(0);
  }catch(_){try{possession?.prf?.fill(0);}catch(__){}throw refused();}
  const owner=possession.owner;
  const generation=possession.generation;
  const credential=possession.credentialFingerprint;
  let closed=false;
  function close(){
    if(closed)return;
    closed=true;
    material?.fill(0);material=null;possession=null;
  }
  function current(){
    let ok=false;
    try{ok=!closed&&possession!==null&&possession.owner===owner&&
      possession.generation===generation&&possession.credentialFingerprint===credential&&
      trustedHost.isCurrent(possession)===true;}catch(_){}
    if(!ok){close();throw refused();}
  }
  async function derive(salt){
    current();
    require(material instanceof Uint8Array&&material.byteLength===32&&
      salt instanceof Uint8Array&&salt.byteLength===32);
    let base=null;
    try{
      base=await crypto.subtle.importKey('raw',material,'HKDF',false,['deriveKey']);
      current();
      const info=encoder.encode(JSON.stringify(['IAMINA-PRODUCT-RECORD-KEK-V1',owner,credential]));
      const wrapping=await crypto.subtle.deriveKey(
        {name:'HKDF',hash:'SHA-256',salt,info},base,
        {name:'AES-KW',length:256},false,['wrapKey','unwrapKey']);
      current();
      return wrapping;
    }finally{material?.fill(0);material=null;base=null;}
  }
  return {owner,generation,credential,current,derive,close};
}
function keyIsRecordKey(key){
  return key instanceof CryptoKey&&key.type==='secret'&&!key.extractable&&
    key.algorithm.name==='AES-GCM'&&key.algorithm.length===256;
}
function makeProvider(context,recordKey){
  require(keyIsRecordKey(recordKey));
  let binding=Object.freeze({owner:context.owner,generation:context.generation,key:recordKey});
  let closed=false;
  function lock(){
    if(closed)return;
    closed=true;binding=null;context.close();
  }
  function current(){
    if(closed||binding===null)throw refused();
    try{context.current();return binding;}
    catch(_){lock();throw refused();}
  }
  return Object.freeze({
    sessionProvider:Object.freeze({
      acquireCurrent:async()=>current(),
      isCurrent:value=>{try{return current()===value;}catch(_){return false;}}
    }),
    lock,
  });
}
function exactEnvelope(row,context){
  return row&&row.version===VERSION&&row.owner===context.owner&&
    row.credentialFingerprint===context.credential&&
    row.salt instanceof Uint8Array&&row.salt.byteLength===32&&
    row.wrapped instanceof Uint8Array&&row.wrapped.byteLength===40;
}
async function unwrap(wrapping,row,context){
  require(exactEnvelope(row,context));
  const key=await crypto.subtle.unwrapKey('raw',row.wrapped,wrapping,'AES-KW',
    {name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  context.current();
  require(keyIsRecordKey(key));
  return key;
}

/** Explicit internal creation primitive; no automatic setup or grant.
 * Product composition must authorize a fresh account independently BEFORE
 * invoking it. The unique add refuses overwriting an existing envelope.
 */
export async function prepareNewProductKeyEnvelope({trustedHost}){
  const context=await acquire(trustedHost,true);
  let db,temporary,wrapping;
  try{
    db=await openDB();context.current();
    const existing=await transaction(db,'readonly',context.current,
      store=>store.get(context.owner));
    require(existing===undefined);
    const salt=crypto.getRandomValues(new Uint8Array(32));
    wrapping=await context.derive(salt);
    temporary=await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']);
    context.current();
    const wrapped=new Uint8Array(await crypto.subtle.wrapKey('raw',temporary,wrapping,'AES-KW'));
    temporary=null;
    context.current();
    const row={version:VERSION,owner:context.owner,credentialFingerprint:context.credential,salt,wrapped};
    const key=await unwrap(wrapping,row,context);
    wrapping=null;
    await transaction(db,'readwrite',context.current,store=>store.add(row));
    context.current();
    return makeProvider(context,key);
  }catch(_){context.close();throw refused();}
  finally{temporary=null;wrapping=null;db?.close();}
}

/** Existing envelope only. Missing, wrong credential or wrong PRF refuses.
 * A fresh trusted possession is mandatory every time; key is never persisted.
 */
export async function openExistingProductKeyEnvelope({trustedHost}){
  const context=await acquire(trustedHost);
  let db,wrapping;
  try{
    db=await openDB();context.current();
    const row=await transaction(db,'readonly',context.current,store=>store.get(context.owner));
    require(exactEnvelope(row,context));
    wrapping=await context.derive(row.salt);
    const key=await unwrap(wrapping,row,context);
    wrapping=null;
    return makeProvider(context,key);
  }catch(_){context.close();throw refused();}
  finally{wrapping=null;db?.close();}
}
