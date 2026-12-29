// Trusted product-only local durability. Uses the already qualified neutral
// transaction primitive, never its synthetic authority or old vault grants.
import {createAdmissionStore} from './product_admission_store.mjs';
const refuse=()=>new Error('D1_PRODUCT_LOCAL_DURABILITY_REFUSED');
const require=ok=>{if(!ok)throw refuse();};
const encoder=new TextEncoder(),decoder=new TextDecoder('utf-8',{fatal:true});
const store=createAdmissionStore('iamina-d1-admission-product-local-v1');
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const ownerOk=x=>Number.isSafeInteger(x)&&x>0;
const idOk=x=>typeof x==='string'&&/^[0-9a-f-]{36}$/.test(x);
const sentinel='IAMINA-D1-LOCAL-VAULT-V1';
function metadataOk(c){
  return c&&c.version===1&&typeof c.credentialId==='string'&&c.credentialId.length>0&&
    typeof c.publicKeySpki==='string'&&c.publicKeySpki.length>0&&
    c.origin===location.origin&&c.rpId===location.hostname&&hex(c.credentialFingerprint)&&
    Number.isSafeInteger(c.signCount)&&c.signCount>=0&&c.signCount<=0xffffffff;
}
function sameCredential(a,b){
  return metadataOk(a)&&metadataOk(b)&&['version','credentialId','publicKeySpki','origin',
    'rpId','signCount','credentialFingerprint'].every(k=>a[k]===b[k]);
}
function validRow(row,owner,c){
  return row&&row.version===1&&row.owner===owner&&sameCredential(row.credential,c)&&
    row.sentinel?.iv instanceof Uint8Array&&row.sentinel.iv.length===12&&
    row.sentinel.cipher instanceof ArrayBuffer&&row.sentinel.cipher.byteLength>=17&&
    row.records&&typeof row.records==='object'&&!Array.isArray(row.records);
}
function aad(owner,credential,id){
  return encoder.encode(JSON.stringify(['IAMINA-PRODUCT-LOCAL-RECORD-V1',
    owner,credential.credentialFingerprint,id]));
}
function providerContext(provider,owner,generation){
  let binding=null;
  return {
    async begin(){
      binding=await provider.sessionProvider.acquireCurrent();
      require(binding?.owner===owner&&binding.generation===generation&&
        binding.key instanceof CryptoKey&&!binding.key.extractable&&
        binding.key.algorithm.name==='AES-GCM'&&binding.key.algorithm.length===256&&
        provider.sessionProvider.isCurrent(binding)===true);
      return binding.key;
    },
    current(){require(binding!==null&&provider.sessionProvider.isCurrent(binding)===true);},
    lock(){binding=null;provider.lock();}
  };
}
/** Only called with a server-consumed initial provider. No replace/reset. */
export async function createInitialLocalRecord({owner,generation,credential,provider,isPending}){
  require(ownerOk(owner)&&metadataOk(credential)&&isPending()===true);
  const c=providerContext(provider,owner,generation);
  try{
    const key=await c.begin(),iv=crypto.getRandomValues(new Uint8Array(12));
    const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,
      additionalData:aad(owner,credential,'sentinel'),tagLength:128},key,encoder.encode(sentinel));
    c.current();require(isPending()===true);
    await store.transaction(owner,true,(row,fence,tx,ownerFence)=>{
      c.current();require(isPending()===true&&row===null&&ownerFence===undefined);
      // Store immutable public credential metadata, encrypted sentinel and
      // future encrypted records in the same transactional state as fences.
      tx.add({version:1,owner,credential,sentinel:{iv,cipher},records:{}},'owner:'+owner);
      return true;
    });
    c.current();require(isPending()===true);
    return true;
  }finally{c.lock();}
}
export async function readLocalCredential(owner){
  require(ownerOk(owner));
  return store.transaction(owner,false,row=>{
    if(row===null)return null;
    require(validRow(row,owner,row.credential));
    // Public metadata only; never read or return local key/ciphertext.
    return Object.freeze({...row.credential});
  });
}
const fenceValid=f=>f===null||(
  f&&Number.isSafeInteger(f.revision)&&f.revision>0&&ownerOk(f.owner)&&
  hex(f.acquisitionId)&&typeof f.active==='boolean');
const matches=(f,lease)=>fenceValid(f)&&f!==null&&f.active===true&&
  f.owner===lease.owner&&f.acquisitionId===lease.acquisitionId&&f.revision===lease.revision;
/** Existing-only key provider, verified native session and actual durable fence. */
export async function openExistingLocalLease({owner,generation,credential,provider,acquisitionId,isPending,isSessionCurrent}){
  require(ownerOk(owner)&&metadataOk(credential)&&hex(acquisitionId)&&isPending()===true);
  const ctx=providerContext(provider,owner,generation);
  let lease=null,retired=false,retirement=null;
  try{
    const key=await ctx.begin();
    const item=await store.transaction(owner,false,row=>{
      ctx.current();require(isPending()===true&&validRow(row,owner,credential));return row.sentinel;
    });
    const plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:item.iv,
      additionalData:aad(owner,credential,'sentinel'),tagLength:128},key,item.cipher));
    try{require(decoder.decode(plain)===sentinel);}finally{plain.fill(0);}
    ctx.current();require(isPending()===true);
    lease=await store.transaction(owner,true,(row,fence,tx,ownerFence)=>{
      ctx.current();require(isPending()===true&&validRow(row,owner,credential)&&fenceValid(fence));
      const revision=(fence?.revision??0)+1;require(Number.isSafeInteger(revision));
      const next={owner,acquisitionId,revision,active:true};
      // One global active fence plus monotone owner history. A verified
      // successor atomically displaces the previous session, never its data.
      tx.put(next,'fence');tx.put(next,'owner-fence:'+owner);
      return Object.freeze(next);
    });
    ctx.current();require(isPending()===true);
    async function current(sessionOnly=false){
      const live=()=>!retired&&(isSessionCurrent()===true||(!sessionOnly&&isPending()===true));
      if(!live())return false;
      try{
        ctx.current();
        const ok=await store.transaction(owner,false,(row,fence,tx,ownerFence)=>{
          ctx.current();return validRow(row,owner,credential)&&matches(fence,lease)&&matches(ownerFence,lease);
        });
        ctx.current();return ok&&live();
      }catch(_){return false;}
    }
    async function readRecord(id){
      require((id==='local-vault-proof'||idOk(id))&&await current(true));
      const item=await store.transaction(owner,false,(row,fence,tx,ownerFence)=>{
        ctx.current();require(isSessionCurrent()===true&&validRow(row,owner,credential)&&
          matches(fence,lease)&&matches(ownerFence,lease));
        return id==='local-vault-proof'?row.sentinel:(row.records[id]??null);
      });
      if(item===null){require(await current(true));return null;}
      const bytes=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:item.iv,
        additionalData:aad(owner,credential,id==='local-vault-proof'?'sentinel':id),tagLength:128},
        key,item.cipher));
      try{require(await current(true));return decoder.decode(bytes);}finally{bytes.fill(0);}
    }
    async function retire(){
      if(retirement!==null)return retirement;
      retired=true;ctx.lock();
      // Stale retirement may never retire a successor. Failed durability
      // remains a failure; a later retry still performs the transaction.
      retirement=store.transaction(owner,true,(row,fence,tx,ownerFence)=>{
        require(fenceValid(fence));
        if(matches(fence,lease)&&matches(ownerFence,lease)){
          const inactive={...fence,active:false};
          tx.put(inactive,'fence');tx.put(inactive,'owner-fence:'+owner);
        }
        return true;
      });
      try{return await retirement;}
      catch(error){retirement=null;throw error;}
    }
    return Object.freeze({current,readRecord,retire});
  }catch(_){
    ctx.lock();
    if(lease!==null){
      try{await store.transaction(owner,true,(row,fence,tx,ownerFence)=>{
        if(matches(fence,lease)&&matches(ownerFence,lease)){
          const inactive={...fence,active:false};tx.put(inactive,'fence');tx.put(inactive,'owner-fence:'+owner);
        }
      });}catch(__){}
    }
    throw refuse();
  }
}
