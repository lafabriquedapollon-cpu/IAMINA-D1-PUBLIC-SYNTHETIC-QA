// Product-local bridge for existing Dart D1RuntimeAdmission opaque interface.
// Native product verification, key envelope, local durability and identity
// lifecycle compose here; no qualification authority, raw-key escape, or
// clinical data route. Only same-origin native auth, default-off product QA.
import {createProductNativePrfHost} from './product_native_prf_host.mjs';
import {prepareNewProductKeyEnvelope,openExistingProductKeyEnvelope} from './product_key_envelope.mjs';
import {createInitialLocalRecord,readLocalCredential,openExistingLocalLease} from './product_local_durability.mjs';
const refuse=()=>new Error('D1_PRODUCT_RUNTIME_REFUSED');
const require=ok=>{if(!ok)throw refuse();};
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const ownerOk=x=>Number.isSafeInteger(x)&&x>0;
const fields=['version','credentialId','publicKeySpki','rpId','origin','signCount'];
const samePublic=(a,b)=>a&&b&&fields.every(k=>a[k]===b[k]);
const opaque=()=>Object.freeze(Object.create(null));

export function installProductRuntimeBridge(){
  require(isSecureContext&&window.top===window&&!Object.hasOwn(window,'iaminaD1PrfBridge'));
  const possessions=new WeakMap(),leases=new WeakMap();
  let session=null,activeLease=null;
  function current(s){
    try{return session===s&&!s.closed&&s.isCurrent()===true&&document.visibilityState==='visible';}
    catch(_){return false;}
  }
  async function close(){
    const old=session;session=null;
    const lease=activeLease;activeLease=null;
    if(old){old.closed=true;old.bearer=null;old.password=null;old.host?.revoke();}
    if(lease)await lease.local.retire();
    old?.provider?.lock();
    return true;
  }
  function verified(s){
    return {current:()=>({verified:current(s),owner:s.owner,
      epoch:s.epoch,generation:s.generation}),
      credential:()=>{require(current(s)&&s.credential);return s.credential;}};
  }
  function nativeHost(s){
    require(current(s)&&s.bearer!==null&&s.password!==null);
    const host=createProductNativePrfHost({origin:location.origin,verifiedSession:verified(s),
      bearer:s.bearer,password:s.password});
    s.host=host;return host;
  }
  // Dart calls after normal native login and only with AuthService's
  // current-session callback. Server independently authenticates every
  // sensitive operation; the callback alone gives no authority.
  async function prepareOrLoad(owner,epoch,generation,bearer,password,isCurrent){
    await close();
    require(ownerOk(owner)&&Number.isSafeInteger(epoch)&&epoch>=0&&
      Number.isSafeInteger(generation)&&generation>=0&&typeof isCurrent==='function');
    const s={owner,epoch,generation,bearer,password,isCurrent,closed:false,
      credential:null,host:null,provider:null};
    session=s;require(current(s));
    try{
      let c=await readLocalCredential(owner);
      console.info('D1_TRACE_LOCAL_META');
      require(current(s));
      if(c===null){
        // Missing metadata is never sufficient to authorize creation.
        // The server's one-time fresh-account path must independently allow it.
        const h=nativeHost(s);
        const provider=await prepareNewProductKeyEnvelope({trustedHost:h});
        console.info('D1_TRACE_ENVELOPE_CREATED');
        try{
          c=h.verifiedCredential();
          require(await createInitialLocalRecord({owner,generation,credential:c,
            provider,isPending:()=>current(s)})===true);
          console.info('D1_TRACE_LOCAL_CREATED');
        }finally{provider.lock();h.revoke();s.host=null;}
        const restored=await readLocalCredential(owner);
        require(samePublic(c,restored)&&c.credentialFingerprint===restored.credentialFingerprint);
      }
      require(current(s)&&hex(c.credentialFingerprint));
      s.credential=c;
      console.info('D1_TRACE_META_READY');
      return JSON.stringify(Object.fromEntries(fields.map(k=>[k,c[k]])));
    }catch(_){console.info('D1_TRACE_BRIDGE_REFUSED');await close();throw refuse();}
  }
  async function acquire(encoded,owner,pending,acquisitionId){
    const s=session;
    require(s&&current(s)&&s.owner===owner&&typeof pending==='function'&&pending()===true&&
      hex(acquisitionId)&&s.credential&&samePublic(JSON.parse(encoded),s.credential));
    require(s.provider===null&&activeLease===null);
    try{
      const h=nativeHost(s);
      // Secrets are not retained after starting this single verified operation.
      s.bearer=null;s.password=null;
      const provider=await openExistingProductKeyEnvelope({trustedHost:h});
      console.info('D1_TRACE_EXISTING_ENVELOPE');
      require(current(s)&&pending()===true);
      s.provider=provider;
      const token=opaque();
      possessions.set(token,{s,h,provider,acquisitionId,used:false});
      return token;
    }catch(_){await close();throw refuse();}
  }
  function live(p){
    try{return p&&current(p.s)&&p.s.provider===p.provider&&
      samePublic(p.h.verifiedCredential(),p.s.credential);}
    catch(_){return false;}
  }
  function revoke(token){
    const p=possessions.get(token);if(!p)return;
    possessions.delete(token);p.h.revoke();p.provider.lock();
    if(p.s.provider===p.provider)p.s.provider=null;
  }
  async function openLease(token,identityJson,pending,isSessionCurrent){
    const p=possessions.get(token),identity=JSON.parse(identityJson);
    require(live(p)&&!p.used&&activeLease===null&&typeof pending==='function'&&
      typeof isSessionCurrent==='function'&&pending()===true&&
      identity.owner===p.s.owner&&identity.epoch===p.s.epoch&&identity.generation===p.s.generation&&
      identity.acquisitionId===p.acquisitionId);
    p.used=true;
    const local=await openExistingLocalLease({owner:p.s.owner,generation:p.s.generation,
      credential:p.s.credential,provider:p.provider,acquisitionId:p.acquisitionId,
      isPending:()=>live(p)&&pending()===true,
      isSessionCurrent:()=>live(p)&&isSessionCurrent()===true});
    if(!live(p)||pending()!==true){await local.retire();throw refuse();}
    const lease=opaque(),record={local,p,token};
    leases.set(lease,record);activeLease=record;console.info('D1_TRACE_LEASE_READY');return lease;
  }
  async function verifyLease(token){
    const lease=leases.get(token);
    return !!lease&&activeLease===lease&&live(lease.p)&&await lease.local.current();
  }
  async function readEvidence(token,uuid){
    const lease=leases.get(token);require(lease&&activeLease===lease&&live(lease.p));
    const result=await lease.local.readRecord(uuid);
    return result===null?'null':result;
  }
  async function retireLease(token){
    const lease=leases.get(token);require(lease);
    await lease.local.retire();
    if(activeLease===lease)activeLease=null;
    revoke(lease.token);
    return true;
  }
  // Nonclinical fixed sentinel proves actual local persistence through the
  // ordinary runtime lease. Does not expose records, tokens or raw keys.
  async function readLocalProof(){
    const l=activeLease;require(l&&live(l.p));
    return (await l.local.readRecord('local-vault-proof'))==='IAMINA-D1-LOCAL-VAULT-V1';
  }
  const bridge=Object.freeze({prepareOrLoad,close,acquire,isLive:token=>live(possessions.get(token)),
    revoke,openLease,verifyLease,readEvidence,retireLease,readLocalProof});
  Object.defineProperty(window,'iaminaD1PrfBridge',{value:bridge,writable:false,configurable:false});
  addEventListener('pagehide',()=>{void close().catch(()=>{});});
  document.addEventListener('visibilitychange',()=>{if(document.visibilityState!=='visible')void close().catch(()=>{});});
  return bridge;
}
