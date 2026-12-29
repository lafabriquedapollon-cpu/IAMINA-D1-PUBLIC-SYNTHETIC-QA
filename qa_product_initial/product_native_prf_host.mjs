// Local-first product host. Internal composition only; never a public UI API.
// Native server verifies the exact same assertion that yields the local PRF.
// Server account generation and local AuthService generation are distinct.
import {createNativeWebAuthnProof} from './d1_webauthn_http.mjs';

const refuse=()=>new Error('D1_PRODUCT_NATIVE_PRF_REFUSED');
const require=ok=>{if(!ok)throw refuse();};
const encoder=new TextEncoder();
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const b64=v=>{
  const data=v instanceof ArrayBuffer?new Uint8Array(v):v;
  require(data instanceof Uint8Array);
  let s='';for(let i=0;i<data.length;i+=8192)s+=String.fromCharCode(...data.subarray(i,i+8192));
  return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/g,'');
};
function raw(v,max){
  require(typeof v==='string'&&v.length>0&&v.length<=Math.ceil(max*4/3)&&/^[A-Za-z0-9_-]+$/.test(v));
  const bytes=Uint8Array.from(atob(v.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-v.length%4)%4)),c=>c.charCodeAt(0));
  require(bytes.length<=max&&b64(bytes)===v);return bytes;
}
function wire(a){
  require(a instanceof PublicKeyCredential&&a.type==='public-key'&&a.id===b64(a.rawId));
  const r=a.response;
  require(r instanceof AuthenticatorAssertionResponse);
  const data=encoder.encode(JSON.stringify({id:a.id,rawId:a.id,type:a.type,response:{
    clientDataJSON:b64(r.clientDataJSON),authenticatorData:b64(r.authenticatorData),
    signature:b64(r.signature),userHandle:r.userHandle===null?null:b64(r.userHandle)}}));
  require(data.byteLength<=32768);
  // Explicit wire fields only: no extension output, raw PRF or private key.
  return b64(data);
}
async function bounded(response){
  require(response.body&&response.headers.get('content-type')?.split(';')[0]==='application/json');
  const reader=response.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});
  let size=0,s='';
  try{while(true){const {done,value}=await reader.read();if(done)break;
    size+=value.byteLength;require(size<=8192);s+=decoder.decode(value,{stream:true});}
    return JSON.parse(s+decoder.decode());}
  finally{try{await reader.cancel();}catch(_){}reader.releaseLock();}
}
function exact(value,keys){
  return value!==null&&typeof value==='object'&&!Array.isArray(value)&&
    Object.keys(value).length===keys.length&&keys.every(k=>Object.hasOwn(value,k));
}
export function createProductNativePrfHost({origin,verifiedSession,bearer,password}){
  require(typeof origin==='string'&&typeof verifiedSession?.current==='function');
  require(typeof bearer==='string'&&/^iamina\.[A-Za-z0-9_.:-]+$/.test(bearer)&&bearer.length<=4096);
  require(typeof password==='string'&&password.length>0&&password.length<=1024);
  function snapshot(){
    const s=verifiedSession.current();
    require(s?.verified===true&&Number.isSafeInteger(s.owner)&&s.owner>0&&
      Number.isSafeInteger(s.epoch)&&s.epoch>=0&&
      Number.isSafeInteger(s.generation)&&s.generation>=0);
    return {owner:s.owner,epoch:s.epoch,generation:s.generation};
  }
  const initial=snapshot();
  function current(){
    try{const s=snapshot();return s.owner===initial.owner&&s.epoch===initial.epoch&&
      s.generation===initial.generation&&isSecureContext&&location.protocol==='https:'&&
      location.origin===origin&&location.port===''&&window.top===window&&
      document.visibilityState==='visible';}catch(_){return false;}
  }
  const live=()=>require(current());
  let busy=false,used=false,active=null,metadata=null;
  function revoke(){active?.prf?.fill(0);active=null;bearer=null;password=null;used=true;}
  async function post(path,value){
    live();require(bearer!==null);
    const url=origin+'/api/v1/d1/product/'+path,body=JSON.stringify(value);
    require(encoder.encode(body).length<=98304);
    const response=await fetch(url,{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
      headers:{'Content-Type':'application/json','Authorization':'Bearer '+bearer},
      body,signal:AbortSignal.timeout(12000)});
    live();require(response.status===200&&response.url===url);
    const data=await bounded(response);live();return data;
  }
  async function take(create,expectedCredential){
    require(!busy&&!used);busy=true;let local=null;
    try{
      live();
      let credential=expectedCredential;
      if(create){
        require(expectedCredential===null);
        console.info('D1_TRACE_PREPARE_START');
        const pending=await post('initial/prepare',{});
        require(exact(pending,['setupPending','initialConsumed','admissionAuthorized'])&&
          pending.setupPending===true&&pending.initialConsumed===false&&pending.admissionAuthorized===false);
        console.info('D1_TRACE_PREPARE_OK');
        const proof=createNativeWebAuthnProof({origin,isPending:current});
        const enrollment=await proof.enroll(bearer,password);
        require(enrollment.proofVerified===true&&enrollment.admissionAuthorized===false&&enrollment.prfAdvertised===true);
        credential=enrollment.credential;
        console.info('D1_TRACE_ENROLL_OK');
      }
      require(credential&&credential.origin===origin&&credential.rpId===location.hostname&&
        raw(credential.credentialId,1024).length>0);
      const begin=await post(create?'initial/begin':'existing/begin',{password});
      password=null;
      require(exact(begin,['ceremonyId','proofChallenge','credentialId','userHandle',
        'initialConsumed','admissionAuthorized'])&&hex(begin.ceremonyId)&&
        begin.initialConsumed===false&&begin.admissionAuthorized===false&&
        begin.credentialId===credential.credentialId);
      const challenge=raw(begin.proofChallenge,32);require(challenge.length===32);
      console.info('D1_TRACE_NATIVE_BEGIN_OK');
      const prfInput=new Uint8Array(await crypto.subtle.digest('SHA-256',
        encoder.encode(JSON.stringify(['IAMINA-PRODUCT-LOCAL-PRF-V1',origin,initial.owner,credential.credentialId]))));
      live();
      const assertion=await navigator.credentials.get({publicKey:{challenge,rpId:location.hostname,
        allowCredentials:[{type:'public-key',id:raw(credential.credentialId,1024)}],
        userVerification:'required',timeout:20000,extensions:{prf:{eval:{first:prfInput}}}},
        signal:AbortSignal.timeout(22000)});
      live();require(assertion instanceof PublicKeyCredential&&assertion.id===credential.credentialId);
      const output=assertion.getClientExtensionResults()?.prf?.results?.first;
      require(output instanceof ArrayBuffer&&output.byteLength===32);
      local=new Uint8Array(output.slice(0));new Uint8Array(output).fill(0);
      console.info('D1_TRACE_PRF_OK');
      const proof=await post(create?'initial/consume':'existing/verify',
        {ceremonyId:begin.ceremonyId,assertion:wire(assertion)});
      const state=create?'initialConsumed':'existingVerified';
      const scope=create?'initial-local-setup':'existing-local-verification';
      require(exact(proof,[state,'scope','owner','profile','generation','origin',
        'ceremonyId','credentialFingerprint','admissionAuthorized'])&&
        proof[state]===true&&proof.scope===scope&&proof.admissionAuthorized===false&&
        proof.owner===initial.owner&&proof.origin===origin&&proof.ceremonyId===begin.ceremonyId&&
        Number.isSafeInteger(proof.profile)&&proof.profile>0&&
        Number.isSafeInteger(proof.generation)&&proof.generation>=0&&hex(proof.credentialFingerprint));
      if(!create)require(credential.credentialFingerprint===proof.credentialFingerprint);
      live();
      console.info('D1_TRACE_NATIVE_VERIFY_OK');
      metadata=Object.freeze({...credential,credentialFingerprint:proof.credentialFingerprint});
      active=Object.freeze({owner:initial.owner,generation:initial.generation,
        credentialFingerprint:proof.credentialFingerprint,prf:local});
      local=null;return active;
    }catch(_){console.info('D1_TRACE_NATIVE_REFUSED');revoke();throw refuse();}
    finally{local?.fill(0);password=null;bearer=null;used=true;busy=false;}
  }
  return Object.freeze({
    takePrfForExplicitPreparation:()=>take(true,null),
    takeVerifiedPrf:()=>take(false,verifiedSession.credential()),
    verifiedCredential:()=>{require(active!==null&&current());return metadata;},
    isCurrent:value=>active===value&&current(),revoke,
  });
}
