/* QA-only browser possession recipe; not a vault admission or issuer.
   Must be served only by the isolated trusted TLS test terminal. */
import {createNativeWebAuthnProof} from './d1_webauthn_http.mjs';
import {registerPrfCounter,readPrfCounter} from './d1_prf_counter_candidate.mjs';
import {createPrfBridge} from './d1_prf_guard_bridge_candidate.mjs';
import {createSignedProvisioningAuthority} from './d1_prf_provision_authority_candidate.mjs';
import {createCommonQaProvisionTransport} from './d1_prf_transport_candidate.mjs';
const ORIGIN='https://iamina-web.example.invalid';
const OWNERS=new Set([900001,900002]);
const require=ok=>{if(!ok)throw Error('D1_COMMON_POSSESSION_REFUSED');};

export async function qualifyBrowserPossession({email,password}) {
  require(location.origin===ORIGIN&&location.port===''&&window.top===window&&
          window.isSecureContext&&navigator.credentials);
  require(typeof email==='string'&&email.endsWith('@example.invalid')&&
          typeof password==='string'&&password.length>0);
  let pending=true, token=null, bridge=null, possession=null;
  const live=()=>pending&&location.origin===ORIGIN;
  try {
    const response=await fetch(ORIGIN+'/api/v1/auth/login',{
      method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({email,password}),
    });
    require(response.ok&&live());
    const identity=await response.json();
    token=identity.access_token;
    const owner=identity.user?.id;
    require(typeof token==='string'&&token.startsWith('iamina.')&&OWNERS.has(owner));
    const proof=createNativeWebAuthnProof({origin:ORIGIN,isPending:live});
    const enrolled=await proof.enroll(token,password);
    require(enrolled.proofVerified===true&&enrolled.admissionAuthorized===false&&
            enrolled.prfAdvertised===true&&enrolled.credential?.origin===ORIGIN&&
            enrolled.credential?.rpId===location.hostname);
    await registerPrfCounter(enrolled.credential,live);
    const before=await readPrfCounter(enrolled.credential,live);
    // No signed authority is attached: this can prove possession, not provision.
    bridge=createPrfBridge();
    possession=await bridge.acquire(JSON.stringify(enrolled.credential),owner,live);
    require(bridge.isLive(possession)&&live());
    const after=await readPrfCounter(enrolled.credential,live);
    require(after.revision>before.revision&&after.signCount>=before.signCount);
    bridge.revoke(possession);
    await bridge.waitRevocation(possession);
    require(!bridge.isLive(possession));
    possession=null;
    return Object.freeze({
      nativeProof:true,virtualBrowserPrf:true,durableCounterAdvanced:true,
      possessionRevoked:true,admissionAuthorized:false,
      // No owner, identity token, credential material or PRF secret returned.
    });
  } finally {
    pending=false;
    if(possession&&bridge){bridge.revoke(possession);await bridge.waitRevocation(possession);}
    token=null;
  }
}

/* Native receipt ceremony for the isolated common-origin browser composition.
   The same current native token and exact previously enrolled credential are
   required; no admission grant or fixture authenticator is constructed. */
const qB64=value=>{
  const bytes=value instanceof ArrayBuffer?new Uint8Array(value):
    new Uint8Array(value.buffer,value.byteOffset,value.byteLength);
  let text='';
  for(let i=0;i<bytes.length;i+=8192)text+=String.fromCharCode(...bytes.subarray(i,i+8192));
  return btoa(text).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/g,'');
};
const qRaw=(value,max)=>{
  require(typeof value==='string'&&value.length>0&&value.length<=Math.ceil(max*4/3)&&
          /^[A-Za-z0-9_-]+$/.test(value));
  const b=Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')+
    '='.repeat((4-value.length%4)%4)),x=>x.charCodeAt(0));
  require(b.length<=max&&qB64(b)===value);return b;
};
const qKeys=(value,fields)=>value!==null&&typeof value==='object'&&!Array.isArray(value)&&
  Object.keys(value).length===fields.length&&fields.every(k=>Object.hasOwn(value,k));
const qHex=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);

export async function qualifyNativeReceipt({token,password,credential,isPending}) {
  const live=()=>require(location.origin===ORIGIN&&location.port===''&&window.top===window&&
    isSecureContext&&document.visibilityState==='visible'&&navigator.credentials&&
    typeof isPending==='function'&&isPending()===true);
  live();
  require(typeof token==='string'&&/^iamina\.[A-Za-z0-9_.:-]+$/.test(token)&&token.length<=4096&&
          typeof password==='string'&&password.length>0&&password.length<=1024&&
          credential?.origin===ORIGIN&&credential?.rpId===location.hostname);
  const id=credential.credentialId;
  qRaw(id,1024);
  const post=async(action,body)=>{
    live();
    const url=ORIGIN+'/__d1_qa_native__/'+action;
    const serialized=JSON.stringify(body);
    require(new TextEncoder().encode(serialized).byteLength<=(action.endsWith('/finish')?98304:4096));
    const response=await fetch(url,{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
      headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},
      body:serialized,signal:AbortSignal.timeout(12000)});
    live();require(response.status===200&&response.url===url&&
      response.headers.get('content-type')?.split(';')[0]==='application/json');
    const reader=response.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});
    let size=0,text='';
    try{
      while(true){const {done,value}=await reader.read();if(done)break;
        size+=value.byteLength;require(size<=8192);text+=decoder.decode(value,{stream:true});}
      const result=JSON.parse(text+decoder.decode());live();return result;
    }finally{try{await reader.cancel();}catch(_){}reader.releaseLock();}
  };
  const prove=async(action)=>{
    const opts=await post(action+'/begin',{password});
    require(qKeys(opts,['ceremonyId','createChallenge','proofChallenge','userHandle',
                        'credentialId','admissionAuthorized'])&&opts.admissionAuthorized===false&&
      qHex(opts.ceremonyId)&&opts.createChallenge===null&&opts.credentialId===id);
    const challenge=qRaw(opts.proofChallenge,32),handle=qRaw(opts.userHandle,32);
    require(challenge.length===32&&handle.length===32);
    live();
    const result=await navigator.credentials.get({
      publicKey:{challenge,rpId:location.hostname,
        allowCredentials:[{type:'public-key',id:qRaw(id,1024)}],
        userVerification:'required',timeout:30000},signal:AbortSignal.timeout(35000)});
    live();require(result instanceof PublicKeyCredential&&result.type==='public-key'&&
      result.id===id&&result.id===qB64(result.rawId));
    const r=result.response;
    require(r.userHandle===null||qB64(r.userHandle)===opts.userHandle);
    const assertion=qB64(new TextEncoder().encode(JSON.stringify({
      id,rawId:id,type:'public-key',response:{clientDataJSON:qB64(r.clientDataJSON),
        authenticatorData:qB64(r.authenticatorData),signature:qB64(r.signature),
        userHandle:r.userHandle===null?null:qB64(r.userHandle)}})));
    require(assertion.length<=43691);
    const authData=new Uint8Array(r.authenticatorData);
    require(authData.length>=37);
    return {wire:{ceremonyId:opts.ceremonyId,assertion},signCount:new DataView(authData.buffer,authData.byteOffset,authData.byteLength).getUint32(33,false)};
  };
  const reserveProof=await prove('reserve');
  const reserve=await post('reserve/finish',reserveProof.wire);
  require(qKeys(reserve,['operationId','ticket','signature','admissionAuthorized'])&&
    reserve.admissionAuthorized===false&&qHex(reserve.operationId)&&
    typeof reserve.ticket==='string'&&reserve.ticket.length>0&&reserve.ticket.length<=4096&&
    qRaw(reserve.signature,64).length===64);
  const redeemProof=await prove('redeem');
  const redeem=await post('redeem/finish',{...redeemProof.wire,
      ticket:reserve.ticket,signature:reserve.signature});
  require(qKeys(redeem,['operationId','qualificationRedeemed','admissionAuthorized','receipt','receiptSignature'])&&
    redeem.operationId===reserve.operationId&&redeem.qualificationRedeemed===true&&
    redeem.admissionAuthorized===false&&typeof redeem.receipt==='string'&&
    redeem.receipt.length>0&&redeem.receipt.length<=4096&&qRaw(redeem.receiptSignature,64).length===64);
  live();
  // The independent Python host verifier checks the actual native signature and
  // terminal DB state. This response is not a vault authority or admission.
  return Object.freeze({receipt:redeem.receipt,receiptSignature:redeem.receiptSignature,
    operationId:redeem.operationId,signCount:redeemProof.signCount,admissionAuthorized:false});
}

/* Trusted fixture bootstrap: the browser never creates a grant from a native
   receipt. The isolated host attaches that independently verified receipt to
   its two-slot inventory and registers a separate signed transport session. */
let hostInspection=null, installedBridge=null;
const liveQa=()=>location.origin===ORIGIN&&location.port===''&&window.top===window&&
  isSecureContext&&document.visibilityState==='visible';
export async function performHostInspection(operationId) {
  require(liveQa()&&hostInspection&&hostInspection.operationId===operationId);
  const saved=hostInspection;hostInspection=null; // one host inspection only
  let possession;
  try {
    console.info('D1_PHASE_PRF_INSPECT_BEGIN');
    possession=await saved.bridge.acquire(JSON.stringify(saved.credential),saved.owner,liveQa);
    require(await saved.bridge.inspectProvisioning(possession,operationId,liveQa)===true);
    saved.bridge.revoke(possession);await saved.bridge.waitRevocation(possession);
    require(!saved.bridge.isLive(possession));possession=null;
    console.info('D1_PHASE_PRF_INSPECT_PASS');
    return 'D1_REAL_PRF_INSPECTION_PASS';
  }finally{
    if(possession){saved.bridge.revoke(possession);await saved.bridge.waitRevocation(possession);}
  }
}
export async function installCommonQaProvision(token,password,owner,epoch,generation) {
  require(liveQa()&&OWNERS.has(owner)&&Number.isSafeInteger(epoch)&&
    Number.isSafeInteger(generation)&&generation>0&&!installedBridge&&hostInspection===null&&
    typeof globalThis.iaminaQaAttachNative==='function'&&
    typeof globalThis.iaminaQaSignPreAdmission==='function');
  const proof=createNativeWebAuthnProof({origin:ORIGIN,isPending:liveQa});
  console.info('D1_PHASE_NATIVE_ENROLL_BEGIN');
  const enrolled=await proof.enroll(token,password);
  require(enrolled.proofVerified===true&&enrolled.admissionAuthorized===false&&
    enrolled.prfAdvertised===true&&enrolled.credential?.origin===ORIGIN);
  await registerPrfCounter(enrolled.credential,liveQa);
  console.info('D1_PHASE_NATIVE_ENROLL_PASS');
  console.info('D1_PHASE_NATIVE_RECEIPT_BEGIN');
  const native=await qualifyNativeReceipt({token,password,credential:enrolled.credential,isPending:liveQa});
  const sessionKey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  require(sessionKey.privateKey.extractable===false);
  const sessionPublic=qB64(await crypto.subtle.exportKey('spki',sessionKey.publicKey));
  const binding=JSON.stringify([enrolled.credential.credentialId,enrolled.credential.publicKeySpki,
    enrolled.credential.rpId,enrolled.credential.origin]);
  const attachment=await globalThis.iaminaQaAttachNative({token,owner,epoch,generation,
    receipt:native.receipt,receiptSignature:native.receiptSignature,sessionPublic});
  require(qKeys(attachment,['sessionId','nonce','vaultPublicKey'])&&qHex(attachment.sessionId)&&qHex(attachment.nonce));
  const transport=createCommonQaProvisionTransport({sessionId:attachment.sessionId,
    proofKey:sessionKey.privateKey,isPending:liveQa});
  const verificationKey=await crypto.subtle.importKey('spki',qRaw(attachment.vaultPublicKey,256),
      {name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const issuer=createSignedProvisioningAuthority({verificationKey,redeem:transport.redeem});
  const bridge=createPrfBridge({signedAuthority:issuer.consume});
  const context={owner,binding,epoch,generation,nonce:attachment.nonce};
  const envelope=await transport.reserve();
  const grant=await issuer.authorize(envelope,context,liveQa);
  const operationId=envelope.ticket.operationId;
  let possession;
  try {
    console.info('D1_PHASE_PRF_PROVISION_BEGIN');
    possession=await bridge.acquire(JSON.stringify(enrolled.credential),owner,liveQa);
    require(await bridge.provisionAuthorized(possession,liveQa,grant)===true);
    bridge.revoke(possession);await bridge.waitRevocation(possession);
    require(!bridge.isLive(possession));possession=null;
  }finally{if(possession){bridge.revoke(possession);await bridge.waitRevocation(possession);}}
  // The host calls performHostInspection itself, reads the committed store,
  // and checks the native/vault terminal state before it signs any pre-proof.
  console.info('D1_PHASE_PRF_PROVISION_PASS');
  hostInspection={bridge,credential:enrolled.credential,owner,operationId};
  const result=await globalThis.iaminaQaSignPreAdmission({operationId});
  require(hostInspection===null&&qKeys(result,['receipt','signature','publicKey']));
  // The ordinary runtime uses only the genuine bridge lease/PRF functions.
  // No fixture provisioning function or grant issuer is exposed globally.
  const {provisionFixture,provisionAuthorized,inspectProvisioning,...runtimePort}=bridge;
  require(!Object.hasOwn(globalThis,'iaminaD1PrfBridge'));
  Object.defineProperty(globalThis,'iaminaD1PrfBridge',{value:Object.freeze(runtimePort),writable:false,configurable:false});
  installedBridge=bridge;
  return JSON.stringify({credential:JSON.stringify({...enrolled.credential,signCount:native.signCount}),...result});
}
