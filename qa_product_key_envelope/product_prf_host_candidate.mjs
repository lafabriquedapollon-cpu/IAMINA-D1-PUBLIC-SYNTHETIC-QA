// IAMINA Dev product trusted-PRF host candidate; not admission or a network route.
// Compose only inside the product runtime with its trusted existing session service
// and an official server verifier supporting explicit initial provisioning.
// W3C WebAuthn Level 3: PRF output is local-only and never part of wire assertion.
const refuse=()=>new Error('D1_PRODUCT_PRF_HOST_REFUSED');
const require=ok=>{if(!ok)throw refuse();};
const bytes=v=>v instanceof ArrayBuffer?new Uint8Array(v):null;
const hex64=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);

/**
 * The injected server contract must use official native identity and independent
 * WebAuthn verification. Its new-account eligibility and one-time durable commit
 * remain server-side and are NOT implemented/authorized by this local module.
 * No test authority or possession-only API is acceptable.
 * Not mounted: a caller must finalize the server reservation only after
 * the durable key-envelope commit, and retire/recover explicitly on failure.
 */
export function createProductPrfHost({verifiedSession,officialProductService,expectedOrigin}){
  require(typeof expectedOrigin==='string'&&location.origin===expectedOrigin
    &&isSecureContext&&typeof PublicKeyCredential!=='undefined'
    &&typeof PublicKeyCredential.parseRequestOptionsFromJSON==='function'
    &&typeof verifiedSession?.current==='function'
    &&typeof officialProductService?.begin==='function'
    &&typeof officialProductService?.verifyAssertion==='function'
    &&typeof officialProductService?.confirmInitialPreparation==='function');
  let pending=false,active=null;
  const snapshot=()=>{
    const s=verifiedSession.current();
    require(s&&Number.isSafeInteger(s.owner)&&s.owner>0
      &&Number.isSafeInteger(s.generation)&&s.generation>=0
      &&hex64(s.credentialFingerprint)&&s.verified===true
      &&typeof s.sessionEpoch==='string'&&s.sessionEpoch.length>0);
    return Object.freeze({owner:s.owner,generation:s.generation,
      credentialFingerprint:s.credentialFingerprint,sessionEpoch:s.sessionEpoch});
  };
  function same(a,b){
    return !!a&&!!b&&a.owner===b.owner&&a.generation===b.generation&&
      a.credentialFingerprint===b.credentialFingerprint&&a.sessionEpoch===b.sessionEpoch;
  }
  function isCurrent(p){
    try{return active?.possession===p&&same(active.session,snapshot());}catch(_){return false;}
  }
  function revoke(){
    active?.possession?.prf?.fill(0);
    active=null;
  }
  async function take(initial){
    require(!pending);
    pending=true;revoke();
    let local=null;
    try{
      const session=snapshot();
      const purpose=initial?'initial-preparation':'existing-unlock';
      const request=await officialProductService.begin({purpose});
      require(same(session,snapshot())&&request?.purpose===purpose&&
        typeof request.ceremonyId==='string'&&request.ceremonyId.length>0);
      const publicKey=PublicKeyCredential.parseRequestOptionsFromJSON(request.publicKey);
      require(publicKey.userVerification==='required'&&publicKey.rpId===location.hostname&&
        publicKey.allowCredentials?.length===1&&publicKey.extensions?.prf);
      // The requested assertion and returned PRF result must come from this single call.
      const credential=await navigator.credentials.get({publicKey});
      require(credential instanceof PublicKeyCredential&&
        credential.response instanceof AuthenticatorAssertionResponse
        &&same(session,snapshot()));
      const result=credential.getClientExtensionResults().prf?.results?.first;
      const raw=bytes(result);
      require(raw?.byteLength===32);
      local=new Uint8Array(raw);
      raw.fill(0);
      // Send only the assertion response fields, never credential.toJSON() or PRF outputs.
      const assertion={id:credential.id,type:credential.type,rawId:credential.rawId,
        response:{clientDataJSON:credential.response.clientDataJSON,
          authenticatorData:credential.response.authenticatorData,
          signature:credential.response.signature,
          userHandle:credential.response.userHandle}};
      const proof=await officialProductService.verifyAssertion({purpose,ceremonyId:request.ceremonyId,assertion});
      require(same(session,snapshot())&&proof?.verified===true&&
        proof.ceremonyId===request.ceremonyId&&proof.credentialFingerprint===session.credentialFingerprint&&
        proof.owner===session.owner&&proof.generation===session.generation);
      if(initial){
        // Receipt/proof alone never authorizes creation. A separate official server
        // decision must reserve the single fresh-account operation transactionally.
        const decision=await officialProductService.confirmInitialPreparation({ceremonyId:request.ceremonyId});
        require(same(session,snapshot())&&decision?.allowed===true&&
          decision.ceremonyId===request.ceremonyId&&decision.owner===session.owner&&
          decision.generation===session.generation);
      }
      const possession=Object.freeze({owner:session.owner,generation:session.generation,
        credentialFingerprint:session.credentialFingerprint,prf:local});
      active={session,possession};local=null;
      return possession;
    }catch(_){revoke();throw refuse();}
    finally{local?.fill(0);pending=false;}
  }
  return Object.freeze({takeVerifiedPrf:()=>take(false),
    takePrfForExplicitPreparation:()=>take(true),isCurrent,revoke});
}
