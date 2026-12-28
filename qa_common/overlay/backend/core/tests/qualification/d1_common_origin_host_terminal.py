"""Independent QA host observation of committed encrypted vault state.

Only run inside the isolated synthetic native PostgreSQL qualification fixture.
This is evidence of the test execution, never an admission authority.
No route, client-supplied receipt, key export, or product permission is added.
"""
from urllib.parse import urlsplit
from core.d1_provision_authority import _qualification

_ORIGIN = "https://iamina-web.example.invalid"

# Read-only transaction. Abort any attempted database creation.
# Only the digest of encrypted material and non-secret terminal metadata leave
# the page. Never serialize ciphertext, wrapped key, credential or patient data.
_READ = r"""async expected => {
  if(location.origin!==expected.origin || !isSecureContext ||
     window.top!==window) throw Error('D1_HOST_TERMINAL_REFUSED');
  const db=await new Promise((resolve,reject)=>{
    const r=indexedDB.open('iamina-d1-admission-prf-vault-candidate-v1');
    r.onupgradeneeded=()=>{r.transaction.abort();reject(Error('missing store'));};
    r.onerror=()=>reject(Error('store unavailable'));
    r.onsuccess=()=>resolve(r.result);
  });
  try {
    const values=await new Promise((resolve,reject)=>{
      const t=db.transaction('state','readonly'),s=t.objectStore('state');
      const r=s.get('owner:'+expected.owner),f=s.get('owner-fence:'+expected.owner),g=s.get('fence');
      t.oncomplete=()=>resolve([r.result,f.result,g.result]);
      t.onabort=()=>reject(Error('transaction unavailable'));
    });
    const [r,f,g]=values;
    if(!r || !f || !g || r.owner!==expected.owner || r.operationId!==expected.operation ||
       typeof r.binding!=='string' || !Number.isSafeInteger(r.revision) ||
       !(r.wrapped instanceof Uint8Array) || !(r.iv instanceof Uint8Array) ||
       !(r.cipher instanceof Uint8Array) || r.iv.length!==12 ||
       f.owner!==expected.owner || f.active!==false ||
       g.active!==false || g.owner!==f.owner || g.serial!==f.serial ||
       g.acquisitionId!==f.acquisitionId || g.epoch!==f.epoch ||
       g.generation!==f.generation || f.binding!==r.binding ||
       g.binding!==r.binding || f.revision!==r.revision || g.revision!==r.revision ||
       !Number.isSafeInteger(f.epoch) || !Number.isSafeInteger(f.generation))
      throw Error('D1_HOST_TERMINAL_REFUSED');
    const digest=async b=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),
      n=>n.toString(16).padStart(2,'0')).join('');
    return {owner:r.owner,operation:r.operationId,revision:r.revision,
      bindingDigest:await digest(new TextEncoder().encode(r.binding)),
      wrappedDigest:await digest(r.wrapped),ivDigest:await digest(r.iv),
      ciphertextDigest:await digest(r.cipher),epoch:f.epoch,generation:f.generation,
      acquisitionId:f.acquisitionId,serial:f.serial,retired:f.active===false};
  } finally {db.close();}
}"""

def observe_after_reopen(*, page, expected_owner, expected_operation):
    """Observe actual stored ciphertext/fence independently of the application.

    Call only after the real product path read and retired its lease. This
    function does not establish possession or decrypt a record by itself.
    """
    _qualification(_ORIGIN)
    if expected_owner not in (900001,900002):
        raise ValueError("not a synthetic owner")
    if (type(expected_operation) is not str or len(expected_operation)!=64 or
            any(c not in "0123456789abcdef" for c in expected_operation)):
        raise ValueError("invalid operation")
    url=urlsplit(page.url)
    if (url.scheme,url.netloc)!=("https","iamina-web.example.invalid"):
        raise ValueError("wrong origin")
    expected={"origin":_ORIGIN,"owner":expected_owner,"operation":expected_operation}
    before=page.evaluate(_READ,expected)
    ctx=page.context
    original_url=page.url
    page.close()
    reopened=ctx.new_page()
    try:
        reopened.goto(original_url,wait_until="load")
        after=reopened.evaluate(_READ,expected)
        if after!=before:
            raise RuntimeError("D1_HOST_TERMINAL_REFUSED")
        return reopened, after
    except Exception:
        reopened.close()
        raise

# Separate pre-admission observation: a fresh sealed record has no owner fence.
# A previously retired *other* synthetic owner may retain the global fence.
_PRE_READ = r"""async expected => {
  if(location.origin!==expected.origin || !isSecureContext ||
     window.top!==window) throw Error('D1_HOST_PRE_REFUSED');
  const db=await new Promise((resolve,reject)=>{
    const r=indexedDB.open('iamina-d1-admission-prf-vault-candidate-v1');
    r.onupgradeneeded=()=>{r.transaction.abort();reject(Error('missing store'));};
    r.onerror=()=>reject(Error('store unavailable'));
    r.onsuccess=()=>resolve(r.result);
  });
  try {
    const [r,m,f,g]=await new Promise((resolve,reject)=>{
      const t=db.transaction('state','readonly'),s=t.objectStore('state');
      const r=s.get('owner:'+expected.owner),m=s.get('lifecycle:'+expected.owner),
        f=s.get('owner-fence:'+expected.owner),g=s.get('fence');
      t.oncomplete=()=>resolve([r.result,m.result,f.result,g.result]);
      t.onabort=()=>reject(Error('transaction unavailable'));
    });
    if(!r || !m || r.owner!==expected.owner ||
       r.operationId!==expected.operation || r.revision!==1 ||
       typeof r.binding!=='string' || m.version!==1 || m.owner!==r.owner ||
       m.binding!==r.binding || m.operationId!==r.operationId || m.state!=='sealed' ||
       !(r.wrapped instanceof Uint8Array) || !(r.iv instanceof Uint8Array) ||
       !(r.cipher instanceof Uint8Array) || r.iv.length!==12 ||
       f!==undefined || (g!==undefined &&
         (!g || g.active!==false || g.owner===r.owner)))
      throw Error('D1_HOST_PRE_REFUSED');
    const digest=async b=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),
      n=>n.toString(16).padStart(2,'0')).join('');
    return {owner:r.owner,operation:r.operationId,revision:r.revision,
      bindingDigest:await digest(new TextEncoder().encode(r.binding)),
      wrappedDigest:await digest(r.wrapped),ivDigest:await digest(r.iv),
      ciphertextDigest:await digest(r.cipher)};
  } finally {db.close();}
}"""

def observe_pre_admission(*, page, expected_owner, expected_operation):
    """Read independent committed sealed state twice, before any lease exists."""
    _qualification(_ORIGIN)
    if expected_owner not in (900001,900002):
        raise ValueError("not a synthetic owner")
    if (type(expected_operation) is not str or len(expected_operation)!=64 or
            any(c not in "0123456789abcdef" for c in expected_operation)):
        raise ValueError("invalid operation")
    url=urlsplit(page.url)
    if (url.scheme,url.netloc)!=("https","iamina-web.example.invalid"):
        raise ValueError("wrong origin")
    expected={"origin":_ORIGIN,"owner":expected_owner,"operation":expected_operation}
    before=page.evaluate(_PRE_READ,expected)
    after=page.evaluate(_PRE_READ,expected)
    if before!=after:
        raise RuntimeError("D1_HOST_PRE_REFUSED")
    return after
