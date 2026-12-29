// Isolated browser qualification only. Generated keys exist only in this
// test page's memory; no real provider, PRF, patient or admission is used.
import {openProductEncryptedStore} from './product_encrypted_store.mjs';

const DB = 'iamina-product-encrypted-record-store-candidate-v1';
const enc = new TextEncoder();
const dec = new TextDecoder();
function assert(condition) { if (!condition) throw new Error('TEST_ASSERTION'); }
async function refuses(operation) {
  let refused = false;
  try { await operation(); } catch (_) { refused = true; }
  assert(refused);
}
async function key() {
  return crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
function provider(owner, cryptoKey, generation=1) {
  let current = true;
  const binding = Object.freeze({owner, generation, key:cryptoKey});
  return {
    acquireCurrent: async () => binding,
    isCurrent: value => current && value === binding,
    invalidate: () => { current=false; }
  };
}
function rawRows() {
  return new Promise((resolve,reject) => {
    const request = indexedDB.open(DB,1);
    request.onerror = () => reject(new Error('TEST_RAW_OPEN'));
    request.onsuccess = () => {
      const db=request.result;
      const tx=db.transaction('encrypted_records','readonly');
      const result=tx.objectStore('encrypted_records').getAll();
      tx.oncomplete=()=>{db.close();resolve(result.result);};
      tx.onerror=()=>{db.close();reject(new Error('TEST_RAW_READ'));};
    };
  });
}
function includesBytes(haystack, needle) {
  const a=new Uint8Array(haystack);
  for (let i=0;i<=a.length-needle.length;i++) {
    let match=true;
    for(let j=0;j<needle.length;j++) if(a[i+j]!==needle[j]) {match=false;break;}
    if(match) return true;
  }
  return false;
}
function sameBytes(a,b) {
  return a?.byteLength===b.byteLength && a.every((value,index)=>value===b[index]);
}

export async function run() {
  const passed=[];
  const keyA=await key(), keyB=await key(), wrong=await key();
  assert(!keyA.extractable&&!keyB.extractable&&!wrong.extractable);
  const a=provider(900001,keyA), b=provider(900002,keyB);
  let store=await openProductEncryptedStore({sessionProvider:a});
  const payloadA=enc.encode('dummy-alpha-local-record-001');
  const payloadB=enc.encode('dummy-beta-local-record-002');
  await store.write('shared-id',payloadA);
  assert(sameBytes(await store.read('shared-id'),payloadA));
  assert(await store.read('missing-id')===null);
  passed.push('A_ENCRYPT_WRITE_READ');

  const rows1=await rawRows();
  assert(rows1.length===1 && Object.keys(rows1[0]).sort().join(',')===
    'ciphertext,id,iv,owner,recordId,version');
  assert(rows1[0].ciphertext instanceof ArrayBuffer && rows1[0].iv.byteLength===12 &&
    rows1[0].ciphertext.byteLength===payloadA.length+16 &&
    !includesBytes(rows1[0].ciphertext,payloadA));
  passed.push('CIPHERTEXT_ONLY_AT_REST');

  store.lock();
  await refuses(()=>store.read('shared-id'));
  await refuses(()=>store.write('shared-id',payloadA));
  passed.push('LOCK_REFUSES_READ_WRITE');

  store=await openProductEncryptedStore({sessionProvider:a});
  assert(sameBytes(await store.read('shared-id'),payloadA));
  passed.push('A_DB_CONNECTION_REOPEN_EXACT');
  store.lock();

  let other=await openProductEncryptedStore({sessionProvider:b});
  assert(await other.read('shared-id')===null);
  await other.write('shared-id',payloadB);
  assert(sameBytes(await other.read('shared-id'),payloadB));
  other.lock();
  passed.push('B_INDEPENDENT_SAME_RECORD_ID');
  store=await openProductEncryptedStore({sessionProvider:a});
  assert(sameBytes(await store.read('shared-id'),payloadA));
  store.lock();
  passed.push('A_B_A_EXACT');

  const wrongProvider=provider(900001,wrong);
  const wrongStore=await openProductEncryptedStore({sessionProvider:wrongProvider});
  await refuses(()=>wrongStore.read('shared-id'));
  wrongStore.lock();
  passed.push('WRONG_KEY_REFUSED');

  const stale=provider(900001,keyA);
  const staleStore=await openProductEncryptedStore({sessionProvider:stale});
  stale.invalidate();
  await refuses(()=>staleStore.write('shared-id',payloadB));
  await refuses(()=>staleStore.read('shared-id'));
  staleStore.lock();
  store=await openProductEncryptedStore({sessionProvider:a});
  assert(sameBytes(await store.read('shared-id'),payloadA));
  passed.push('STALE_IDENTITY_NO_WRITE');

  await store.write('shared-id',payloadA);
  const rows2=await rawRows();
  const updated=rows2.find(row=>row.owner===900001);
  assert(rows2.length===2 && updated && !sameBytes(updated.iv,rows1[0].iv) &&
    sameBytes(await store.read('shared-id'),payloadA));
  store.lock();
  passed.push('FRESH_IV_ON_REWRITE');
  return passed;
}
