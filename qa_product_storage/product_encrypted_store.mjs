// Product encrypted record storage unit, isolated candidate.
// This is NOT an identity, provisioning, admission, PRF or recovery authority.
// Only the trusted application composition may supply an independently
// verified current identity and a non-extractable key from its official provider.
// No generic key creation/export, auth grant, legacy database or network path.
const DB_NAME = 'iamina-product-encrypted-record-store-candidate-v1';
const STORE = 'encrypted_records';
const VERSION = 1;
const MAX_BYTES = 64 * 1024;
const encoder = new TextEncoder();

function denied() { return new Error('D1_PRODUCT_STORAGE_REFUSED'); }
function require(ok) { if (!ok) throw denied(); }
function validRecordId(value) {
  return typeof value === 'string' && /^[a-z0-9][a-z0-9-]{0,63}$/.test(value);
}
function validOwner(owner) {
  return Number.isSafeInteger(owner) && owner > 0;
}
function validKey(key) {
  return key instanceof CryptoKey && key.type === 'secret' &&
    key.extractable === false && key.algorithm.name === 'AES-GCM' &&
    key.algorithm.length === 256 &&
    key.usages.length === 2 && key.usages.includes('encrypt') &&
    key.usages.includes('decrypt');
}
function rowId(owner, recordId) { return String(owner) + ':' + recordId; }
function additionalData(owner, recordId) {
  return encoder.encode(JSON.stringify(['IAMINA-PRODUCT-RECORD-V1', owner, recordId]));
}
function openDb() {
  return new Promise((resolve, reject) => {
    let settled = false;
    const request = indexedDB.open(DB_NAME, VERSION);
    const refuse = () => { if (!settled) { settled=true; reject(denied()); } };
    request.onupgradeneeded = event => {
      if (settled || event.oldVersion !== 0 || request.result.objectStoreNames.length !== 0) {
        request.transaction.abort();
        return;
      }
      request.result.createObjectStore(STORE, {keyPath:'id'});
    };
    request.onerror = refuse;
    request.onblocked = refuse;
    request.onsuccess = () => {
      const db = request.result;
      if (settled || db.version !== VERSION || db.objectStoreNames.length !== 1 ||
          !db.objectStoreNames.contains(STORE)) {
        db.close(); refuse(); return;
      }
      settled=true;
      resolve(db);
    };
  });
}

/**
 * Internal storage-only port. The provided identity/key service is a trusted
 * composition dependency, not an authority that can be supplied by the UI.
 * It must provide a current owner/generation and independently enforce
 * admission, durable fencing and key recovery outside this storage unit.
 * The store never persists a CryptoKey and cannot issue or renew a session.
 */
export async function openProductEncryptedStore({sessionProvider}) {
  require(isSecureContext && globalThis.indexedDB && globalThis.crypto?.subtle);
  require(sessionProvider && typeof sessionProvider.acquireCurrent === 'function' &&
    typeof sessionProvider.isCurrent === 'function');
  let binding;
  try {
    binding = await sessionProvider.acquireCurrent();
    require(binding && validOwner(binding.owner) &&
      Number.isSafeInteger(binding.generation) && binding.generation >= 0 &&
      validKey(binding.key) && sessionProvider.isCurrent(binding) === true);
  } catch (_) { throw denied(); }
  const owner = binding.owner;
  const generation = binding.generation;
  let key = binding.key;
  let db = await openDb();
  let closed = false;
  const active = new Set();

  function lock() {
    if (closed) return;
    closed = true;
    key = null;
    binding = null;
    for (const tx of active) {
      try { tx.abort(); } catch (_) { /* transaction already finished */ }
    }
    active.clear();
    db.close();
  }

  function current() {
    let verified = false;
    try {
      verified = !closed && key !== null && binding !== null &&
        binding.owner === owner && binding.generation === generation &&
        binding.key === key && sessionProvider.isCurrent(binding) === true;
    } catch (_) { /* a provider failure revokes the local handle */ }
    if (!verified) { lock(); throw denied(); }
  }

  try {
    current();
    db.onversionchange = lock;
  } catch (_) {
    lock();
    throw denied();
  }

  function transaction(mode, work) {
    current();
    return new Promise((resolve, reject) => {
      let tx;
      let result;
      const fail = () => { active.delete(tx); reject(denied()); };
      try {
        tx = db.transaction(STORE, mode);
        active.add(tx);
        tx.onabort = fail;
        tx.onerror = fail;
        tx.oncomplete = () => {
          active.delete(tx);
          try { current(); resolve(result); } catch (_) { reject(denied()); }
        };
        const store = tx.objectStore(STORE);
        require(store.keyPath === 'id');
        const request = work(store);
        request.onsuccess = () => {
          try {
            current();
            result = request.result;
          } catch (_) {
            try { tx.abort(); } catch (_) {}
            fail();
          }
        };
        request.onerror = fail;
      } catch (_) {
        try { tx?.abort(); } catch (_) {}
        fail();
      }
    });
  }

  async function write(recordId, plaintext) {
    current();
    require(validRecordId(recordId) && plaintext instanceof Uint8Array &&
            plaintext.byteLength > 0 && plaintext.byteLength <= MAX_BYTES);
    const copy = new Uint8Array(plaintext);
    try {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt(
        {name:'AES-GCM', iv, additionalData:additionalData(owner,recordId),tagLength:128},
        key, copy);
      current();
      require(ciphertext.byteLength === copy.byteLength + 16);
      await transaction('readwrite', store => store.put({
        id:rowId(owner,recordId), version:VERSION, owner, recordId, iv, ciphertext,
      }));
      current();
    } catch (_) {
      throw denied();
    } finally {
      copy.fill(0);
    }
  }

  async function read(recordId) {
    current();
    require(validRecordId(recordId));
    try {
      const row = await transaction('readonly', store => store.get(rowId(owner,recordId)));
      current();
      if (row === undefined) return null;
      require(row && row.id === rowId(owner,recordId) && row.owner === owner &&
        row.recordId === recordId && row.version === VERSION &&
        row.iv instanceof Uint8Array && row.iv.byteLength === 12 &&
        row.ciphertext instanceof ArrayBuffer && row.ciphertext.byteLength > 16 &&
        row.ciphertext.byteLength <= MAX_BYTES + 16);
      const plaintext = new Uint8Array(await crypto.subtle.decrypt(
        {name:'AES-GCM',iv:row.iv,additionalData:additionalData(owner,recordId),tagLength:128},
        key,row.ciphertext));
      try { current(); return plaintext; }
      catch (_) { plaintext.fill(0); throw denied(); }
    } catch (_) {
      lock();
      throw denied();
    }
  }
  return Object.freeze({write,read,lock});
}
