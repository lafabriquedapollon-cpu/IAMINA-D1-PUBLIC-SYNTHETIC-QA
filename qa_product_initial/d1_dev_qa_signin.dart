// Dev-only ordinary native sign-in. Not a vault/admission or production path.
// Enabled only by the isolated QA build and exact disposable runner origin.
// The normal D2 UI continues to block the pending protected route.
import 'dart:js_interop';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'auth_service.dart';
import 'd1_cutover_policy.dart';
import 'firebase_migration_policy.dart';
import 'd1_product_runtime_web.dart';


const _devQa = bool.fromEnvironment('IAMINA_D1_DEV_QA_SIGN_IN', defaultValue: false);
const _origin = 'https://iamina-web.example.invalid';
const _fixtures = <String,int>{
  'd1-common-a@example.invalid': 900001,
  'd1-common-b@example.invalid': 900002,
};

bool get d1DevQaSignInEligible => _devQa && kD1CutoverCandidate &&
    !kD1SyntheticEntryCandidate && !kFirebaseMigrationEnabled &&
    kRemoteAccountSignInEnabled && Uri.base.origin == _origin &&
    kAuthBaseUrl == _origin;

// Never persist a bearer outside the normal vault-admission path.
class _DevQaMemoryStorage implements FlutterSecureStorage {
  final Map<String,String> values = {};
  Future<String?> _read(String key) async => values[key];
  Future<void> _write(String key, String? value) async {
    if (value == null) { values.remove(key); } else { values[key]=value; }
  }
  Future<void> _delete(String key) async { values.remove(key); }
  @override
  dynamic noSuchMethod(Invocation invocation) {
    final key=invocation.namedArguments[#key];
    if (key is String) {
      if (invocation.memberName==#read) return _read(key);
      if (invocation.memberName==#write) {
        return _write(key,invocation.namedArguments[#value] as String?);
      }
      if (invocation.memberName==#delete) return _delete(key);
    }
    return super.noSuchMethod(invocation);
  }
}

@JS('iaminaD1PrfBridge.prepareOrLoad')
external JSPromise<JSString> _prepare(JSNumber owner, JSNumber epoch,
    JSNumber generation, JSString bearer, JSString password, JSFunction current);
@JS('iaminaD1PrfBridge.readLocalProof')
external JSPromise<JSBoolean> _readLocalProof();
@JS('iaminaD1PrfBridge.close')
external JSPromise<JSBoolean> _closeLocal();

class _ActiveDevSession {
  final AuthService auth;
  final _DevQaMemoryStorage storage;
  final D1ProductWebRuntime runtime;
  final int owner;
  _ActiveDevSession(this.auth,this.storage,this.runtime,this.owner);
}
_ActiveDevSession? _active;
bool _busy=false;

Future<bool> d1DevQaAuthenticate(String email,String password,bool register) async {
  final normalized=email.trim().toLowerCase();
  final expected=_fixtures[normalized];
  if (!d1DevQaSignInEligible || register || expected==null || _busy || _active!=null) return false;
  _busy=true;
  final storage=_DevQaMemoryStorage();
  final auth=AuthService(storage:storage);
  D1ProductWebRuntime? runtime;
  var keep=false;
  try {
    await auth.initialize();
    await auth.signInWithEmail(normalized,password);
    final generation=auth.verifiedNativeAdmissionGeneration;
    final epoch=AuthService.authEpoch;
    final bearer=await auth.getIdToken();
    bool current()=>auth.boundNativeAccountId==expected &&
      auth.verifiedNativeAdmissionGeneration==generation && generation!=null &&
      AuthService.authEpoch==epoch && auth.isRemoteCredentialVerified;
    if (!current() || bearer==null || generation==null) return false;
    print('D1_TRACE_AUTH_OK');
    final publicCredential=(await _prepare(expected.toJS,epoch.toJS,generation.toJS,
      bearer.toJS,password.toJS,(() => current().toJS).toJS).toDart).toDart;
    if (!current() || publicCredential.isEmpty) return false;
    // The bridge read this owner's public metadata, not a global credential
    // or a key, from the same durable local store. The ordinary AppLock
    // reads it via its existing dedicated read-only D1 slot.
    storage.values['iamina_d1_prf_credential_candidate_v1']=publicCredential;
    runtime=D1ProductWebRuntime(auth,storage:storage);
    await runtime.open();
    print('D1_TRACE_RUNTIME_OPEN');
    if (!current() || !runtime.isOpen || !(await _readLocalProof().toDart).toDart) return false;
    print('D1_TRACE_RUNTIME_READ');
    _active=_ActiveDevSession(auth,storage,runtime,expected);
    keep=true;
    print(expected==900001 ? 'D1_DEV_PRODUCT_A_LOCAL_READ_PASS' : 'D1_DEV_PRODUCT_B_LOCAL_READ_PASS');
    return true;
  } catch (_) {
    print('D1_TRACE_DART_REFUSED');
    return false;
  } finally {
    _busy=false;
    if (!keep) {
      try { await runtime?.close(); } catch (_) {}
      try { await _closeLocal().toDart; } catch (_) {}
      try { await auth.signOut(); } catch (_) {}
      storage.values.clear();auth.dispose();
    }
  }
}

Future<bool> d1DevQaLockAndSignOut() async {
  final active=_active;
  if (active==null || _busy) return false;
  _busy=true;
  try {
    await active.runtime.close();
    if (active.runtime.isOpen || !(await _closeLocal().toDart).toDart) return false;
    var refused=false;
    try { await _readLocalProof().toDart; } catch (_) {refused=true;}
    if (!refused) return false;
    await active.auth.signOut();
    if (active.auth.boundNativeAccountId!=null ||
        active.auth.verifiedNativeAdmissionGeneration!=null) return false;
    active.storage.values.clear();active.auth.dispose();_active=null;
    print(active.owner==900001?'D1_DEV_PRODUCT_A_LOCK_PASS':'D1_DEV_PRODUCT_B_LOCK_PASS');
    return true;
  } catch (_) {return false;}
  finally {_busy=false;}
}
