// Unmounted synthetic QA entry. Never build this as main.dart or deploy it.
import 'dart:convert';
import 'dart:js_interop';
import 'dart:typed_data';
import 'package:flutter/widgets.dart';
import 'package:amina/services/app_lock_authenticator.dart';
import 'package:amina/services/app_lock_service.dart';
import 'package:amina/services/auth_service.dart';
import 'package:amina/services/d1_cutover_policy.dart';
import 'package:amina/services/d1_prf_possession_web.dart';
import 'package:amina/services/firebase_migration_policy.dart';
import 'd1_common_origin_runtime_probe.dart';

const _origin = 'https://iamina-web.example.invalid';
const _qa = bool.fromEnvironment('IAMINA_D1_COMMON_ORIGIN_QA', defaultValue: false);

// Only the isolated same-origin test bootstrap implements this. The result
// is not trusted as a boolean: the AppLock port verifies the independently
// signed pre-admission receipt against the pinned host key and current session.
@JS('iaminaD1CommonQaProvision')
external JSPromise<JSString> _provision(JSString token, JSString password,
    JSNumber owner, JSNumber epoch, JSNumber generation);
@JS('iaminaD1CommonQaRun')
external set _run(JSFunction function);

bool _busy=false;
void _require(bool ok) {
  if (!ok) throw StateError('D1_COMMON_QA_REFUSED');
}
Uint8List _bytes(Object? value) {
  if (value is! String || value.isEmpty || value.length>12000) {
    throw StateError('D1_COMMON_QA_REFUSED');
  }
  return base64Url.decode(base64Url.normalize(value));
}
Future<JSString> _runOwner(JSString emailValue,JSString passwordValue,
    JSNumber ownerValue,JSBoolean freshValue) async {
  print('D1_PHASE_QA_DART_OWNER_BEGIN');
  _require(!_busy && _qa && kD1CutoverCandidate && !kFirebaseMigrationEnabled &&
      Uri.base.origin==_origin && kAuthBaseUrl==_origin);
  print('D1_PHASE_QA_DART_OWNER_PASS');
  _busy=true;
  print('D1_PHASE_QA_DART_CONSTRUCT_BEGIN');
  final auth=AuthService();
  const prf=D1WebPrfAcquirer();
  final lock=AppLockService(authService:auth,d1PrfAcquirer:prf);
  print('D1_PHASE_QA_DART_CONSTRUCT_PASS');
  var completed=false;
  try {
    print('D1_PHASE_QA_DART_INPUT_BEGIN');
    final owner=ownerValue.toDartInt, email=emailValue.toDart;
    _require((owner==900001||owner==900002)&&email.endsWith('@example.invalid'));
    print('D1_PHASE_QA_DART_INPUT_PASS');
    print('D1_PHASE_QA_DART_AUTH_INIT_BEGIN');
    await auth.initialize();
    print('D1_PHASE_QA_DART_AUTH_INIT_PASS');
    print('D1_PHASE_NATIVE_LOGIN_BEGIN');
    await auth.signInWithEmail(email,passwordValue.toDart);
    final generation=auth.verifiedNativeAdmissionGeneration;
    final epoch=AuthService.authEpoch;
    final token=await auth.getIdToken();
    _require(generation!=null && token!=null && token!.startsWith('iamina.') &&
        auth.boundNativeAccountId==owner);
    print('D1_PHASE_NATIVE_LOGIN_PASS');
    if(freshValue.toDart) {
      final raw=await _provision(token!.toJS,passwordValue.toDart.toJS,owner.toJS,
          epoch.toJS,generation!.toJS).toDart;
      final data=jsonDecode(raw.toDart);
      _require(data is Map && data.length==4 &&
          data['credential'] is String && data.containsKey('receipt') &&
          data.containsKey('signature')&&data.containsKey('publicKey'));
      if(data is! Map) throw StateError('D1_COMMON_QA_REFUSED');
      print('D1_PHASE_PORT_BEGIN');
      await lock.provisionPrfCredentialForIsolatedQa(
        credential:AppLockCredential.decode(data['credential'] as String),
        receipt:_bytes(data['receipt']),signature:_bytes(data['signature']),
        publicKeyDer:_bytes(data['publicKey']));
      print('D1_PHASE_PORT_PASS');
    }
    await lock.initialize();
    print('D1_PHASE_RUNTIME_BEGIN');
    final proof=await qualifyCommonOriginRuntimeLease(auth:auth,lock:lock,
        expectedSyntheticOwner:owner);
    _require(proof.exactRead&&proof.durableRetired&&proof.owner==owner);
    print('D1_PHASE_RUNTIME_PASS');
    completed=true;
    return jsonEncode({'owner':proof.owner,'epoch':proof.epoch,'generation':proof.generation,
        'exactRead':proof.exactRead,'durableRetired':proof.durableRetired,
        'admissionAuthorized':false}).toJS;
  } finally {
    lock.lock();
    // The host still needs the same authenticated session to verify the
    // terminal server row before revoking the synthetic token. On failure
    // retire immediately; success only leaves the server session to host cleanup.
    try {if(!completed) await auth.signOut();} finally {lock.dispose();auth.dispose();_busy=false;}
  }
}

void main() {
  print('D1_PHASE_DART_ENTRY_BEGIN');
  print('D1_PHASE_DART_BINDING_BEGIN');
  WidgetsFlutterBinding.ensureInitialized();
  print('D1_PHASE_DART_BINDING_PASS');
  print('D1_PHASE_DART_GUARD_BEGIN');
  _require(_qa && kD1CutoverCandidate && !kFirebaseMigrationEnabled &&
      Uri.base.origin==_origin && kAuthBaseUrl==_origin);
  print('D1_PHASE_DART_GUARD_PASS');
  print('D1_PHASE_DART_EXPORT_BEGIN');
  _run=((JSString email,JSString password,JSNumber owner,JSBoolean fresh)=>
      _runOwner(email,password,owner,fresh).toJS).toJS;
  print('D1_PHASE_DART_EXPORT_PASS');
  print('D1_PHASE_DART_ENTRY_PASS');
  runApp(const Directionality(textDirection:TextDirection.ltr,
    child:Center(child:Text('IAMINA isolated synthetic QA runtime'))));
}
