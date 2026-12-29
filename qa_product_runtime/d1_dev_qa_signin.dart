// Dev-only ordinary native sign-in. Not a vault/admission or production path.
// Enabled only by the isolated QA build and exact disposable runner origin.
// The normal D2 UI continues to block the pending protected route.
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'auth_service.dart';
import 'd1_cutover_policy.dart';
import 'firebase_migration_policy.dart';
import 'd1_product_runtime_web.dart';
import 'd1_runtime_admission.dart';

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

Future<bool> d1DevQaAuthenticate(String email,String password,bool register) async {
  final normalized=email.trim().toLowerCase();
  final expected=_fixtures[normalized];
  if (!d1DevQaSignInEligible || register || expected==null) return false;
  final storage=_DevQaMemoryStorage();
  final auth=AuthService(storage:storage);
  var verified=false;
  var cleared=false;
  try {
    await auth.initialize();
    await auth.signInWithEmail(normalized,password);
    // Verify the genuine backend identity using the existing AuthService.
    // An affirmative result never opens the vault or creates a protected lease.
    verified=auth.boundNativeAccountId==expected &&
        auth.verifiedNativeAdmissionGeneration!=null;
    if (verified) {
      // The actual D1 runtime closes when no product provisioning exists.
      // This isolated callback cannot provision, admit, or read a vault.
      final runtime=D1ProductWebRuntime(auth,storage:storage);
      var refused=false;
      try {
        await runtime.open();
      } on D1RuntimeAdmissionException {
        refused=true;
      } finally {
        await runtime.close();
      }
      verified=refused && !runtime.isOpen &&
          auth.boundNativeAccountId==expected &&
          auth.verifiedNativeAdmissionGeneration!=null;
      if (verified) {
        print(expected==900001 ? 'D1_DEV_RUNTIME_A_UNPROVISIONED_REFUSED' :
            'D1_DEV_RUNTIME_B_UNPROVISIONED_REFUSED');
      }
    }
  } catch (_) {
    verified=false;
  } finally {
    try {
      await auth.signOut();
      cleared=auth.boundNativeAccountId==null &&
          auth.verifiedNativeAdmissionGeneration==null;
    } catch (_) {
      cleared=false;
    } finally {
      storage.values.clear();
      auth.dispose();
    }
  }
  if (verified && cleared) {
    print(expected==900001 ? 'D1_DEV_IDENTITY_A_PASS' : 'D1_DEV_IDENTITY_B_PASS');
    return true;
  }
  return false;
}
