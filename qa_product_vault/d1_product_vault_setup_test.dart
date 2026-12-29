import 'dart:async';
import 'package:flutter_test/flutter_test.dart';
import 'package:amina/services/auth_service.dart';
import 'package:amina/services/app_lock_service.dart';
import 'package:amina/services/d1_runtime_admission.dart';
import 'package:amina/services/d1_product_vault_setup.dart';

// Only UI control-flow doubles; no grant, lease or credential exists here.
class _Identity implements AuthService {
  @override dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
  int? owner = 900001;
  int? generation = 1;
  @override int? get boundNativeAccountId => owner;
  @override int? get verifiedNativeAdmissionGeneration => generation;
}
class _Locked implements AppLockService {
  @override dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
  bool mode = true;
  bool configured = false;
  int initializationCount = 0;
  @override bool get isD1PrfMode => mode;
  @override bool get isInitialized => true;
  @override bool get isConfigured => configured;
  @override bool get isRequired => true;
  @override bool get recoveryRequired => false;
  @override bool get isExplicitlySkipped => false;
  @override bool get isUnlocked => false;
  @override Future<void> initialize() async { initializationCount++; }
}
class _Port implements D1ProductProvisioningPort {
  final response = Completer<D1ProvisioningStatus>();
  int calls = 0;
  @override Future<D1ProvisioningStatus> provision(
      {required D1RuntimeIdentity expectedIdentity}) {
    calls++;
    return response.future;
  }
}
void main() {
  test('no native identity, no issuance', () async {
    final identity = _Identity()..owner = null;
    final port = _Port();
    expect(await D1ProductVaultSetup(identity, _Locked(), port:port).provision(),
        D1VaultSetupStatus.refused);
    expect(port.calls, 0);
  });
  test('no official port, no issuance', () async {
    final lock = _Locked();
    expect(await D1ProductVaultSetup(_Identity(),lock).provision(),
        D1VaultSetupStatus.unavailable);
    expect(lock.initializationCount, 0);
  });
  test('legacy mode is not eligible', () async {
    final lock = _Locked()..mode = false;
    final port = _Port();
    expect(await D1ProductVaultSetup(_Identity(),lock,port:port).provision(),
        D1VaultSetupStatus.refused);
    expect(port.calls,0);
  });
  test('completed status without durable state is refused', () async {
    final lock = _Locked();
    final port = _Port();
    final pending = D1ProductVaultSetup(_Identity(),lock,port:port).provision();
    port.response.complete(D1ProvisioningStatus.completed);
    expect(await pending,D1VaultSetupStatus.refused);
    expect(lock.initializationCount,1);
  });
  // This is only a presentation transition. It is not a real vault proof,
  // and no fixture creates a D1RuntimeSession or opens data.
  test('configured state still requires independent admission', () async {
    final lock = _Locked()..configured = true;
    final port = _Port();
    final pending = D1ProductVaultSetup(_Identity(),lock,port:port).provision();
    port.response.complete(D1ProvisioningStatus.completed);
    expect(await pending,D1VaultSetupStatus.admissionCheckRequired);
    expect(lock.initializationCount,1);
  });
  test('identity changes while pending; no local initialization', () async {
    final identity = _Identity();
    final lock = _Locked();
    final port = _Port();
    final pending = D1ProductVaultSetup(identity,lock,port:port).provision();
    identity.owner=900002;
    port.response.complete(D1ProvisioningStatus.completed);
    expect(await pending,D1VaultSetupStatus.cancelled);
    expect(lock.initializationCount,0);
  });
  test('explicit cancel prevents UI readiness; no second request', () async {
    final lock = _Locked();
    final port = _Port();
    final setup = D1ProductVaultSetup(_Identity(),lock,port:port);
    final pending = setup.provision();
    expect(await setup.provision(),D1VaultSetupStatus.pending);
    setup.cancel();
    port.response.complete(D1ProvisioningStatus.completed);
    expect(await pending,D1VaultSetupStatus.cancelled);
    expect(port.calls,1);
    expect(lock.initializationCount,0);
  });
}
