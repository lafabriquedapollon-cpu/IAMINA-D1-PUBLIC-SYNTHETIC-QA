// Product-shaped D1 vault setup coordinator. This does not confer admission.
// The official provisioning service must independently authenticate the native
// account, verify consent and proof, and persist its own durable vault state.
import 'd1_runtime_admission.dart';
import 'auth_service.dart';
import 'app_lock_service.dart';

enum D1VaultSetupStatus { pending, unavailable, refused, admissionCheckRequired, cancelled }
enum D1ProvisioningStatus { unavailable, refused, completed }

abstract interface class D1ProductProvisioningPort {
  // The expected identity is a consistency binding, not authorization.
  // The real implementation must derive identity from its authenticated
  // authority and compare the binding independently. No raw keys or tokens
  // are accepted from UI or returned through this port.
  Future<D1ProvisioningStatus> provision(
      {required D1RuntimeIdentity expectedIdentity});
}

/// UI orchestration only. admissionCheckRequired is not proof of owner binding,
/// a lease, or permission to read data.
/// The existing D1RuntimeAdmission still performs its own full admission.
final class D1ProductVaultSetup {
  final AuthService _auth;
  final AppLockService _lock;
  final D1ProductProvisioningPort? _port;
  bool _busy = false;
  int _attempt = 0;

  D1ProductVaultSetup(this._auth, this._lock,
      {D1ProductProvisioningPort? port}) : _port = port;

  D1RuntimeIdentity? _current() {
    final owner = _auth.boundNativeAccountId;
    final generation = _auth.verifiedNativeAdmissionGeneration;
    if (owner == null || generation == null) return null;
    return (owner: owner, epoch: AuthService.authEpoch, generation: generation);
  }

  void cancel() { _attempt++; }

  Future<D1VaultSetupStatus> provision() async {
    if (_busy) return D1VaultSetupStatus.pending;
    final identity = _current();
    if (identity == null) return D1VaultSetupStatus.refused;
    final port = _port;
    if (!_lock.isD1PrfMode) return D1VaultSetupStatus.refused;
    if (port == null) return D1VaultSetupStatus.unavailable;
    final number = ++_attempt;
    bool current() => number == _attempt && _current() == identity;
    _busy = true;
    try {
      final outcome = await port.provision(expectedIdentity: identity);
      if (!current()) return D1VaultSetupStatus.cancelled;
      if (outcome == D1ProvisioningStatus.unavailable) {
        return D1VaultSetupStatus.unavailable;
      }
      if (outcome != D1ProvisioningStatus.completed) {
        return D1VaultSetupStatus.refused;
      }
      // Do not trust a status response alone. Re-read the actual dedicated
      // AppLock state. This does not invoke configure() or open any vault.
      await _lock.initialize();
      if (!current()) return D1VaultSetupStatus.cancelled;
      if (!_lock.isD1PrfMode || !_lock.isInitialized || !_lock.isConfigured || !_lock.isRequired ||
          _lock.recoveryRequired || _lock.isExplicitlySkipped ||
          _lock.isUnlocked) {
        return D1VaultSetupStatus.refused;
      }
      return D1VaultSetupStatus.admissionCheckRequired;
    } catch (_) {
      return current() ? D1VaultSetupStatus.refused : D1VaultSetupStatus.cancelled;
    } finally {
      _busy = false;
    }
  }
}
