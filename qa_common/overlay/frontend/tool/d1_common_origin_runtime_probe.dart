// QA-only probe of actual D1RuntimeAdmission acquisition and durable lease.
// No credential provisioning, grant, product host, or patient provider.
// The isolated harness must have established native login and the real
// signed vault terminal before invoking this probe.
import 'package:amina/core/domain/glucose_quantity_evidence.dart';
import 'package:amina/services/app_lock_service.dart';
import 'package:amina/services/auth_service.dart';
import 'package:amina/services/d1_cutover_policy.dart';
import 'package:amina/services/d1_prf_possession_web.dart';
import 'package:amina/services/d1_prf_runtime_backend_web.dart';
import 'package:amina/services/d1_runtime_admission.dart';
import 'package:amina/services/firebase_migration_policy.dart';

const _origin = 'https://iamina-web.example.invalid';
const _qa = bool.fromEnvironment('IAMINA_D1_COMMON_ORIGIN_QA', defaultValue: false);
const _uuid = 'ac123456-1234-4abc-8def-000000000001';

void _require(bool ok) {
  if (!ok) throw const D1RuntimeAdmissionException();
}

final class _ObservedBackend implements D1DurableRuntimeBackend {
  final D1WebPrfRuntimeBackend _actual;
  D1RuntimeIdentity? identity;
  _ObservedBackend(this._actual);

  @override
  Future<D1DurableRuntimeLease> acquire(D1RuntimeAcquisition acquisition) async {
    // No local identity construction, key export, or replacement lease.
    final lease = await _actual.acquire(acquisition);
    // Do not operate on a mismatched lease; the admission coordinator has
    // that same guard and must fail closed. This probe only observes.
    if (lease.identity == acquisition.identity &&
        lease.acquisitionId == acquisition.acquisitionId) {
      identity = acquisition.identity;
    }
    return lease;
  }
}

Future<({int owner, int epoch, int generation, bool exactRead, bool durableRetired})>
    qualifyCommonOriginRuntimeLease({
    required AuthService auth,
    required AppLockService lock,
    required int expectedSyntheticOwner,
  }) async {
  _require(_qa && kD1CutoverCandidate && !kFirebaseMigrationEnabled &&
      Uri.base.origin == _origin && kAuthBaseUrl == _origin &&
      (expectedSyntheticOwner == 900001 || expectedSyntheticOwner == 900002));
  _require(auth.boundNativeAccountId == expectedSyntheticOwner &&
      auth.verifiedNativeAdmissionGeneration != null &&
      lock.isConfigured && !lock.isUnlocked);
  const prf = D1WebPrfAcquirer();
  final observed = _ObservedBackend(const D1WebPrfRuntimeBackend(prf));
  final actual = D1RuntimeAdmission(auth, lock, observed, prf: prf);
  final session = await actual.admit();
  try {
    final identity = observed.identity;
    _require(identity != null && identity.owner == expectedSyntheticOwner &&
        identity.epoch == AuthService.authEpoch &&
        identity.generation == auth.verifiedNativeAdmissionGeneration &&
        session.isActive);
    final data = await session.readEvidence(_uuid);
    final expectedValue = expectedSyntheticOwner == 900001 ? 7.83 : 142.0;
    final expectedUnit = expectedSyntheticOwner == 900001
        ? GlucoseSourceUnit.mmolL : GlucoseSourceUnit.mgDl;
    _require(data != null &&
        data.originalRawValue == expectedValue &&
        data.originalUnit == expectedUnit &&
        data.provenance == GlucoseValueProvenance.userEntered);
    await session.retire();
    _require(!session.isActive && !session.durableRetirementFailed);
    var refused = false;
    try {
      await session.readEvidence(_uuid);
    } on D1RuntimeAdmissionException {
      refused = true;
    }
    _require(refused);
    final qualified = identity!;
    return (owner: qualified.owner, epoch: qualified.epoch,
            generation: qualified.generation, exactRead: true,
            durableRetired: true);
  } finally {
    await session.retire();
  }
}
