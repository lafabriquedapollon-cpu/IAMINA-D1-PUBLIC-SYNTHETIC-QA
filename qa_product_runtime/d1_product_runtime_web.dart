// Candidate composition of the actual web PRF runtime. No provisioning,
// authority, alternate grant, legacy database or generic transport is exposed.
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import '../core/domain/glucose_display_projection.dart';
import '../core/domain/glucose_quantity_evidence.dart';
import 'app_lock_service.dart';
import 'auth_service.dart';
import 'd1_prf_possession_web.dart';
import 'd1_prf_runtime_backend_web.dart';
import 'd1_runtime_admission.dart';

/// Ordinary user controls for a runtime that has already been legitimately
/// provisioned. This does not interpret setup status as admission.
final class D1ProductWebRuntime {
  final AuthService _auth;
  final AppLockService _lock;
  final D1RuntimeAdmission _admission;
  D1RuntimeSession? _session;
  D1RuntimeSession? _failedRetirement;
  Future<void>? _opening;
  Future<void>? _locking;
  bool _disposed = false;
  bool _closing = false;
  int _intent = 0;

  factory D1ProductWebRuntime(AuthService auth,
      {required FlutterSecureStorage storage}) {
    const acquirer = D1WebPrfAcquirer();
    final lock = AppLockService(storage:storage,
        authService:auth, d1PrfAcquirer:acquirer);
    final admission = D1RuntimeAdmission(auth,lock,
        const D1WebPrfRuntimeBackend(acquirer),prf:acquirer);
    return D1ProductWebRuntime._(auth,lock,admission);
  }

  D1ProductWebRuntime._(this._auth,this._lock,this._admission);

  D1RuntimeIdentity? _identity() {
    final owner=_auth.boundNativeAccountId;
    final generation=_auth.verifiedNativeAdmissionGeneration;
    if (owner==null || generation==null) return null;
    return (owner:owner,epoch:AuthService.authEpoch,generation:generation);
  }

  // Presentation only. Actual reads enforce the durable lease again.
  bool get isOpen => !_disposed && !_closing && _session?.isActive == true;

  Future<void> open() {
    final identity=_identity();
    if (_disposed || _closing || identity==null || _opening!=null || _locking!=null ||
        _session!=null || _failedRetirement!=null) {
      return Future.error(const D1RuntimeAdmissionException());
    }
    final intent=++_intent;
    final op=_open(identity,intent);
    _opening=op;
    return op.whenComplete(() {
      if (identical(_opening,op)) _opening=null;
    });
  }

  Future<void> _open(D1RuntimeIdentity identity,int intent) async {
    D1RuntimeSession? candidate;
    bool current() => !_disposed && !_closing && _intent==intent && _identity()==identity;
    try {
      await _lock.initialize(); // reads dedicated PRF credential only
      if (!current() || !_lock.isD1PrfMode || !_lock.isConfigured ||
          !_lock.isRequired || _lock.recoveryRequired ||
          _lock.isExplicitlySkipped || _lock.isUnlocked) {
        throw const D1RuntimeAdmissionException();
      }
      candidate=await _admission.admit();
      if (!current() || !candidate.isActive) {
        throw const D1RuntimeAdmissionException();
      }
      await candidate.confirmDisplayAuthority();
      if (!current() || !candidate.isActive) {
        throw const D1RuntimeAdmissionException();
      }
      _session=candidate;
    } catch (_) {
      if (candidate!=null) await _retire(candidate);
      throw const D1RuntimeAdmissionException();
    }
  }

  Future<void> _retire(D1RuntimeSession session) async {
    try {
      await session.retire();
      if (identical(_failedRetirement,session)) _failedRetirement=null;
    } catch (_) {
      _failedRetirement=session;
      throw const D1RuntimeAdmissionException();
    }
  }

  Future<GlucoseDisplayProjection?> readDisplay(
      String uuid, GlucoseSourceUnit unit) async {
    final session=_session;
    final intent=_intent;
    if (_disposed || _closing || session==null || !session.isActive) {
      throw const D1RuntimeAdmissionException();
    }
    try {
      final display=await session.readDisplay(uuid,unit);
      if (_disposed || _closing || intent!=_intent || !identical(_session,session) ||
          !session.isActive) throw const D1RuntimeAdmissionException();
      return display;
    } catch (_) {
      await lock();
      throw const D1RuntimeAdmissionException();
    }
  }

  Future<void> lock() {
    if (_disposed) return Future.value();
    final ongoing=_locking;
    if (ongoing!=null) return ongoing;
    _intent++;
    _lock.lock(); // synchronously invalidates admission/PRF work
    final op=_retireCurrent();
    _locking=op;
    return op.whenComplete(() {
      if (identical(_locking,op)) _locking=null;
    });
  }

  Future<void> _retireCurrent() async {
    final session=_session;
    _session=null;
    if (session!=null) await _retire(session);
    final opening=_opening;
    if (opening!=null) {
      try { await opening; } catch (_) {
        // The opening path records any failed durable retirement itself.
      }
    }
    final failed=_failedRetirement;
    if (failed!=null) await _retire(failed);
  }

  /// Reopening is a fresh admission via open(); no reset and no auto-provision.
  Future<void> close() async {
    if (_disposed) return;
    _closing=true;
    await lock();
    if (!_disposed) {
      _disposed=true;
      _lock.dispose();
    }
  }
}
