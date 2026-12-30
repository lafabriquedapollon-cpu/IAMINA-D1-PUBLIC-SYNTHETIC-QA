import 'package:amina/core/domain/glucose_quantity_evidence.dart';
import 'package:amina/features/journal/d1_journal_collection_v1.dart';
import 'package:amina/features/journal/journal_read_contract_v1.dart';
import 'package:amina/services/d1_journal_runtime_contract.dart';
import 'package:flutter_test/flutter_test.dart';

final now = DateTime.utc(2026, 12, 30, 12);
final evidence = GlucoseQuantityEvidence.userEntry(
  originalValue: 7.83,
  declaredUnit: GlucoseSourceUnit.mmolL,
);

D1JournalPartial partial(String uuid, DateTime at) => D1JournalPartial(
  D1ReadingOnlyV1(uuid: uuid, evidence: evidence, recordedAt: at),
);

D1JournalFull full(String uuid, DateTime created, DateTime? logged) =>
    D1JournalFull(JournalCompleteReadV1(
      metadata: JournalReadMetadataV1(
        clientUuid: uuid,
        createdAt: created,
        loggedAt: logged,
        source: 'manual',
        syncStatus: 'local',
      ),
      evidence: evidence,
      context: const JournalClinicalContextV1(
        insulinUnits: null,
        glycemicContext: null,
        mealType: null,
        mealDescription: 'fictional context',
        mealItemsJson: null,
        mealPortionsJson: null,
        fatigueLevel: null,
        isSick: false,
        isStressed: false,
        isTired: false,
        isActive: false,
        ramadanMode: false,
        sleepQuality: null,
      ),
    ));

List<D1JournalReadResult> rows(D1JournalCollectionV1 collection) =>
    (collection as D1JournalCollectionAvailableV1).rows;

void main() {
  test('unavailable and genuinely empty remain distinct', () {
    const unavailable = D1JournalCollectionUnavailableV1();
    expect(selectJournalRangeV1(unavailable,
        range: D1JournalRangeV1.last7Days, now: now), same(unavailable));
    expect(rows(D1JournalCollectionV1.fromRows([])), isEmpty);
    final futureOnly = D1JournalCollectionV1.fromRows([
      partial('future-only', now.add(const Duration(seconds: 1))),
    ]);
    expect(rows(selectJournalRangeV1(futureOnly,
        range: D1JournalRangeV1.last7Days, now: now)), isEmpty);
    expect(D1JournalCollectionV1.fromRows([const D1JournalMissing('x')]),
        isA<D1JournalCollectionUnavailableV1>());
    expect(D1JournalCollectionV1.fromRows([partial('x', now), partial('x', now)]),
        isA<D1JournalCollectionUnavailableV1>());
    expect(D1JournalCollectionV1.fromRows([partial('', now)]),
        isA<D1JournalCollectionUnavailableV1>());
  });

  test('inclusive 7/30/all ranges retain existing dates and identity', () {
    final first = partial('opaque-seven', now.subtract(const Duration(days: 7)));
    final older = full('opaque-thirty', now.subtract(const Duration(days: 31)),
        now.subtract(const Duration(days: 30)));
    final noLogged = full('opaque-created', now.subtract(const Duration(days: 2)), null);
    final future = partial('opaque-future', now.add(const Duration(seconds: 1)));
    final latest = partial('opaque-now', now);
    final original = D1JournalCollectionV1.fromRows([older, future, noLogged, first, latest]);
    final week = rows(selectJournalRangeV1(original,
        range: D1JournalRangeV1.last7Days, now: now));
    expect(week, [latest, noLogged, first]);
    final month = rows(selectJournalRangeV1(original,
        range: D1JournalRangeV1.last30Days, now: now));
    expect(month, [latest, noLogged, first, older]);
    expect(rows(selectJournalRangeV1(original,
        range: D1JournalRangeV1.allHistory, now: now)),
        [future, latest, noLogged, first, older]);
  });

  test('partial remains partial, complete metadata and evidence unchanged', () {
    final p = partial('opaque-p', now);
    final f = full('opaque-f', now, null);
    final collection = D1JournalCollectionV1.fromRows([p, f]);
    final selected = rows(selectJournalRangeV1(collection,
        range: D1JournalRangeV1.allHistory, now: now));
    expect(selected, [f, p]);
    expect((selected.last as D1JournalPartial).reading, same(p.reading));
    expect((selected.first as D1JournalFull).entry, same(f.entry));
    expect(f.entry.evidence, same(evidence));
    expect(f.entry.metadata.loggedAt, isNull);
    expect(() => selected.clear(), throwsUnsupportedError);
  });
}
