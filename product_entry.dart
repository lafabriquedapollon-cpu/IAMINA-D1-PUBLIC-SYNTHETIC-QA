import 'package:flutter/widgets.dart';
import 'package:web/web.dart' as web;
import 'main.dart' as product;
import 'services/d1_cutover_policy.dart';
import 'services/firebase_migration_policy.dart';
import 'd1_factory_qa_harness/drift_encryption_worker_web.dart' as harness;
Future<void> main() async {
  const qaMode=bool.fromEnvironment('IAMINA_D1_FACTORY_QA');
  final uri=Uri.base;
  if (!qaMode ||
      !kD1CutoverCandidate || !kD1SyntheticEntryCandidate ||
      kFirebaseMigrationEnabled || uri.scheme != 'http' ||
      uri.host != '127.0.0.1' ||
      uri.path != '/flutter-build/index.html' ||
      uri.queryParameters['phase'] != 'factoryOnly') {
    throw StateError('D1 synthetic loopback entry only');
  }
  web.document.documentElement?.setAttribute('data-d1-wrapper-entry','WRAPPER_ENTRY');
  await product.main();
  await WidgetsBinding.instance.endOfFrame;
  web.document.documentElement?.setAttribute('data-d1-product-frame','PRODUCT_FRAME');
  await harness.main();
}
