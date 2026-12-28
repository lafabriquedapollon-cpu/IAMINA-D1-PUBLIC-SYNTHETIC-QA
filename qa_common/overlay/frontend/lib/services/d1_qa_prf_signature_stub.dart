// Non-web builds never verify the isolated QA receipt.
import 'dart:typed_data';
Future<bool> verifyQaPrfReceipt(Uint8List publicKey, Uint8List data, Uint8List signature) async => false;
