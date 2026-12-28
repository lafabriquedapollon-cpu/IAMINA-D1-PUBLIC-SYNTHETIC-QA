// Isolated QA candidate; browser WebCrypto, no custom global verifier.
import 'dart:js_interop';
import 'dart:typed_data';
@JS('crypto.subtle.importKey')
external JSPromise<JSAny> _importKey(JSString format, JSUint8Array bytes,
    JSObject algorithm, JSBoolean extractable, JSArray<JSString> usages);
@JS('crypto.subtle.verify')
external JSPromise<JSBoolean> _verify(JSObject algorithm, JSAny key,
    JSUint8Array signature, JSUint8Array bytes);
Future<bool> verifyQaPrfReceipt(Uint8List publicKey, Uint8List data, Uint8List signature) async {
  try {
    if (signature.length != 64 || publicKey.isEmpty || data.isEmpty) return false;
    final algorithm = <String, Object>{'name': 'ECDSA', 'namedCurve': 'P-256'}.jsify() as JSObject;
    final key = await _importKey('spki'.toJS, publicKey.toJS, algorithm,
        false.toJS, <JSString>['verify'.toJS].toJS).toDart;
    final parameters = <String, Object>{'name': 'ECDSA', 'hash': 'SHA-256'}.jsify() as JSObject;
    return (await _verify(parameters, key, signature.toJS, data.toJS).toDart).toDart;
  } catch (_) { return false; }
}
