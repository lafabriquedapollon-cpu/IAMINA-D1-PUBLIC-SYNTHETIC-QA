from pathlib import Path
import hashlib, subprocess, shutil
ROOT=Path.cwd()
qa=ROOT/"qa"
evidence=ROOT/"work/config"
product=evidence/"IAMINA_MVP"
def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args]).decode().strip()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def blob(p):return git(p.parent,"hash-object",str(p))
assert git(evidence,"rev-parse","HEAD")=="c87d19cfcfe3ca345aa2abe92185372dc59ec60c"
assert git(product,"rev-parse","HEAD")=="0ad08ba07a241a732825e77f8c22bc77563a3a62"
for path, expected in [
("frontend/lib/data/drift/database.dart","30b88db9b9834d0145a67f973c328a97110b683c"),
("frontend/lib/services/auth_service.dart","26fb2094c7ea03762d6297e33681d15f70b80103"),
("frontend/lib/services/patient_vault_session_controller.dart","ec88e5e7b56a2d73910f058f909b1cc17b212222"),
("frontend/pubspec.lock","4fab84f1bdaa55e522131392889056a9e52e4f54")]:
    assert blob(product/path)==expected
for root,name in [(product,"database.patch"),(evidence,"harness.patch")]:
    git(root,"apply","--check",str(qa/"patches"/name))
    git(root,"apply",str(qa/"patches"/name))
assert sha(product/"frontend/lib/data/drift/database.dart")=="3c0c0b890883771c7683cd4636da1491612986680231c51b18ca0cad89959a9c"
shell=evidence/"evidence/d1-auth-lifecycle/flutter_app"
h=shell/"lib/d1_worker_harness/drift_encryption_worker_web.dart"
assert sha(h)=="81aa0c45e549d9cc6fb17d8a456d5eb37a31c188a9c0caed53f3977be0fafa5f"
src=h.read_text()
before="Future<void> main() async {\n  const qaMode"
after="Future<void> main() async {\n  web.document.documentElement?.setAttribute('data-d1-dart-entry', 'DART_ENTRY');\n  const qaMode"
assert src.count(before)==1
src=src.replace(before,after)
before="  _probeVaultDeks = <String, String>{}.jsify() as JSObject;\n  web.document.documentElement?.setAttribute('data-d1-qa-stage', 'BOOT');"
after="  web.document.documentElement?.setAttribute('data-d1-qa-guard', 'QA_GUARD_OK');\n  _probeVaultDeks = <String, String>{}.jsify() as JSObject;\n  web.document.documentElement?.setAttribute('data-d1-js-witness', 'JS_WITNESS_OK');\n  web.document.documentElement?.setAttribute('data-d1-qa-stage', 'BOOT');"
assert src.count(before)==1
h.write_text(src.replace(before,after))
# Compose the synthetic harness inside the exact public product frontend.
# The production main.dart and index.html remain byte-identical.
import re
front=product/"frontend"
assert blob(front/"lib/main.dart")=="0155394220cd4fb0a39d732cdce8bda121595a5f"
assert blob(front/"lib/services/d1_cutover_policy.dart")=="c334f6a3dd0f508835feab5ff11812b3bfe1ac15"
assert blob(front/"web/index.html")=="5659579f263d722a60a8a97fdb53e39ac06b2844"
assert blob(front/"web/flutter_bootstrap.js")=="4029ee06990697f893b6cf52f6367e753a3b5178"
assert blob(front/"pubspec.yaml")=="f434cfa736b48106ac6b23c7a9bcca1847c27a53"
assert blob(front/"pubspec.lock")=="4fab84f1bdaa55e522131392889056a9e52e4f54"
assert blob(shell/"pubspec.lock")=="f33ca73d959cd2ccfe2e3d814241c3fa227b30c2"
assert blob(shell.parent/"pubspec.lock")=="c5342a8942c87e5bb6c82392510988b7d5927fe6"
assert sha(shell.parent/"web/sqlite3mc.wasm")=="5a1cfe40252d05bbd174e66351d3c282f69784c6fd0c2d099bf7135c6e91b4ec"
def package_block(lock,name):
    match=re.search(r"^  "+re.escape(name)+r":\n(?:^    .*\n)+",lock,re.M)
    assert match
    return match.group(0)
old=(front/"pubspec.lock").read_text()
locked=(shell/"pubspec.lock").read_text()
crypto=package_block(locked,"cryptography")
assert 'sha256: "3eda3029d34ec9095a27a198ac9785630fe525c0eb6a49f3d575272f8e792ef0"' in crypto and 'version: "2.9.0"' in crypto
assert not re.search(r"^  cryptography:",old,re.M)
for dep in ["collection","crypto","ffi","meta","typed_data"]:
    # Dependency declaration varies for crypto, but source/hash/version must be identical.
    strip=lambda s: re.sub(r"^    dependency: .*\n","",s,flags=re.M)
    assert strip(package_block(old,dep))==strip(package_block(locked,dep))
anchor=package_block(old,"crypto")
assert old.count(anchor)==1
(front/"pubspec.lock").write_text(old.replace(anchor,anchor+crypto))
manifest=(front/"pubspec.yaml").read_text()
anchor="  crypto: 3.0.7\n"
assert manifest.count(anchor)==1
(front/"pubspec.yaml").write_text(manifest.replace(anchor,anchor+"  cryptography: 2.9.0\n"))
target=front/"lib/d1_factory_qa_harness"
assert not target.exists()
target.mkdir()
shutil.copyfile(h,target/h.name)
for name,expected in [("vault_key_envelope.dart","800c4bc3e0a8912179a04ccde188fb999f822603"),("web_port_channel.dart","dbfbce187423cdaddffc82af2dc9956e467d24d8")]:
    file=h.parent/name
    assert blob(file)==expected and not file.is_symlink()
    shutil.copyfile(file,target/name)
entry=front/"lib/d1_factory_qa_entry.dart"
assert not entry.exists()
shutil.copyfile(qa/"product_entry.dart",entry)
shutil.copyfile(qa/"bootstrap.js",front/"web/flutter_bootstrap.js")
assert blob(front/"lib/main.dart")=="0155394220cd4fb0a39d732cdce8bda121595a5f"
assert blob(front/"web/index.html")=="5659579f263d722a60a8a97fdb53e39ac06b2844"
print("D1_PRODUCT_SOURCE_COMPOSITION_PASS",flush=True)
