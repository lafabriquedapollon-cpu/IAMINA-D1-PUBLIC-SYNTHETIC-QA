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
main=shell/"lib/main.dart"
assert blob(main)=="f4f5e10bdcc544d4cbfe75a3d880ff2173927903"
main.write_text("import 'package:web/web.dart' as web;\nimport 'd1_worker_harness/drift_encryption_worker_web.dart' as harness;\nFuture<void> main() { web.document.documentElement?.setAttribute('data-d1-wrapper-entry','WRAPPER_ENTRY'); return harness.main(); }\n")
bootstrap=shell/"web/flutter_bootstrap.js"
assert not bootstrap.exists()
shutil.copyfile(qa/"bootstrap.js",bootstrap)
assert blob(shell/"pubspec.lock")=="f33ca73d959cd2ccfe2e3d814241c3fa227b30c2"
assert blob(shell.parent/"pubspec.lock")=="c5342a8942c87e5bb6c82392510988b7d5927fe6"
assert sha(shell.parent/"web/sqlite3mc.wasm")=="5a1cfe40252d05bbd174e66351d3c282f69784c6fd0c2d099bf7135c6e91b4ec"
# Copy the exact public product Roboto font into the temporary QA shell.
# No network exception is introduced; the font is a local Flutter asset.
font=product/"frontend/assets/fonts/Roboto.ttf"
assert font.is_file() and not font.is_symlink()
assert blob(font)=="5522a368d9072fd88c299916e61fcff369949061"
pubspec=shell/"pubspec.yaml"
assert blob(pubspec)=="5a2d950c2130ef86fa14116a15bb7832d83979d0"
target=shell/"assets/fonts/Roboto.ttf"
assert not target.exists()
target.parent.mkdir(parents=True,exist_ok=True)
shutil.copyfile(font,target)
assert blob(target)==blob(font)
src=pubspec.read_text()
before="flutter:\n  uses-material-design: false\n"
after=before+"  fonts:\n    - family: Roboto\n      fonts:\n        - asset: assets/fonts/Roboto.ttf\n"
assert src.count(before)==1
pubspec.write_text(src.replace(before,after))
assert blob(shell/"pubspec.lock")=="f33ca73d959cd2ccfe2e3d814241c3fa227b30c2"
print("D1_LOCAL_FONT_SOURCE_PASS",blob(font),flush=True)
print("SOURCE_CHECKS_PASS_D1_ONLY")
