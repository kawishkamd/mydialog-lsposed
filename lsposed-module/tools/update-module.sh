#!/usr/bin/env bash
#
# If you invoked this as `python3 tools/update-module.sh`, you did not read
# the first line - run it as `tools/update-module.sh` or `bash tools/update-module.sh`.
#
# update-module.sh - recover the module after a MyDialog update.
#
# Dialog's R8 renames every private member on each release, so the obfuscated
# class names in Module.java (a.bs0, a.Ja, a.Yj, the probe helpers) go stale and
# the hooks silently stop binding.  This script does the whole recovery loop:
#
#   1. pull the new APK off the device
#   2. rediscover the hook targets from the dex (tools/redisc.py)
#   3. if it is a pure rename, rewrite Module.java and rebuild + install
#   4. restart the app and confirm the module logged "all critical hooks bound"
#
# A structural change is NOT auto-applied; it stops and tells you what moved so
# you can work through the README section by hand.
#
# Usage:
#   tools/update-module.sh                 # full loop, auto-applies renames
#   tools/update-module.sh --dry-run       # analyse only, never edit/reinstall
#   tools/update-module.sh --apk My.apk    # analyse a local copy instead
#   tools/update-module.sh --no-install    # edit + build, do not touch device
#
# Environment (same as build.sh):
#   BUILD_TOOLS, ANDROID_JAR, XPOSED_API, KEYSTORE, JAVA, ECJ_JAR
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODDIR="$(dirname "$HERE")"
REPO="$(dirname "$MODDIR")"
MODULE_JAVA="$MODDIR/src/lk/mydialog/bypass/Module.java"
PKG="net.omobio.dialogsc"
MODPKG="lk.mydialog.bypass"
WORK="${TMPDIR:-/tmp}/mydialog-update"

DRY=0
INSTALL=1
APK=""
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY=1 ;;
        --no-install) INSTALL=0 ;;
        --apk) shift; APK="$1" ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

say()  { echo "== $*"; }
die()  { echo "!! $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# 0. environment
# ---------------------------------------------------------------------------
PY="${PYTHON:-python3}"
JAVA_BIN="${JAVA:-java}"

say "checking toolchain"
command -v adb >/dev/null || die "adb not on PATH"

"$PY" -c 'import androguard' 2>/dev/null \
    || die "androguard missing - create a venv and set PYTHON to it, e.g.
       python3 -m venv ~/.cache/mydialog/venv
       ~/.cache/mydialog/venv/bin/pip install androguard
       PYTHON=~/.cache/mydialog/venv/bin/python $0"

if [ "$DRY" -eq 0 ]; then
    # Only the build needs java; a --dry-run is pure analysis.
    if ! "$JAVA_BIN" -version >/dev/null 2>&1; then
        die "no usable java (tried '$JAVA_BIN') - needed to build/install.
     Set JAVA=/path/to/java or use --dry-run."
    fi
fi

REDISC=("$PY" "$HERE/redisc.py")

mkdir -p "$WORK"

# ---------------------------------------------------------------------------
# 1. pull the APK
# ---------------------------------------------------------------------------
VERSION_BEFORE="$(adb shell dumpsys package "$PKG" 2>/dev/null | sed -n 's/.*versionName=\(.*\)/\1/p' | head -1 | tr -d '\r')"
[ -n "$VERSION_BEFORE" ] || die "$PKG is not installed on the device"

if [ -z "$APK" ]; then
    say "pulling $PKG v$VERSION_BEFORE from the device"
    # The app is a split APK; only the base carries the dex.
    BASE="$(adb shell "pm path $PKG" | tr -d '\r' | sed -n 's/^package:\(.*\/base\.apk\)$/\1/p' | head -1)"
    [ -n "$BASE" ] || die "could not resolve base.apk path for $PKG"
    adb shell "su -c 'cp \"$BASE\" /sdcard/mydialog-update.apk && chmod 644 /sdcard/mydialog-update.apk'" \
        || die "copy failed (root needed to read /data/app)"
    adb pull /sdcard/mydialog-update.apk "$WORK/mydialog.apk" >/dev/null
    adb shell rm -f /sdcard/mydialog-update.apk
    APK="$WORK/mydialog.apk"
fi
[ -f "$APK" ] || die "no APK at $APK"

# ---------------------------------------------------------------------------
# 2. rediscover
# ---------------------------------------------------------------------------
say "rediscovering hook targets"
"${REDISC[@]}" --apk "$APK" --json "$WORK/report.json" >/dev/null

read -r RENAME_ONLY VERDICT TOAST TAMPER INTEG < <(
    "$PY" - "$WORK/report.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))["classified"]
print(int(c["rename_only"]), c["verdict_class"] or "-", c["toast_class"] or "-",
      c["tamper_runner"] or "-", c["integrity_requester"] or "-")
PY
) || true

# A python failure above leaves RENAME_ONLY empty; `[ "" -ne 1 ]` is true and
# would fall through to "structural" with no explanation. Detect it explicitly.
case "${RENAME_ONLY:-}" in
    0|1) ;;
    *)  die "could not read the classification from $WORK/report.json
     (redisc.py failed - rerun with --dry-run to see its traceback)" ;;
esac

VERSION_NEW="$("$PY" -c 'import json,sys;print(json.load(open(sys.argv[1]))["version_name"])' "$WORK/report.json")"
echo "   app version     ${VERSION_NEW:-unknown}"
echo "   tamper runner   $TAMPER"
echo "   verdict         $VERDICT"
echo "   toast runner    $TOAST"
echo "   integrity       $INTEG"

if [ "$RENAME_ONLY" -ne 1 ]; then
    say "STRUCTURAL CHANGE - not auto-applying"
    "$PY" - "$WORK/report.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))["classified"]
for p in c["problems"]:
    print("   - " + p)
PY
    echo
    echo "   The gates moved. Work through README 'The two gates' by hand,"
    echo "   then update the C_* constants in:"
    echo "     $MODULE_JAVA"
    exit 3
fi

say "pure rename - safe to apply"

# ---------------------------------------------------------------------------
# 3. rewrite Module.java
# ---------------------------------------------------------------------------
if [ "$DRY" -eq 1 ]; then
    say "dry run: would set"
    echo "   hookTamperRunners = \"$TAMPER\""
    echo "   C_VERDICT        = \"$VERDICT\""
    echo "   C_TOAST          = \"$TOAST\""
    echo "   (C_TRACERPID / C_ROOTBEER are not updated - check by hand)"
    exit 0
fi

# Ctrl-C between rewrite and build must not strand a half-updated Module.java.
restore_on_signal() {
    if [ -f "$MODULE_JAVA.bak" ]; then
        cp "$MODULE_JAVA.bak" "$MODULE_JAVA"
        echo "!! interrupted - Module.java restored" >&2
    fi
    exit 130
}
trap restore_on_signal INT TERM

cp "$MODULE_JAVA" "$MODULE_JAVA.bak"
"$PY" - "$MODULE_JAVA" "$TAMPER" "$VERDICT" "$TOAST" <<'PY'
import re, sys
path, tamper, verdict, toast = sys.argv[1:5]
src = open(path).read()

def set_const(src, name, value):
    pat = re.compile(r'(private static final String %s\s*=\s*")[^"]*(";)' % re.escape(name))
    new, n = pat.subn(lambda m: m.group(1) + value + m.group(2), src)
    if n != 1:
        sys.exit("could not set %s (found %d)" % (name, n))
    return new

src = set_const(src, "C_VERDICT", verdict)
src = set_const(src, "C_TOAST", toast)

# The tamper runner is bound by name in hookCs0(). Keep the CURRENT quoted
# name in the first slot (so the previous build's class stays hookable) and
# point C_TAMPER at the discovered one so the name lives in one place.
old_pair = re.search(r'hookTamperRunners\(cl,\s*"([^"]+)",\s*C_TAMPER\)', src)
if not old_pair:
    sys.exit("could not find hookTamperRunners(cl, \"...\", C_TAMPER)")
current = old_pair.group(1)
if current == tamper:
    print("hookTamperRunners already current (%s)" % tamper)
else:
    src = src.replace(old_pair.group(0),
                      'hookTamperRunners(cl, "%s", C_TAMPER)' % current)
    src = set_const(src, "C_TAMPER", tamper)

open(path, "w").write(src)
print("rewrote", path)
PY

# ---------------------------------------------------------------------------
# 4. build + install
# ---------------------------------------------------------------------------
say "building"
"$MODDIR/build.sh" || { cp "$MODULE_JAVA.bak" "$MODULE_JAVA"; die "build failed - Module.java restored"; }

if [ "$INSTALL" -eq 0 ]; then
    say "built only (--no-install); APK at $MODDIR/MyDialogBypass.apk"
    exit 0
fi

say "installing"
INSTALL_OUT="$(adb install -r "$MODDIR/MyDialogBypass.apk" 2>&1 || true)"
if ! echo "$INSTALL_OUT" | grep -q Success; then
    die "install rejected - the module on the device was signed with a different
     keystore. Set KEYSTORE=/path/to/that.keystore and rerun, or uninstall it
     first (then re-scope it in LSPosed).
     adb said: $(echo "$INSTALL_OUT" | tail -1)"
fi

# ---------------------------------------------------------------------------
# 5. restart + verify
# ---------------------------------------------------------------------------
say "restarting $PKG"
adb shell am force-stop "$PKG"
adb logcat -c
adb shell am start -n "$PKG/.MainActivity" >/dev/null 2>&1 || true
sleep 4

say "verifying"
LINE="$(adb logcat -d | grep 'MyDialogBypass: armed' | tail -1)"
if [ -n "$LINE" ]; then
    echo "   $LINE"
else
    echo "   no 'armed' line yet; open the app once."
fi

# The module must be enabled and scoped to the app in LSPosed, or nothing can
# bind. Reinstalling the APK preserves that - but a fresh install (or the
# uninstall some keystore mismatches force) does not.
if ! adb logcat -d | grep -q 'MyDialogBypass: loading'; then
    echo
    die "the module never loaded into $PKG.
     In LSPosed Manager: enable '$MODPKG' and tick $PKG under Scope,
     then force-stop and reopen the app."
fi

if adb logcat -d | grep -q 'CRITICAL hook(s) missing'; then
    echo
    die "module still reports CRITICAL hooks missing - inspect:
       adb logcat -d | grep MyDialogBypass"
fi
if adb logcat -d | grep -q 'all critical hooks bound'; then
    say "OK - all critical hooks bound on v${VERSION_NEW:-unknown}"
else
    say "WARNING: could not see 'all critical hooks bound' - open MyDialog and recheck"
fi

echo
echo "   (Module.java backup kept at $MODULE_JAVA.bak)"
