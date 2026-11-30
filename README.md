# MyDialog anti-tamper bypass

Bypasses the root / tamper gate and the Play Integrity gate of **MyDialog**
(`net.omobio.dialogsc`), a React Native app, so it runs normally on a rooted
device.

It ships as an **LSPosed module** (`lsposed-module/`), which needs Magisk +
LSPosed and nothing else - no PC, no `frida-server`, no terminal. The hooks arm
on the device whenever the app is opened and stay armed until you disable the
module.

Ground truth below covers both **MyDialog 18.6.5** and **MyDialog 18.6.6+** (`classes.dex` / `classes2.dex`).

## The two gates

Both gates end the same way: show a `Toast` and call `finish()`.

1. **Root / tamper**:
   - In **18.6.5**: `MainActivity.Z1()` on `onCreate`, re-run as `MainActivity.a2(boolean)` on every `onResume`. Evaluates ~13 probes.
   - In **18.6.6+**: Outlined into `a.cs0 extends Thread` (`case 0` on `onCreate`, `case 1` on `onResume`). Evaluates probes and calls `MainActivity.finish()` via toast runnable `a.Yj` (`case 7`).
2. **Integrity**:
   - In **18.6.5**: `MainActivity.z1()` → `T1()` asks Play Integrity for a token, `b2()` POSTs it to `https://selfcare.dialog.lk/scapp_6_0_1/index.php?r=/scapp/devices/verifyIntegrityToken` and `P1(boolean)` acts on the verdict.
   - In **18.6.6+**: `MainActivity.onCreate()` spawns `new Thread(new a.Pq0(this, 5)).start()`. The token callback spawns `new Thread(new a.nb0(MainActivity, token, nonce, 8)).start()`, which POSTs to Dialog API and posts `new a.Ja(MainActivity, success, 7)` to `runOnUiThread`.

```
v18.6.5:
Z1() / a2()                        z1() -> T1() -> R1() -> Q1() -> b2()
   |  N1 J1 E1 L1 Utils.e                (Play Integrity token)      |
   |  D1 F1 M1 G1 I1                                                 |
   +-----------------------> A1(int) / B1(int, bool) <---------------+
                                    |
                              Toast + finish()

v18.6.6+:
a.cs0 (case 0 / 1)                 a.Pq0 (case 5) -> a.nb0 (case 8)
   |  r m n l o p q s                     (Play Integrity token)      |
   |  HV.r Nm1.a                                                     |
   +-----------------------> a.Ja(case 7) / a.Yj(case 7) <-----------+
                                    |
                              Toast + finish()
```

### Verified probe map (18.6.6)

| class & method | what it actually does |
|---|---|
| `a.Pq0.run()` (case 5) | Play Integrity token request on startup (suppressed) |
| `a.Ja.<init>()` (case 7) | Play Integrity verdict consumer (verdict forced to `success=true`) |
| `a.cs0.run()` (cases 0 & 1) | Background thread root/tamper runner (suppressed) |
| `a.Yj.run()` (case 7) | Security toast runner (suppressed) |
| `Activity.finish()` | Universal security finish suppressor on `MainActivity` |
| `MainActivity.r()` | `File.exists()` su paths check |
| `MainActivity.m(MainActivity)` | Magisk check (/proc/self/maps, packages, files) |
| `MainActivity.n()` | Superuser packages check |
| `MainActivity.l(MainActivity)` | Frida check (/proc/self/maps, ports, ps, files) |
| `MainActivity.o()` | Frida files in `/` |
| `MainActivity.p()` | Frida socket connect (`127.0.0.1:27042`..`27046`) |
| `MainActivity.q()` | Emulator / monkey check |
| `MainActivity.s()` | Dalvik taint check |
| `a.HV.r()` | TracerPid debug probe |
| `a.Nm1.a(Context)` | RootBeer check |

### Verified probe map (18.6.5)

| method | what it actually does |
|---|---|
| `b2(String,String)` | **is the POST** to `verifyIntegrityToken`; returns JSON `success` |
| `A1(int)` / `B1(int,boolean)` | the single kill funnel: `Toast` + `finish()` |
| `D1()` | `Settings.Secure.getInt(cr, "adb_enabled", 0) == 1` |
| `F1()` | `Settings.Secure.getInt(cr, "development_settings_enabled", 0) != 0` |
| `M1()` | `File.exists()` over 8 `su` paths |
| `I1()` | Magisk: 9 paths + 3 packages + `/proc/self/maps` |
| `G1()` | Frida: file paths + `/proc/self/maps` + `x1()` + `y1()` + `H1()` |
| `x1()` | `File("/").listFiles()` names containing `frida`/`linjector` |
| `y1()` | `Socket.connect(127.0.0.1, 27042..27046)` |
| `H1()` | `Runtime.exec("ps")` output scan |
| `E1()` | `FindDebugger` - `/proc/net/tcp`, `TracerPid` |
| `N1()` / `L1()` / `J1()` | `FindTaint` / `FindEmulator` / `FindMonkey` (`isUserAMonkey()`) |
| `w1()`, `O1()`, `K1()` | present but **never called** by the gates in 18.6.5 |
| `Utils.e(Context)` → `RootInfoCallable.call()` | RootBeer |

Two notes that matter for future maintenance:

- The `net.omobio.dialogsc.security.*` package (`SecurityValidator`,
  `SecurityManager`, `SecurityManagerAdvance`) is **dead code** in 18.6.5.
  `SecurityManagerAdvance`'s methods are `native` behind `libsecurity.so`,
  which is **not shipped** - the class cannot even initialise. The module hooks
  it defensively anyway.
- `CustomCertificatePinner` (the class holding the `sha256/…` pins) is **never
  instantiated**, and the network-security-config pin-set expired
  `2025-12-31`. That does **not** mean pinning is off: the autolinked
  `react-native-ssl-pinning` module (`RNSslPinning` is in the RN host's package
  list) builds an OkHttp `CertificatePinner` at runtime.
- **Pinning is ACTIVE and enforced on `selfcare.dialog.lk`** - confirmed on
  device (v18.6.5). Two pins are registered at runtime:

  ```
  sha256/kHLEkwjzfZp6X3HBjdFJEzlrBUhRA7wXNVi4gnYaqgc=   # leaf   SPKI, CN=dialog.lk
  sha256/Wec45nQiFwKvHtuHxSAMGkt19k+uPSw9JlEkxhvYPHk=   # intermediate SPKI, DigiCert Global G2
  ```

  Both match the live certificate chain (leaf + intermediate), so they are
  current, not stale. okhttp enforces them through the Kotlin-mangled
  `CertificatePinner.check$okhttp(String, Function0)` entry point - **not** the
  public `check(String, List)` overload, which is why hooking `check` alone
  shows nothing. Consequence: **MITM with a user-installed CA is blocked** on
  the API host; use passive capture, or bypass the pin at the okhttp layer.

  Where the pins come from: the call stack is
  `RNSslPinningModule.fetch` → `com.toyberman.Utils.OkHttpUtils.i` →
  `CertificatePinner$Builder.add`, i.e. the JS bundle supplies them. They are
  **not** literals in the bundle (not in the Hermes string table in any
  encoding), not in any dex, not the `res/8G.xml` pin-set (which holds three
  *different*, expired hashes), and not cached on disk. So the pin set is
  obtained at runtime and is **server-controlled - it can rotate without an
  app update.**

## How the LSPosed module works

Four tiers, in order of stability:

1. **Integrity** -
   - In 18.6.5: `b2` → `true`. Because `b2` *is* the network call, this neutralises the verdict and stops the failing Play Integrity token from leaving the device. `P1(boolean)` is a secondary verdict consumer hook.
   - In 18.6.6: `a.Pq0` (case 5) suppresses the integrity token request; `a.Ja` (case 7) forces `success=true` in the verdict consumer.
   - In 18.7.2: the token request is the RN module `IntegrityHelper`; `a.Ja` (constructor case 7, arg0 a `MainActivity`) still forces `success=true`. `a.Pq0` is no longer a `Runnable` (it is an RN `MotionEvent` module) and `a.mb0` is an unrelated holder, so neither is hooked.
2. **Kill path** -
   - In 18.6.5: `A1` / `B1` funnels in `MainActivity`.
   - In 18.6.6: `a.cs0.run()` (cases 0 & 1) tamper threads and `a.Yj.run()` (case 7) toast runner are suppressed.
   - In 18.7.2: the tamper thread is `a.bs0.run()` (a `Thread`; case int in field `a`), and `a.cs0` is a React Native host with no `run()`. `a.Yj.run()` is unchanged. The `Activity.finish()` suppressor blocks every background-thread kill outright, and matches security-check callers on the main thread by the frames of the hooks that actually bound.
3. **Checks** - individual probes, best-effort. In 18.6.5: `D1`, `F1`, `M1`, etc. In 18.6.6+: `r`, `m`, `n`, `l`, `o`, `p`, `q`, `s`, `a.HV.r`, `a.Nm1.a`. In 18.7.2 the last two are `a.I10.w` and `a.Mm1.a` (the module binds both spellings).
4. **Framework** - `Settings.Secure.getInt` (`adb_enabled`,
  `development_settings_enabled`), `File.exists` (curated root/magisk/frida
   path list) and `ActivityManager.isUserAMonkey()`. These names never change,
   so this tier survives app updates on its own.

The module logs the app version, every binding, and shouts if a critical hook (integrity or kill-path) did not bind:

```
MyDialogBypass: loading net.omobio.dialogsc v18.6.6 (1130100230) in net.omobio.dialogsc
MyDialogBypass:   bound   Settings.Secure.getInt(CR,String)
MyDialogBypass:   bound   File.exists()
MyDialogBypass:   bound   a.Pq0.run() [Play Integrity requester]
MyDialogBypass:   bound   a.Ja.<init>() [integrity verdict consumer]
MyDialogBypass:   bound   a.cs0.run() [root/tamper runner]
MyDialogBypass:   bound   a.Yj.run() [security toast runner]
MyDialogBypass:   bound   Activity.finish() [security suppressor]
...
MyDialogBypass: armed v18.6.6 (1130100230): 32 bound, 23 skipped
MyDialogBypass: all critical hooks bound
MyDialogBypass:   suppressed a.cs0.run(case 0) [root/tamper thread]
MyDialogBypass:   suppressed a.Pq0.run(case 5) [Play Integrity requester]
MyDialogBypass:   suppressed a.cs0.run(case 1) [root/tamper thread]
```

## Verified probe map (18.7.2)

Checked against the dex of the installed build with `dexdump` (`adb shell su -c
'dexdump -d classesN.dex'` on the pulled base APK). R8 moved the gates again;
several classes the previous notes named are no longer gates at all:

| 18.6.6 | 18.7.2 | role |
|---|---|---|
| `a.cs0` (cases 0/1) | `a.bs0` (cases 0/1) | root/tamper thread (`Thread`; case int in field `a`) |
| `a.cs0` | *not a Runnable* | now a `DefaultReactNativeHost` (`getJSMainModuleName`, `getPackages`, …) |
| `a.Pq0` (case 5) | *not a Runnable* | now an RN `MotionEvent` module (`a.z80`); token request is `IntegrityHelper` |
| `a.mb0` | *not a gate* | generic holder; unrelated code merged into it |
| `a.Ja` (case 7) | `a.Ja` (constructor case 7) | integrity verdict -> `runOnUiThread` + `finish()` |
| `a.Yj` (case 7) | `a.Yj` (case 7) | security `Toast` runner |
| `a.nb0` (POST) | `a.nb0` | old integrity POST thread; not a `Runnable` here, so not hooked |
| `a.HV.r()` | `a.I10.w()` | TracerPid debug probe |
| `a.Nm1.a(Context)` | `a.Mm1.a(Context)` | RootBeer check |

`MainActivity`'s own probes (`l`, `m`, `n`, `o`, `p`, `q`, `r`, `s`) and the
framework tier are name-stable in this build.

Notes for the next update:

- `a.bs0.run()` starts with a `packed-switch` on field `a`: case 0 runs the
  probe block (`isUserAMonkey`, `a.I10.w()`, `a.Mm1.a(ctx)`,
  `MainActivity.s()/q()/r()/l()/m()`, the `adb_enabled` /
  `development_settings_enabled` reads and a `finish()`), and case 1 runs the
  same block after a leading `super.run()`. The module suppresses both cases,
  never the whole `run()`, and resolves the captured activity by its runtime
  value (the dex declares it as `Object`).
- `a.Ja` has two constructors, `(Object,boolean,int)` and `(boolean,Object,int)`.
  Only the first is the security one. Its ctor stores the boolean in field
  `b`, and `run()` case `7` only reaches `runOnUiThread` + `finish()` when `b`
  is false, so the module forces `success=true` only when arg0 is a
  `MainActivity` and the case is `7`.

## When MyDialog updates

R8 renames every app member on each release, so the `M_*` arrays go stale the
moment Dialog ships a new version. Nothing breaks silently: the module logs
`!!! CRITICAL hook(s) missing` when the integrity or kill-path tier fails to
bind.

Two facts make recovery mechanical:

- **string literals are never renamed**, and
- **`MainActivity` is the launcher activity**, declared in `AndroidManifest.xml`,
  so R8 keeps its name. The `MA` constant in `Module.java` rarely needs
  touching.

### Recovery procedure

The one-command path (needs `androguard`: `pip install androguard`, or point
`PYTHON` at a venv that has it):

```sh
lsposed-module/tools/update-module.sh            # analyse, auto-apply a rename, rebuild, install, verify
lsposed-module/tools/update-module.sh --dry-run  # analyse only; never edits or installs
```

It pulls the base APK off the device, rediscovers the gate classes, and either
rewrites the three constants it knows about and rebuilds, or stops with exit
code 3 and a list of shapes it could not resolve. Read the caveats below before
relying on it.

The manual path, if you want to see the parts:

```sh
# 1. pull the new build off the device (tap "update" first, or grab the APK)
adb shell su -c 'cp "$(pm path net.omobio.dialogsc | cut -d: -f2)" /sdcard/mydialog.apk'
adb pull /sdcard/mydialog.apk

# 2. rediscover the hook targets (decompiles only MainActivity)
lsposed-module/tools/find-gates.py --apk mydialog.apk

# 3. paste the printed M_* lines over the stale ones at the top of
#    lsposed-module/src/lk/mydialog/bypass/Module.java

# 4. rebuild, reinstall, and watch the module log
lsposed-module/build.sh
adb install -r lsposed-module/MyDialogBypass.apk
adb logcat -s MyDialogBypass
```

`find-gates.py` needs `jadx` on `PATH` (or `JADX=/path/to/jadx`) and a JRE
(auto-detected, or `JAVA_HOME=/path/to/jre`). It keys off
strings only a given gate contains (`verifyIntegrityToken`, `adb_enabled`,
`magisk`, `TracerPid`, `XposedBridge`, …) and attributes each hit to its
enclosing *named* method - so a `finish()` inside an anonymous `Runnable` is
still credited to the method that posted it. It also derives
`M_INTEGRITY_CONSUMER` and `M_MONITOR_KILL` structurally: they are simply the
methods that call the kill funnel (`A1`/`B1`). `--java MainActivity.java`
re-analyses an existing jadx dump without decompiling again.

Self-check: pointed at 18.6.5 it reproduces the arrays exactly
(`b2` / `A1` / `B1` / `U1,V1` / `P1` / `W1`).

Read the output, don't just paste it. A *rename* is mechanical, but a
*structural* change - the funnel stops calling `finish()`, the integrity POST
moves into native code, a new probe feeds a different kill path - makes the tool
print `!!` or propose a wrong-shaped method, and you have to work through
[The two gates](#the-two-gates) by hand.

#### `find-gates.py` cannot see the 18.6.6+ gates

It only decompiles `MainActivity`, and from 18.6.6 the obfuscated gate classes
live in another dex with no MainActivity strings of their own. So on 18.7.2 its
`M_KILL1`/`M_KILL2` come out empty (`{}`) or `!! NOT FOUND` depending on whether
the `MainActivity` dump happens to call `finish()`; either way they do not name
the gate. Its "Play Integrity requester" hint is a regex over the whole
decompiled file (first `new Thread(new X(this, N)).start()`), not a real
requester. Do not paste either.

That gap is why `tools/redisc.py` exists: it reads the dex directly, so every
gate is in scope. It finds the tamper runner and the requester by *shape*
(strings plus call graph), not by name. The verification column is 18.7.2 as
checked with `dexdump`:

| gate | found as | 18.7.2 |
|---|---|---|
| tamper runner | `run()` containing an `adb_enabled` / `development_settings_enabled` / `isUserAMonkey` / `TracerPid` string and invoking a `MainActivity` probe | `a.bs0` |
| verdict consumer | a `Runnable` whose `run()` calls `runOnUiThread` + `finish()` and builds the toast runner | `a.Ja` (case 7) |
| toast runner | a `run()` calling `Toast.makeText` + `show()` | `a.Yj` |
| integrity requester | app-owned class calling `requestIntegrityToken` | `IntegrityHelper` (not hooked; `a.Ja` covers the verdict) |
| probes | MainActivity methods no MainActivity method calls | `l`, `m`, `n`, `o`, `p`, `q`, `r`, `s` |

The script prints `PURE RENAME - safe to auto-apply` or `STRUCTURAL`, and
`update-module.sh` refuses the automatic edit unless the former - but see the
caveats below before trusting that message on a new build.

### Recovery procedure caveats

`update-module.sh` is a starting point, not a guarantee:

- **Exit code 3 means structural.** It lists the shapes that failed to resolve
  and does not touch any file. Other failures (missing `androguard`, no device,
  keystore mismatch) exit 1 with a message.
- **The rewrite sets `C_TAMPER` (the `hookTamperRunners` second argument),
  `C_VERDICT` and `C_TOAST`.** It does **not** update `C_TRACERPID` /
  `C_ROOTBEER` - check the probe helpers by hand after a release. The
  `finish()` guard's own list of security frames is derived from whichever
  hooks actually bind, so it needs no edit.
- **"Pure rename" can be wrong.** On 18.7.2 the gate names moved *and* two of
  them (`a.cs0` and `a.Pq0`) changed kind, which a shape-based check can still read
  as a rename. When it does, verify the new names against `dexdump` before
  installing - the README table above is what a correct map looks like.
- `Module.java.bak` is written before the edit and restored if the build fails,
  but left in place after a successful run.


### What survives an update with no edit

- **Tier 4 (framework)** - `Settings.Secure.getInt`, `File.exists`,
  `ActivityManager.isUserAMonkey`: Android names, not the app's.
- **The guard rails.** If the kill path fails to bind, the module arms a
  conditional `Activity.finish()` suppressor, so the app usually still starts
  long enough for you to fix the names.
- **The probe map above** stays a useful guide: `D1`/`F1` are still "the two
  `Settings.Secure.getInt` wrappers", whatever they get renamed to.

## Build

**The APK is not committed** (`*.apk` is ignored - binaries do not belong in git
history). Build it yourself: a clean clone compiles to a byte-identical
`classes.dex`.

You need an Android SDK `build-tools` directory, an `android.jar`, and the
Xposed API 82 jar. Nothing fetches them for you; get them once and point the
build at them. The defaults are where this repo's author keeps them:

| var | default | where to get it |
|---|---|---|
| `BUILD_TOOLS` | `~/.cache/mydialog/android/build-tools` | `sdkmanager "build-tools;34.0.0"` |
| `ANDROID_JAR` | `~/.cache/mydialog/android/android.jar` | `sdkmanager "platforms;android-30"`, then `platforms/android-30/android.jar` (API ≥ 30 is fine) |
| `XPOSED_API` | `~/.cache/mydialog/android/api-82.jar` | the `de.robv.android.xposed:api:82` artifact. Mirror: `https://maven.aliyun.com/repository/public/de/robv/android/xposed/api/82/api-82.jar` (sha256 `f48c635f1c7469fdec0e00ad2ea0b7a6b2f5b55065784a35b7ca3a84615e8e25`) |

```sh
BUILD_TOOLS=/path/to/build-tools \
ANDROID_JAR=/path/to/android.jar \
XPOSED_API=/path/to/api-82.jar \
JAVA=java ECJ_JAR=/path/to/ecj-3.36.0.jar \
lsposed-module/build.sh
```

With a JDK installed, drop `ECJ_JAR` and it uses `javac`. Either way `java`,
`keytool` and `zip` must be on `PATH` (the SDK's `aapt2`/`d8`/`apksigner` are
scripts that shell out to `java`). Output is `lsposed-module/MyDialogBypass.apk`
(minSdk 27, targetSdk 30).

### Signing - read this before installing

The first build creates `lsposed-module/.debug.keystore`, which is also ignored
(never commit a keystore, even a debug one). It is **not** in the repo, so:

- a fresh clone generates a **new signing key**, and
- Android refuses to update an installed app across a different key, so if you
  already installed a module built somewhere else, uninstall it first:
  `adb uninstall lk.mydialog.bypass`.

Keep `.debug.keystore` between builds - or copy it between machines, or set
`KEYSTORE=` - to keep one key.

### Install

Enable the module in LSPosed and scope it to `net.omobio.dialogsc`. Do not tick
"System Framework" - restarting the LSPosed daemon post-boot restarts zygote.

## Disclaimer

For use on devices you own, and for security research on the app you are
testing. Not affiliated with Dialog Axiata or Omobio.

## License

[MIT](LICENSE)

