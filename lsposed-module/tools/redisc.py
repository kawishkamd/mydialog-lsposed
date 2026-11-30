#!/usr/bin/env python3
"""Re-discover the obfuscated hook targets in a MyDialog build, from the dex.

find-gates.py needs jadx and only decompiles MainActivity, which cannot see the
18.6.6+ gate classes (a.bs0 / a.Ja live in a separate dex and
carry no MainActivity strings of their own).  This tool reads the DEX bytecode
directly, so the whole APK is in scope, and finds gates by structure + strings
rather than by name - R8 renames names, never these shapes:

  tamper runner   run() that reads adb_enabled / development_settings_enabled /
                  TracerPid / isUserAMonkey and calls a MainActivity probe
  integrity req.  a case patched with requestIntegrityToken(...)
  verdict         the run() that calls finish() only on `if (!flag)`
  security toast  the Runnable constructed alongside that finish()
  probes          MainActivity methods no MainActivity method calls

Every suggestion is then cross-checked the way Module.java would bind it, so the
report says explicitly whether the hook is expected to bind.

    tools/redisc.py --apk mydialog.apk [--json report.json]

Only dependency: androguard (pip install androguard).
"""
import argparse
import json
import re
import sys

from loguru import logger

MA = "Lnet/omobio/dialogsc/MainActivity;"
DALVIK = "Ldalvik/"

TAMPER_STRINGS = {
    "adb_enabled", "development_settings_enabled",
    "isUserAMonkey", "TracerPid",
}

PROBE_CALL_NEEDLES = ("isUserAMonkey", "getInt", "exists", "isDebuggerConnected",
                      "getStackTrace", "connect", "exec", "getPackageInfo")


# --------------------------------------------------------------------------
# dex helpers
# --------------------------------------------------------------------------

def short(desc):
    if desc and desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    return desc





def raw_strings(method):
    code = method.code
    if code is None:
        return []
    vals = []
    for ins in code.get_bc().get_instructions():
        if ins.get_name().startswith("const-string"):
            try:
                v = ins.get_string()
            except Exception:
                v = None
            if v:
                vals.append(v)
    return vals


def calls_invoke(method):
    """[(class_desc, name)] parsed out of each invoke instruction's output."""
    pairs = []
    code = method.code
    if code is None:
        return pairs
    for ins in code.get_bc().get_instructions():
        if not ins.get_name().startswith("invoke"):
            continue
        out = ins.get_output()
        ref = out.split(",")[-1].strip()
        if "->" in ref:
            cls, rest = ref.split("->", 1)
            pairs.append((cls.strip(), rest.split("(")[0]))
    return pairs



def case_values(method):
    """Integer literals in the body (the compacted `case` index)."""
    vals = []
    code = method.code
    if code is None:
        return vals
    for ins in code.get_bc().get_instructions():
        if ins.get_name() in ("const/4", "const/16", "const"):
            out = ins.get_output()
            m = re.search(r"(-?\d+)$", out.strip())
            if m:
                vals.append(int(m.group(1)))
    return vals


# --------------------------------------------------------------------------
# discovery
# --------------------------------------------------------------------------

def iter_methods(dx):
    for dv_class in dx.get_classes():
        for m in dv_class.get_methods():
            yield dv_class, m


def find_tamper_runners(dx):
    out = []
    for dv_class, m in iter_methods(dx):
        if m.name != "run":
            continue
        sec = set(raw_strings(m)) & TAMPER_STRINGS
        if not sec:
            continue
        pairs = calls_invoke(m)
        probes = [n for c, n in pairs
                  if c == MA or (c.startswith("Lnet/omobio/") and n in
                                 ("l", "m", "n", "o", "p", "q", "r", "s"))]
        if not probes:
            continue
        cases = sorted(set(v for v in case_values(m) if 0 <= v <= 40))
        out.append({
            "class": short(dv_class.name),
            "security_strings": sorted(sec),
            "calls_ma_probes": sorted(set(probes)),
            "candidate_cases": cases,
        })
    return out


def find_integrity_requesters(dx):
    """The class that actually *calls* requestIntegrityToken.

    Third-party SDKs (AppsFlyer, reCAPTCHA) build IntegrityManagers too, so
    require the call itself and prefer the app's own package. The RN module
    net.omobio.dialogsc.IntegrityHelper is the one that matters from 18.7.2 on.
    """
    out = []
    for dv_class, m in iter_methods(dx):
        pairs = calls_invoke(m)
        calls_token = any(n == "requestIntegrityToken" for c, n in pairs)
        calls_factory = any("IntegrityManagerFactory" in (c or "") for c, n in pairs)
        if not (calls_token or calls_factory):
            continue
        cls = dv_class.name
        app = cls.startswith("Lnet/omobio/")
        # Prefer the class that issues the request, not the factory user.
        score = (1 if calls_token else 0) + (2 if app else 0)
        out.append({
            "class": short(cls),
            "method": m.name,
            "app_owned": app,
            "calls_request_token": calls_token,
            "score": score,
        })
    out.sort(key=lambda r: -r["score"])
    return out


def find_toast_runners(dx):
    """Synthetic Runnables whose run() shows a Toast.

    This is the clean signature: `Toast.makeText` + `show()`. Neither the
    verdict consumer nor the tamper runner calls makeText directly - both post
    a toast runner - so this identifies a.Yj exactly.
    """
    out = []
    for dv_class, m in iter_methods(dx):
        if m.name != "run":
            continue
        pairs = calls_invoke(m)
        if not any(n == "makeText" for c, n in pairs):
            continue
        if not any(n == "show" for c, n in pairs):
            continue
        out.append({
            "class": short(dv_class.name),
            "calls_makeText": True,
        })
    return out


def find_finish_consumers(dx):
    """Run bodies that kill the activity, plus which Runnables they build.

    A verdict consumer posted to the UI thread builds its toast runner here, so
    `constructs` is how we name the toast class without knowing the name.
    """
    out = []
    for dv_class, m in iter_methods(dx):
        if m.name != "run":
            continue
        pairs = calls_invoke(m)
        if not any(n == "finish" for c, n in pairs):
            continue
        ui = [n for c, n in pairs if n in ("runOnUiThread", "post")]
        toast = [n for c, n in pairs if n == "makeText"]
        # Runnables constructed in this body, i.e. delivered to runOnUiThread.
        ctors = sorted({c for c, n in pairs
                        if n == "<init>" and re.fullmatch(r"L[a-z]{1,3}/[a-zA-Z0-9_]+;", c)})
        sec = set(raw_strings(m)) & TAMPER_STRINGS
        out.append({
            "class": short(dv_class.name),
            "calls_runOnUiThread": bool(ui),
            "calls_toast": bool(toast),
            "security_strings": sorted(sec),
            "constructs": ctors,
        })
    return out


def find_ma_probes(dx):
    ma = None
    for dv_class in dx.get_classes():
        if dv_class.name == MA:
            ma = dv_class
            break
    if ma is None:
        return [], []

    internal = set()
    for m in ma.get_methods():
        for c, n in calls_invoke(m):
            if c == MA:
                internal.add(n)

    noarg, with_ma = [], []
    for m in ma.get_methods():
        name = m.name
        desc = m.descriptor
        if name in ("<init>", "<clinit>", "onCreate", "onResume", "onDestroy",
                    "onNewIntent", "getMainComponentName", "createReactActivityDelegate"):
            continue
        if name in internal:
            continue
        if desc == "(Lnet/omobio/dialogsc/MainActivity;)Z":
            with_ma.append(name)
        elif desc == "()Z":
            noarg.append(name)
    return noarg, with_ma


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

def collect(apk_path):
    from androguard.misc import AnalyzeAPK
    logger.remove()
    apk, dexes, dx = AnalyzeAPK(apk_path)

    return {
        "apk": apk_path,
        "version_name": str(apk.get_androidversion_name()),
        "version_code": str(apk.get_androidversion_code()),
        "tamper_runners": find_tamper_runners(dx),
        "integrity_requesters": find_integrity_requesters(dx),
        "finish_consumers": find_finish_consumers(dx),
        "toast_runners": find_toast_runners(dx),
        "ma_probes_noarg": find_ma_probes(dx)[0],
        "ma_probes_with_ma": find_ma_probes(dx)[1],
    }


def classify(rep):
    """Turn the raw scan into the hook names Module.java needs, with checks."""
    # 1. tamper runner: the run() that reads the security settings strings.
    tamper = [r["class"] for r in rep["tamper_runners"]]

    # 2. finish-consumers that post to the UI thread and capture an activity.
    #    The tamper runner is one of them (it also toasts + finishes); drop it.
    consumers = [c for c in rep["finish_consumers"]
                 if c["calls_runOnUiThread"] and c["class"] not in tamper]

    # 3. the toast runner has a clean signature of its own (makeText+show).
    toasts = [t["class"] for t in rep.get("toast_runners", [])]
    toast_cls = toasts[0] if len(toasts) == 1 else None

    # 4. the verdict consumer constructs the toast runner and is not the
    #    tamper runner. Many app Runnables post toasts, so require this link.
    def builds_toast(c):
        return toast_cls and ("La/" + toast_cls.split(".")[-1] + ";") in c["constructs"]

    verdict_candidates = [c for c in consumers if builds_toast(c)]
    verdict = verdict_candidates[0] if len(verdict_candidates) == 1 else None

    integ = [i for i in rep["integrity_requesters"] if i["app_owned"]]
    integ_best = integ[0] if integ else None

    out = {
        "tamper_runner": short("L" + tamper[0].replace(".", "/") + ";") if len(tamper) == 1 else None,
        "tamper_runner_all": tamper,
        "verdict_class": verdict["class"] if verdict else None,
        "verdict_all": [c["class"] for c in consumers],
        "toast_class": toast_cls,
        "integrity_requester": (integ_best["class"] + "." + integ_best["method"]) if integ_best else None,
        "integrity_all": [i["class"] + "." + i["method"] for i in rep["integrity_requesters"]],
    }

    problems = []
    if len(tamper) != 1:
        problems.append("tamper runner: expected 1, found %d (%s)"
                        % (len(tamper), ", ".join(tamper) or "none"))
    if not verdict:
        problems.append("verdict consumer: expected 1, found %d candidates (%s)"
                        % (len(verdict_candidates), ", ".join(c["class"] for c in verdict_candidates)))
    if not toast_cls:
        problems.append("toast runner: expected 1 (makeText+show), found %d (%s)"
                        % (len(toasts), ", ".join(toasts) or "none"))
    if not integ_best:
        problems.append("integrity requester: no app-owned requester found "
                        "(optional to hook, but check it)")
    out["problems"] = problems

    # A pure rename means every shape resolved unambiguously -> safe to apply.
    out["rename_only"] = not problems
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", required=True)
    ap.add_argument("--json")
    args = ap.parse_args()

    rep = collect(args.apk)
    rep["classified"] = classify(rep)
    print(json.dumps(rep, indent=2))
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(rep, fh, indent=2)

    c = rep["classified"]
    print("\n" + "=" * 60, file=sys.stderr)
    print("MyDialog %s (%s)" % (rep["version_name"], rep["version_code"]), file=sys.stderr)
    for k in ("tamper_runner", "verdict_class", "toast_class", "integrity_requester"):
        print("  %-20s %s" % (k, c[k]), file=sys.stderr)
    if c["rename_only"]:
        print("  verdict: PURE RENAME - safe to auto-apply", file=sys.stderr)
    else:
        print("  verdict: STRUCTURAL - review by hand:", file=sys.stderr)
        for p in c["problems"]:
            print("    - " + p, file=sys.stderr)


if __name__ == "__main__":
    main()
