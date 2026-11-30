#!/usr/bin/env python3
"""Test Stryker.NET mutants ONE AT A TIME, each compiled alone into the verifier: the honest status of a mutant Stryker could
not test (and a fast way to re-test a chosen list of mutants).

Why: Stryker.NET compiles every mutant of the project into one assembly. When a mutant breaks the build (C# definite
assignment after `is not T x` -> `is T x`, `List.Count` -> `Sum`, ...) Stryker rolls back the mutants it maps the error to,
and the error's location often lies inside a DIFFERENT, compilable mutant of the same statement or expression. Those
collateral mutants are reported CompileError and never tested (about a quarter of the CompileErrors of AtlasPca). Here each
mutant is applied alone to a clean copy of the source, built, and run against the oracle test project.

  python3 stryker-isolate.py --src <dotnet-pca dir> --mutants <json> --out <json> [--jobs 4] [--filter <dotnet test filter>]
                             [--timeout <s>] [--work <dir>] [--stop-on-fail] [--deadline <unix time>]

<json>: [{id, file: "AtlasPca/X.cs", start: {line, column}, end: {line, column}, replacement, ...}] (1-based columns, end
exclusive: the Stryker report's location). Output: the same records plus "status": CompileError | Killed | Survived | Timeout
(and "detail": the first compiler error / failing test), RunError (the tests failed but no assertion decided the mutant: the
test host crashed or aborted, or every failing test hit OutOfMemoryException under the 3 GiB heap cap - the oracle's
RunErrorProbe logs each OOM to $PCA_RUNERR_LOG; "detail" = the evidence; a run error needs a per-mutant ledger reason), or
Untested: a mutant not started before --deadline (the caller must count it as not passed). Worker copies live in <work>/w<k> (default <src>/.mutwork), which
must sit below the monorepo root (the oracle finds packages/pca/conformance by walking up from its bin directory).
A test host is capped at a 3 GiB GC heap (DOTNET_GCHeapHardLimit), so an unbounded-allocation mutant dies alone - as a RunError,
never a kill."""
import argparse, json, os, re, shutil, signal, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from stryker_procs import sh, watchdog_hits, reclassify

ap = argparse.ArgumentParser()
ap.add_argument("--src", required=True)
ap.add_argument("--mutants", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--jobs", type=int, default=4)
ap.add_argument("--filter", default="Category!=Huge")
ap.add_argument("--timeout", type=int, default=0, help="per-mutant test timeout in seconds (0 = 3x the baseline run + 60)")
ap.add_argument("--work", default=None)
ap.add_argument("--deadline", type=float, default=0, help="unix time after which no mutant is started (they are Untested)")
ap.add_argument("--watchdog-log", default="", help="kill log of scripts/watchdog.sh: a mutant whose test run saw a kill is a RunError, never Killed")
ap.add_argument("--stop-on-fail", action="store_true", help="xUnit.StopOnFail: a killed mutant stops at its first failing test")
ap.add_argument("--tests", default="", help="comma list: the kill set's test projects instead of the corpus + middleware ones (an opt-in module)")
ap.add_argument("--dirs", default="", help="comma list: the project directories to copy besides the test projects (default: AtlasPca, AtlasPca.AspNetCore)")
ap.add_argument("--baseline-secs", type=float, default=0, help="the unmutated oracle's solo run time, measured once per run by the oracle job (--oracle-only): the shard skips its own unmutated run")
ap.add_argument("--oracle-only", action="store_true", help="build the unmutated source, run the oracle once and write {\"secs\": <solo run time>} to --out (--mutants: an empty list)")
a = ap.parse_args()

src = os.path.abspath(a.src)
work = os.path.abspath(a.work or os.path.join(src, ".mutwork"))
TEST = "AtlasPca.Corpus.Tests"
# the kill set: the corpus project plus the Authorize / executor / middleware tests (they exercise Authorize.cs, Executor.cs, ...)
TESTS = a.tests.split(",") if a.tests else [TEST, "AtlasPca.AspNetCore.Tests"]
DIRS = a.dirs.split(",") if a.dirs else ["AtlasPca", "AtlasPca.AspNetCore"]
muts = json.load(open(a.mutants))
for m in muts:
    for k in ("file", "start", "end", "replacement"):
        if k not in m:
            sys.exit(f"mutant without '{k}': {json.dumps(m)[:200]}")

def copy_tree(dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    os.makedirs(dst)
    for d in dict.fromkeys([*DIRS, *TESTS]):
        shutil.copytree(os.path.join(src, d), os.path.join(dst, d), ignore=shutil.ignore_patterns("bin", "obj", "StrykerOutput", ".mutwork"))
    for f in ("global.json",):
        if os.path.exists(os.path.join(src, f)):
            shutil.copy(os.path.join(src, f), dst)

# every build and test run is private to its worker and leaves no server behind: sh() kills each run's process group when it ends, so a
# reused MSBuild node or a shared compiler server started by one worker's build could die under another worker's build (a false CompileError)
os.environ.update(MSBUILDDISABLENODEREUSE="1", DOTNET_CLI_USE_MSBUILD_SERVER="0", UseSharedCompilation="false")
TEST_ENV = dict(os.environ, DOTNET_GCHeapHardLimit="0xC0000000")
# normal verbosity + xUnit's long-running-test diagnostic: a run that times out names the test(s) that were still running
DIAG = ["xUnit.LongRunningTestSeconds=60", "xUnit.DiagnosticMessages=true"]
test_cmd = ["dotnet", "test", "-c", "Release", "--no-build", "--nologo", "--filter", a.filter, "--logger", "console;verbosity=normal"]
full_cmd = test_cmd + ["--"] + DIAG
test_cmd = test_cmd + ["--"] + (["xUnit.StopOnFail=true"] if a.stop_on_fail else []) + DIAG

LONG = re.compile(r"\[Long Running Test\]\s*'([^']+)'")
def running(out):
    """The tests xUnit reported as still running when the limit hit (first three, shortened)."""
    names = []
    for m in LONG.finditer(out or ""):
        n = m.group(1).replace("AtlasPca.Corpus.Tests.", "")
        if n not in names:
            names.append(n)
    return (" still running: " + "; ".join(names[:3])[:150]) if names else " no long-running test reported"

def build_all(w, extra):
    for t in TESTS:
        rc, out, _ = sh(["dotnet", "build", "-c", "Release", "--nologo", "-v", "q"] + extra, os.path.join(w, t))
        if rc != 0:
            return rc, out
    return 0, ""

def runerr_log(w):
    return os.path.join(w, "runerr.log")

HARD_SLACK = 300  # a test run is cut this long after --deadline: the job's hard limit is never reached
def cap(t):
    """The run limit t, cut to the time left before the hard stop (deadline + HARD_SLACK; at least 30 s)."""
    if not a.deadline:
        return t
    left = max(30, a.deadline + HARD_SLACK - time.time())
    return left if t is None else min(t, left)
hard_stop = lambda: bool(a.deadline) and time.time() >= a.deadline + HARD_SLACK - 5

def test_all(w, timeout=None, cmd=None, only=None):
    """Run every test project (only: {project: its selected test classes}, the other projects are not run); the first failure
    (or timeout) decides. OOM evidence goes to <w>/runerr.log (truncated first)."""
    total = 0.0
    open(runerr_log(w), "w").close()
    env = dict(TEST_ENV, PCA_RUNERR_LOG=runerr_log(w))
    for t in TESTS:
        c = cmd or test_cmd
        if only is not None:
            if t not in only:
                continue
            c = narrow(c, only[t])
        rc, out, secs = sh(c, os.path.join(w, t), timeout=cap(timeout), env=env)
        total += secs
        if rc != 0:
            return rc, out, total
    return 0, "", total

FAILED = re.compile(r"^\s*Failed (\S+?)(?:\(.*)? \[", re.M)
def failures(out):
    """{failed test -> its VSTest block}: the test's 'Failed' line up to the next one."""
    ms = list(FAILED.finditer(out))
    return {m.group(1): out[m.start(): ms[i + 1].start() if i + 1 < len(ms) else len(out)] for i, m in enumerate(ms)}

CLASS = re.compile(r"^[A-Za-z_][A-Za-z0-9_.+]*$")
def selection(m):
    """{test project: test classes} of the mutant's "cover" names (stryker-report.py: the tests that ran it under Stryker), or
    None (no usable name: the mutant goes straight to the full run)."""
    sel = {}
    for n in m.get("cover") or []:
        k = n.split("(", 1)[0].rsplit(".", 1)[0]
        t = next((t for t in TESTS if k.startswith(t + ".")), None)
        if t is None or not CLASS.match(k):
            return None
        sel.setdefault(t, set()).add(k)
    return {t: sorted(v) for t, v in sel.items()} or None

def narrow(cmd, classes):
    """cmd with its --filter cut down to the given test classes (the trailing dot: RefFrost never selects RefFrostDkg)."""
    i = cmd.index("--filter") + 1
    return cmd[:i] + [f"({cmd[i]})&({'|'.join('FullyQualifiedName~' + k + '.' for k in classes)})"] + cmd[i + 1:]

assert narrow(["t", "--filter", "Category!=Huge", "x"], ["N.A", "N.B"]) == ["t", "--filter", "(Category!=Huge)&(FullyQualifiedName~N.A.|FullyQualifiedName~N.B.)", "x"]
if TEST in TESTS:
    assert selection({"cover": [f"{TEST}.A.B(x: 1)", f"{TEST}.A.C", f"{TEST}.D.E"]}) == {TEST: [f"{TEST}.A", f"{TEST}.D"]}
    assert selection({"cover": [f"{TEST}.A.B", "Other.X.Y"]}) is None and selection({"cover": []}) is None and selection({}) is None
    assert selection({"cover": [f"{TEST}.A`1.B"]}) is None

def classify(w, rc, out, timeout):
    """Killed only when some test failed on its own assertion; RunError when the host crashed / aborted (no failed test) or
    every failed test is an OutOfMemoryException one (the heap cap, not a test, decided). Re-run without StopOnFail first, so
    an OOM test that stopped the run early cannot hide a later assertion failure."""
    fails = failures(out)
    oom = {l.split(" ", 1)[1].strip() for l in open(runerr_log(w)).read().splitlines() if l.startswith("OOM ")}
    if fails and not oom and not any("OutOfMemoryException" in b for b in fails.values()):
        return "Killed", next(iter(fails))[:200]
    if a.stop_on_fail:
        rc2, out2, _ = test_all(w, timeout, full_cmd)
        if rc2 is None:
            return "Timeout", f">{timeout}s (full re-run)" + running(out2)
        if rc2 == 0:
            return "RunError", "flaky: failed with StopOnFail, passed on the full re-run"
        fails = failures(out2)
        oom = {l.split(" ", 1)[1].strip() for l in open(runerr_log(w)).read().splitlines() if l.startswith("OOM ")}
        out = out2
    real = [t for t, b in fails.items() if "OutOfMemoryException" not in b and not any(t == o or t.startswith(o + ".") for o in oom)]
    if real:
        return "Killed", real[0][:200]
    if not fails:
        ol = out.split("\n")
        at = next((i for i, l in enumerate(ol) if re.search(r"(?i)test host process crashed|test run aborted|stack overflow|aborted", l)), None)
        crash = ol[at].strip() if at is not None else "no failed test"
        # the 200-character evidence cuts the test host's stderr off: print the whole crash block (the host's stderr follows the crash line)
        print("RunError output (" + w + "): " + "\n".join(ol[max(0, (at or 0) - 5): (at or 0) + 60] if at is not None else ol[-60:])[:8000], flush=True)
        return "RunError", ("crash: " + crash)[:200]
    return "RunError", ("OutOfMemoryException: " + ", ".join(sorted(fails)))[:200]

late = lambda: a.deadline and time.time() > a.deadline
if late():
    json.dump([dict(m, status="Untested", detail="deadline") for m in muts], open(a.out, "w"), indent=1)
    sys.exit(print(f"{len(muts)} mutant(s) Untested: the deadline passed before the one-by-one tests started", flush=True))
jobs = max(1, min(a.jobs, len(muts)))  # at least worker 0: its unmutated full run is the shard's oracle check
workers = [os.path.join(work, f"w{k}") for k in range(jobs)]
base_secs = []
def prepare(w):
    copy_tree(w)
    rc, out = build_all(w, [])
    if rc != 0:
        sys.exit(f"{w}: the unmutated source does not build:\n{out[-3000:]}")
    if w != workers[0]:
        return  # the same source as worker 0, which runs the unmutated oracle once (alone: the timing below is a solo one)
    if a.baseline_secs:
        base_secs.append(a.baseline_secs)  # measured and checked once for the whole run by the oracle job
        return
    rc, out, secs = test_all(w)
    if rc != 0:
        sys.exit(f"{w}: the oracle fails on the unmutated source:\n{out[-3000:]}")
    if os.path.getsize(runerr_log(w)):
        sys.exit(f"{w}: the unmutated source hits OutOfMemoryException under the heap cap:\n{open(runerr_log(w)).read()[:2000]}")
    base_secs.append(secs)
with ThreadPoolExecutor(jobs or 1) as ex:
    list(ex.map(prepare, workers))
if a.oracle_only:
    json.dump({"secs": max(base_secs or [0])}, open(a.out, "w"))
    sys.exit(print(f"unmutated oracle passed in {max(base_secs or [0]):.0f}s", flush=True))
# the baseline ran alone; a mutant runs beside jobs - 1 others on the same cores: the limit allows for that slowdown (as the
# old per-worker baselines, all run at once, did)
timeout = a.timeout or int(3 * jobs * max(base_secs or [60]) + 60)
print(f"{len(muts)} mutant(s), {jobs} worker(s), baseline {max(base_secs or [0]):.0f}s, timeout {timeout}s", flush=True)

def offset(lines, line, col):
    return sum(len(x) + 1 for x in lines[: line - 1]) + col - 1

free = list(workers)
lock = threading.Lock()
done = [0]

# A mutant's covering tests (its first pass) get a limit from their MEASURED time on the unmutated source, run beside the same
# number of workers as the mutants are: 3x that + 30 s (Stryker's way: a mutant that makes its covering tests hang or crawl is
# detected, status Timeout). Without it every hanging mutant held a worker for the whole-oracle limit (3 x jobs x baseline + 60 s).
cover_limit = {}
def sel_key(sel):
    return json.dumps(sel, sort_keys=True)
def measure(sel):
    with lock:
        w = free.pop()
    try:
        rc, _, secs = test_all(w, timeout, only=sel)
        if rc == 0:
            cover_limit[sel_key(sel)] = min(timeout, int(3 * secs + 30))
    finally:
        with lock:
            free.append(w)
sels = {sel_key(s): s for s in map(selection, muts) if s}
if sels:
    with ThreadPoolExecutor(jobs or 1) as ex:
        list(ex.map(measure, sels.values()))
    print(f"covering-test limits measured for {len(cover_limit)}/{len(sels)} selection(s): max {max(cover_limit.values(), default=0)}s", flush=True)
def run(m, tmo=None, cover=None):
    tmo = tmo or timeout
    if late():
        return dict(m, status="Untested", detail="deadline")
    with lock:
        w = free.pop()
    try:
        p = os.path.join(w, m["file"])
        orig = open(p, encoding="utf-8").read()
        lines = orig.split("\n")
        s, e = offset(lines, m["start"]["line"], m["start"]["column"]), offset(lines, m["end"]["line"], m["end"]["column"])
        try:
            open(p, "w", encoding="utf-8").write(orig[:s] + m["replacement"] + orig[e:])
            rc, out = build_all(w, ["--no-restore"])
            if rc != 0:
                err = next((l.strip() for l in out.split("\n") if ": error " in l), "?")
                st, det = "CompileError", re.sub(r"\s*\[[^\]]*\.csproj\]$", "", err)[-200:]
            else:
                t_run = time.time()
                st = None
                sel = selection(m)
                if sel:
                    # first pass: only the test classes that ran this mutant under Stryker; a kill there is final, anything
                    # else (all passed, a timeout, a crash, no matching test) is decided by the full run below
                    ctmo = cover or min(tmo, cover_limit.get(sel_key(sel), tmo))
                    rc, out, secs = test_all(w, ctmo, only=sel)
                    if rc is None and not hard_stop():
                        # the covering tests hung or crawled: detected (final, no full run)
                        st, det = "Timeout", f">{ctmo}s (covering tests)" + running(out)
                    elif rc not in (0, None):
                        st, det = classify(w, rc, out, tmo)
                        if st != "Killed":
                            st = None
                if st is None:
                    rc, out, secs = test_all(w, tmo)
                    if rc is None and hard_stop():
                        st, det = "Untested", "hard stop"
                    elif rc is None:
                        st, det = "Timeout", f">{tmo}s" + running(out)
                    elif rc != 0:
                        st, det = classify(w, rc, out, tmo)
                    else:
                        st, det = "Survived", f"{secs:.0f}s"
        finally:
            open(p, "w", encoding="utf-8").write(orig)
        if st not in ("CompileError", "Untested"):
            st, det = reclassify(st, det, watchdog_hits(a.watchdog_log, w, t_run))
        r = dict(m, status=st, detail=det)
    finally:
        with lock:
            free.append(w)
            done[0] += 1
            n = done[0]
    print(f"[{n}/{len(muts)}] {r['status']:12} {m['file']}:{m['start']['line']} {m.get('mutatorName', '')}: {m['replacement'][:60]!r} | {r['detail'][:120]}", flush=True)
    return r

with ThreadPoolExecutor(jobs or 1) as ex:
    res = list(ex.map(run, muts))

# A Timeout of the parallel pass can be the workers starving each other (CPU and memory), not the mutant: run each one again
# ALONE, one worker at a time, with the limit taken from a solo baseline. Only a mutant that still times out stays a Timeout.
slow = lambda r: r["status"] == "Timeout" and "(covering tests)" not in r["detail"]  # a covering-test timeout has its own measured limit
if jobs > 1 and any(slow(r) for r in res):
    w0 = workers[0]
    # w0 still holds the last mutant's binaries (tests run --no-build): rebuild the restored source before timing it
    rc, out = build_all(w0, ["--no-restore"])
    solo = None
    if rc != 0:
        print(f"solo re-run SKIPPED, the unmutated source does not build: {out[-600:]}", flush=True)
    else:
        rc, out, secs = test_all(w0, 3 * int(max(base_secs or [60])) + 60)
        if rc == 0:
            solo = secs
        else:
            print(f"solo re-run SKIPPED, the unmutated oracle {'passed its limit' if rc is None else 'fails'} alone: {out[-600:]}", flush=True)
    if solo is not None:
        tmo2 = int(3 * solo + 60)  # solo run, no contention: the 3x margin is the real one
        free[:] = [w0]
        todo = [i for i, r in enumerate(res) if slow(r)]
        print(f"solo baseline {solo:.0f}s, serial re-run of {len(todo)} timed-out mutant(s), each at most {tmo2}s", flush=True)
        for n, i in enumerate(todo, 1):
            r = res[i]
            if late():
                print(f"solo re-run stopped at the deadline: {len(todo) - n + 1} left keep their first Timeout", flush=True)
                break
            print(f"solo {n}/{len(todo)} start {r['file']}:{r['start']['line']} {r.get('mutatorName', '')}", flush=True)
            m = {k: v for k, v in r.items() if k not in ("status", "detail")}
            r2 = run(m, tmo2)
            print(f"solo {n}/{len(todo)} end   {r2['status']} {r2['detail'][:100]}", flush=True)
            res[i] = r2 if r2["status"] != "Untested" else r
# A covering-test Timeout is final in the parallel pass, but its limit (3x the selection's time + 30 s) was measured beside the other workers and
# is a few seconds long: on a shared runner one stall (a Windows scan, a descheduled test host) crosses it for a mutant that never loops (run
# 46341533520: OwnerOnly.cs:24, a POSIX-only block, timed out on Windows). Run each again ALONE with a solo-measured limit of the same shape: a
# real hang still times out (and needs its ledger proof), a stall does not.
cov = [i for i, r in enumerate(res) if r["status"] == "Timeout" and "(covering tests)" in r["detail"]]
if jobs > 1 and cov and not late():
    w0 = workers[0]
    rc, out = build_all(w0, ["--no-restore"])  # w0 still holds the last mutant's binaries
    if rc != 0:
        print(f"solo covering re-run SKIPPED, the unmutated source does not build: {out[-600:]}", flush=True)
    else:
        free[:] = [w0]
        print(f"serial re-run of {len(cov)} covering-test timeout(s), each at a limit measured alone", flush=True)
        # every selection is timed on the UNMUTATED build before any mutant is built: a mutant's run leaves its binaries in w0, and timing a
        # later selection on them would run the mutated tests (run 46444420345: "the unmutated covering tests fail alone" for a mutant that was then never re-run)
        solo_limit = {}
        for i in cov:
            sel = selection(res[i])
            if sel_key(sel) in solo_limit:
                continue
            rc, _, secs = test_all(w0, timeout, only=sel)
            solo_limit[sel_key(sel)] = min(timeout, int(3 * secs + 30)) if rc == 0 else None
        for n, i in enumerate(cov, 1):
            r = res[i]
            if late():
                print(f"solo covering re-run stopped at the deadline: {len(cov) - n + 1} left keep their first Timeout", flush=True)
                break
            m = {k: v for k, v in r.items() if k not in ("status", "detail")}
            lim = solo_limit[sel_key(selection(m))]
            if lim is None:
                print(f"solo covering {n}/{len(cov)} SKIPPED, the unmutated covering tests do not pass alone", flush=True)
                continue
            r2 = run(m, cover=lim)
            print(f"solo covering {n}/{len(cov)} end   {r2['status']} {r2['detail'][:100]}", flush=True)
            res[i] = r2 if r2["status"] != "Untested" else r
json.dump(res, open(a.out, "w"), indent=1)
from collections import Counter
print(dict(Counter(r["status"] for r in res)), flush=True)
