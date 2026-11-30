#!/usr/bin/env python3
"""One shard's Stryker.NET result -> the shard report inputs, in two steps around stryker-isolate.py.

  collect: python3 stryker-report.py collect --scope <scope.json> [--report <mutation-report.json>] [--carried <json>]
                                             [--runerr-log <file>] --all <all.json> --retest <retest.json> [--cost <cost.json>] [--classes <classes.json>]
     Every IN-SCOPE mutant of the Stryker report (scope.json from stryker-spans.py; line numbers of the original file: the
     shard's `// Stryker ...` directive lines are dropped again), plus the carried baseline mutants of a targeted run (a
     mutant Stryker reported again wins). retest.json = the mutants stryker-isolate.py must test one by one:
       - a CompileError not yet tested alone: Stryker compiles all mutants into one assembly and, when one breaks the build,
         rolls back every mutant the error maps to, often a DIFFERENT, compilable mutant of the same statement. Those
         collateral mutants were never tested (a hidden Survived is possible), so each is built and tested alone;
       - every Survived / NoCoverage: Stryker runs coverage-analysis perTest (only the tests that cover a mutant; "all"
         ran the whole suite per mutant and a shard outgrew the 340-minute job limit), and per-test capture can
         mis-attribute coverage, so each survivor is confirmed alone against both full test projects (a carried one also
         because the tests changed since the baseline);
       - every Killed mutant whose killing test hit OutOfMemoryException under the heap cap during the Stryker run (the
         oracle's RunErrorProbe wrote "OOM <test>" to --runerr-log): it is re-tested alone, where a kill by the memory cap
         rather than an assertion becomes a RunError (an OOM line naming no test fails the shard: unattributable).
       (A test-host crash during the Stryker run is reported Timeout by Stryker, never Killed.)
  finish:  python3 stryker-report.py finish --all <all.json> [--isolated <isolated.json>] --sources <dotnet-pca root>
                                            --scope <scope.json> --counts <counts.json> --survivors <survivors.json>
                                            --baseline <baseline.json> --runerrors <run-errors.json> [--ledger <mutation-run-errors.json> --killed <killed.json>]
     Applies the isolated statuses, writes the shard's counts and survivors (Survived + NoCoverage + Untested, the
     mutants stryker-isolate.py's --deadline left unstarted, named "UNTESTED <mutant>" so no ledger entry matches; in the ledger's site
     format: mutant = '<Mutator>: <replacement>', line = the trimmed source line, occurrence) and the baseline the next
     targeted run of this shard starts from (sources, scope, every in-scope mutant with its status), and the RunError mutants
     (no assertion decided them: crash / OutOfMemoryException) for the merge job's run-error ledger check.

RE-TEST SHARDING: collect --piece <piece.json from stryker-spans.py> --piece-out <piece-N.json>. A shard cut into m pieces (stryker-pieces.py) gives every
piece the same Stryker pass; piece j re-tests, counts and lists (survivors, run errors, kills) only the mutants of rank r with r % m == j in the order
file, line, column, mutator, replacement, end, position, so every mutant is reported by exactly one piece. piece-N.json carries the group, j, m, the number of
in-scope mutants, the number owned and a digest of the Stryker pass; piece-gate.mjs (merge job) fails unless all m pieces are present once and agree."""
import collections, json, os, re, sys

def opt(name, required=True):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    if required:
        sys.exit(f"stryker-report.py: {name} is required")
    return None

def key(m):
    return (m["file"], m["start"]["line"], m["start"]["column"], m["end"]["line"], m["end"]["column"], m["mutatorName"], m["replacement"])

cmd = sys.argv[1]
scope = json.load(open(opt("--scope")))
if cmd == "collect":
    out, rep = [], opt("--report", False)
    cover = {}  # id(record) -> the test names Stryker saw run the mutant (coveredBy + killedBy): stryker-isolate.py's first pass
    rl = opt("--runerr-log", False)
    oom = set()
    if rl and os.path.exists(rl):
        oom = {l[4:].strip() for l in open(rl).read().splitlines() if l.startswith("OOM ")}
        if "?" in oom:
            print(open(rl).read()[-4000:])
            sys.exit("an OutOfMemoryException during the Stryker run names no test: the kills cannot be told from run errors")
    if rep:
        d = json.load(open(rep))
        tname = {}
        for tf in (d.get("testFiles") or d.get("TestFiles") or {}).values():
            for t in tf.get("tests") or tf.get("Tests") or []:
                tname[str(t.get("id") or t.get("Id"))] = t.get("name") or t.get("Name") or ""
        def by_oom(m):
            kb = m.get("killedBy") or m.get("KilledBy")
            if kb is None:
                return True  # no attribution: test it alone
            return any(any(tname.get(str(i), "") == o or tname.get(str(i), "").startswith(o + "(") or tname.get(str(i), "").startswith(o + ".") for o in oom) for i in kb)
        for f, v in d["files"].items():
            m_ = re.search(r"(?:^|/)(AtlasPca(?:\.[A-Za-z]+)?/.*)$", f.replace("\\", "/"))
            rel = m_.group(1) if m_ else f
            if rel not in scope:
                # stryker-spans.py fenced every other file: none of its mutants may have been injected (compiled), only
                # skipped by the directive. The directories outside the plan (stryker-spans.py SKIP: generated, third-party,
                # build output) are never fenced.
                if not {"Generated", "Blst", "obj", "bin"} & set(rel.split("/")):
                    inj = [m for m in v["mutants"] if m.get("statusReason") != "Ignored via code comment."]
                    if inj:
                        sys.exit(f"{rel} is out of this shard's scope but {len(inj)} of its mutants were injected "
                                 f"(e.g. {inj[0]['status']}: {inj[0].get('statusReason')}): the file was not fenced")
                continue
            a, b = scope[rel]
            raw = v["source"].split("\n")
            keep = [i for i, l in enumerate(raw, 1) if not l.strip().startswith("// Stryker ")]
            orig = {r: j for j, r in enumerate(keep, 1)}
            for m in v["mutants"]:
                s, e = m["location"]["start"], m["location"]["end"]
                if s["line"] not in orig or not (a <= orig[s["line"]] <= b):
                    continue
                # an end on a directive line cannot happen (a directive line sits before a declaration, outside any
                # mutated node); map it to the next original line all the same
                el = orig.get(e["line"]) or orig[min(x for x in keep if x > e["line"])]
                out.append({"file": rel, "start": {"line": orig[s["line"]], "column": s["column"]},
                            "end": {"line": el, "column": e["column"]}, "mutatorName": m["mutatorName"],
                            "replacement": str(m.get("replacement", "")), "status": m["status"],
                            "isolated": False, **({"static": True} if m.get("static") else {}), **({"oom": True} if oom and m["status"] == "Killed" and by_oom(m) else {})})
                cover[id(out[-1])] = {tname.get(str(i), "") for i in (m.get("coveredBy") or []) + (m.get("killedBy") or [])} - {""}
    car = json.load(open(opt("--carried", False))) if opt("--carried", False) else []
    # an Ignored mutant of a fenced member (targeted mode) is the carried one; any other in-scope Ignored mutant (a Stryker
    # filter, not this shard's fencing) is tested alone like a survivor, never dropped
    ck = {key(m) for m in car}
    out = [m for m in out if not (m["status"] == "Ignored" and key(m) in ck)]
    seen = {key(m) for m in out}
    out += [m for m in car if key(m) not in seen]
    for i, m in enumerate(out):
        m["id"] = i
    # RE-TEST SHARDING (stryker-pieces.py): the pieces of one shard run the same Stryker pass and each re-tests / reports only the mutants whose rank
    # in the deterministic order (file, line, column, mutator, replacement, end, position) is j modulo m. needs[i] = the Stryker pass left mutant i to
    # a one-by-one test; the digest (identity, needs, and the verdict of every mutant that needs no re-test) is what the merge compares across pieces.
    pm = json.load(open(opt("--piece"))) if opt("--piece", False) else None
    needs = [(m["status"] == "CompileError" and not m.get("isolated")) or m["status"] in ("Survived", "NoCoverage", "Untested", "Ignored", "Timeout", "RunError") or bool(m.get("oom")) for m in out]
    if pm:
        order = sorted(range(len(out)), key=lambda i: (out[i]["file"], out[i]["start"]["line"], out[i]["start"]["column"], out[i]["mutatorName"],
                                                       out[i]["replacement"], out[i]["end"]["line"], out[i]["end"]["column"], i))
        for rank, i in enumerate(order):
            out[i]["own"] = rank % pm["m"] == pm["j"]
        import hashlib
        h = hashlib.sha256()
        for i in order:
            h.update(json.dumps([key(out[i]), needs[i], None if needs[i] else out[i]["status"]]).encode())
        json.dump(dict(pm, total=len(out), owned=sum(1 for m in out if m["own"]), digest=h.hexdigest()), open(opt("--piece-out"), "w"))
    # every Survived / NoCoverage too: per-test coverage can mis-attribute a test, so no survivor stands on it
    retest = [m for i, m in enumerate(out) if needs[i] and m.get("own", True)]
    # a carried Timeout or RunError is re-measured too: a deadline fix lives in a test file, so its member's source is unchanged and would never be re-mutated
    # a Timeout is re-run once alone at stryker-isolate.py's limit (3x the full-suite baseline + 60 s, at least double Stryker's
    # baseline + 60 s for the mutant's covering tests): a slow runner is decided there, only a second timeout needs a proof
    json.dump(out, open(opt("--all"), "w"))
    # stryker-isolate.py runs a retested mutant first against only the test classes that ran it under Stryker (a never-compiled
    # one: the classes that ran an in-scope mutant on its lines); only a kill stands on that pass, anything else goes on to both
    # full test projects. A mutant with no such test (Survived, NoCoverage, carried, or nothing ran its lines) goes straight to the full run.
    def near(m):
        lo, hi = m["start"]["line"], m["end"]["line"]
        return set().union(*(cover.get(id(x), set()) for x in out if x["file"] == m["file"] and x["start"]["line"] <= hi and x["end"]["line"] >= lo))
    # A Survived one already passed its covering tests under Stryker: re-running them first would only repeat that.
    retest = [dict(m, cover=[] if m["status"] in ("Survived", "NoCoverage") else sorted(cover.get(id(m)) or (near(m) if m["status"] in ("CompileError", "Ignored") else set()))) for m in retest]
    stat = collections.Counter(m["file"] for m in out if m.get("static"))
    print(f"static mutants (Stryker: executed while a static initializer ran; tested apart from the others): {sum(stat.values())}", dict(stat), flush=True)
    json.dump(retest, open(opt("--retest"), "w"))
    c = collections.Counter(m["status"] for m in out)
    if opt("--classes", False):
        # the test classes that ran any in-scope mutant: the next run's Stryker pass runs only these (finish adds the classes whose
        # test killed a mutant alone); a mutant they do not kill is still re-run against both full test projects
        json.dump(sorted({n.split("(", 1)[0].rsplit(".", 1)[0] for v in cover.values() for n in v}), open(opt("--classes"), "w"))
    if opt("--cost", False):
        # what this shard costs, for re-sharding (stryker-spans.py PLAN): every survivor / NoCoverage is one full-suite run alone
        json.dump({"stryker": dict(c), "retest": dict(collections.Counter(m["status"] for m in retest)),
                   "first_pass": sum(1 for m in retest if m["cover"])}, open(opt("--cost"), "w"))
    print(f"{len(out)} in-scope mutant(s) ({sum(1 for m in out if m.get('carried'))} carried): {dict(c)}; "
          f"{len(retest)} to test one by one", flush=True)
elif cmd == "finish":
    allm = json.load(open(opt("--all")))
    iso = opt("--isolated", False)
    if iso and os.path.exists(iso):
        byid = {r["id"]: r for r in json.load(open(iso))}
        for m in allm:
            r = byid.get(m["id"])
            if r is not None:
                m["status"], m["isolated"], m["detail"] = r["status"], True, r.get("detail", "")
    srcdir = opt("--sources")
    srcs = {}
    def src(rel):
        if rel not in srcs:
            srcs[rel] = open(os.path.join(srcdir, rel), encoding="utf-8").read().split("\n")
        return srcs[rel]
    c, surv, rerr = collections.Counter(), [], []
    # the run-error gate (run-error-gate.mjs) accepts a ledger entry with fewer errored occurrences than it covers only when the rest were KILLED
    # in this run (after the isolate's re-classification: a crash, watchdog kill or OOM is never Killed). Count those kills per ledger key.
    led_path = opt("--ledger", False)
    led_keys = set()
    if led_path and os.path.exists(led_path):
        led_keys = {(e["file"], e["mutant"], e["line"].strip(), e.get("occurrence") or 1) for e in json.load(open(led_path))}
    led_files = {k[0] for k in led_keys}
    killed = collections.Counter()
    for m in sorted(allm, key=lambda m: (m["file"], m["start"]["line"], m["start"]["column"], m["mutatorName"], m["replacement"])):
        if not m.get("own", True):
            continue  # another piece of this shard owns it and reports it (stryker-pieces.py)
        c[m["status"]] += 1
        # a Timeout is decided by no test either (BRIEF "Timeouts are not kills by themselves"): it needs a ledger entry
        # proving the mutant itself loops or allocates without bound, exactly like a RunError
        if m["status"] in ("RunError", "Timeout"):
            lines, ln = src(m["file"]), m["start"]["line"]
            occ = [i + 1 for i, l in enumerate(lines) if l.strip() == lines[ln - 1].strip()].index(ln) + 1
            ev = m.get("detail", "") if m["status"] == "RunError" else "timeout: " + (m.get("detail") or m.get("statusReason") or "over the time limit")
            rerr.append({"crate": "dotnet-pca", "file": m["file"], "mutant": f"{m['mutatorName']}: {' '.join(m['replacement'].split())[:160]}",
                         "line": lines[ln - 1].strip(), "occurrence": occ, "lineno": ln, "evidence": ev})
        if m["status"] == "Killed" and m["file"] in led_files:
            lines, ln = src(m["file"]), m["start"]["line"]
            occ = [i + 1 for i, l in enumerate(lines) if l.strip() == lines[ln - 1].strip()].index(ln) + 1
            k = (m["file"], f"{m['mutatorName']}: {' '.join(m['replacement'].split())[:160]}", lines[ln - 1].strip(), occ)
            if k in led_keys:
                killed[k] += 1
        if m["status"] in ("Survived", "NoCoverage", "Untested", "Ignored"):
            lines, ln = src(m["file"]), m["start"]["line"]
            rep = " ".join(m["replacement"].split())[:160]
            occ = [i + 1 for i, l in enumerate(lines) if l.strip() == lines[ln - 1].strip()].index(ln) + 1
            # an Untested mutant (time budget) is listed under a name no ledger entry can carry: it always fails the merge
            pre = "UNTESTED " if m["status"] in ("Untested", "Ignored") else ""
            surv.append({"crate": "dotnet-pca", "file": m["file"], "mutant": f"{pre}{m['mutatorName']}: {rep}",
                         "line": lines[ln - 1].strip(), "occurrence": occ, "lineno": ln})
    # every in-scope mutant a compile error = the shard tested nothing (a directive / filter problem): a tool failure. No in-scope
    # mutant at all is a span with nothing Stryker mutates (declarations, constants: SafeRegex.cs lines 1..20): a fence that
    # also covered the span would report its mutants as Ignored, which are counted and tested alone above
    if not c:
        print("the shard's lines hold no mutant: nothing to test", flush=True)
    elif not any(c[x] for x in ("Killed", "Survived", "Timeout", "NoCoverage", "RunError")):
        sys.exit(f"no mutant was tested: {dict(c)}")
    json.dump(dict(c), open(opt("--counts"), "w"))
    json.dump(surv, open(opt("--survivors"), "w"), indent=1)
    json.dump(rerr, open(opt("--runerrors"), "w"), indent=1)
    kp = opt("--killed", False)
    if kp:
        json.dump([{"file": k[0], "mutant": k[1], "line": k[2], "occurrence": k[3], "count": n} for k, n in sorted(killed.items())], open(kp, "w"), indent=1)
    base = {"scope": scope, "sources": {rel: "\n".join(src(rel)) for rel in scope},
            "mutants": [{k: m[k] for k in ("file", "start", "end", "mutatorName", "replacement", "status", "isolated")} for m in allm]}
    if opt("--classes", False) and os.path.exists(opt("--classes")):
        cls = set(json.load(open(opt("--classes"))))
        cls |= {m["detail"].split("(", 1)[0].rsplit(".", 1)[0] for m in allm if m["status"] == "Killed" and m.get("isolated") and "." in m.get("detail", "")}
        base["classes"] = sorted(cls)
    if rerr:
        print(f"{len(rerr)} RunError / Timeout mutant(s) (no assertion decided them):", *(f"  {r['file']}:{r['lineno']} {r['mutant'][:80]} | {r['evidence'][:100]}" for r in rerr), sep="\n", flush=True)
    json.dump(base, open(opt("--baseline"), "w"))
    print(dict(c), len(surv), "survivor(s)", flush=True)
else:
    sys.exit("stryker-report.py collect|finish ...")
