#!/usr/bin/env python3
"""Re-test sharding of stryker-spans.py's PLAN: shard k becomes m pieces (the first keeps number k, the others are appended).

  python3 stryker-pieces.py <stryker-spans.py> <pieces.json: {"<shard>": <m>, ...}> [<comment for the new rows>]

Used for a shard whose cost sits in one-by-one tests of members that cannot be cut at a member declaration (stryker-reshard.py's limit). Every
piece lists the SAME entries, each marked "%j/m" (piece j of m, 0-based), runs the same Stryker pass over the same slice, and re-tests only the mutants
of rank r with r % m == j (stryker-report.py collect --piece); piece-gate.mjs makes the merge exact. A shard that already is a piece is not cut again."""
import ast, json, sys

spans, pj = sys.argv[1], json.load(open(sys.argv[2]))
src = open(spans).read()
i0 = src.index("PLAN = [")
i1 = src.index("\n]\n", i0) + 2
plan = ast.literal_eval(src[i0 + 7: i1])
out = {}
for k, m in sorted((int(a), b) for a, b in pj.items()):
    es = plan[k - 1]
    assert m > 1 and not any("%" in e for e in es), (k, es)
    plan[k - 1] = [f"{e}%0/{m}" for e in es]
    out[k] = [k] + list(range(len(plan) + 1, len(plan) + m))
    plan += [[f"{e}%{j}/{m}" for e in es] for j in range(1, m)]
row = lambda sh: "    [" + ", ".join(json.dumps(x) for x in sh) + "],"
body = src[i0: i1].split("\n")
at = [n for n, l in enumerate(body) if l.strip().startswith("[")]
assert len(at) == len(ast.literal_eval(src[i0 + 7: i1])), "one PLAN row per line"
for n, sh in zip(at, plan):
    body[n] = row(sh)
end = max(n for n, l in enumerate(body) if l.strip() == "]")
note = f"    # {sys.argv[3]}" if len(sys.argv) > 3 else "    # re-test pieces (stryker-pieces.py)"
body[end:end] = [note] + [row(sh) for sh in plan[len(at):]] if len(plan) > len(at) else []
open(spans, "w").write(src[:i0] + "\n".join(body) + src[i1:])
print(json.dumps({str(k): v for k, v in out.items()}))
