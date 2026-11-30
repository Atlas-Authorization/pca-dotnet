#!/usr/bin/env node
// The re-test-sharding gate (stryker-pieces.py, stryker-report.py collect --piece). A shard whose one-by-one tests are too slow for one job is cut
// into m pieces: every piece runs the same Stryker pass and re-tests, counts and lists only the mutants whose rank r in the shared order has
// r % m == j, so each mutant is reported by exactly one piece and the merge's counts, survivors, run-error lists and kill lists see it once. This gate
// makes that exact, failing closed: every group must have each piece 0..m-1 exactly once (a missing piece, or two pieces claiming one slot, fails),
// the pieces must agree on the group's member list, the number of in-scope mutants and the digest of the Stryker pass (identity, whether it left a
// one-by-one test, and the verdict of every mutant it decided), and the owned counts must be exactly the ranks r % m == j and add up to the total
// (so no rank is owned by none or by several). A piece report file with no group, or a member with no report, fails too.
import fs from 'node:fs';
import path from 'node:path';

const arg = (n) => process.argv.find((a) => a.startsWith(`--${n}=`))?.slice(n.length + 3);
const reports = arg('reports');
const found = [];
const walk = (d) => {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) { walk(p); continue; }
    const m = /^piece-(\d+)\.json$/.exec(e.name);
    if (m) found.push({ file: p, n: Number(m[1]), ...JSON.parse(fs.readFileSync(p, 'utf8')) });
  }
};
walk(reports);

let bad = 0;
const fail = (s) => { console.error(`::error::${s}`); bad++; };
const byShard = new Map();
for (const f of found) {
  if (byShard.has(f.n)) fail(`shard ${f.n}: two piece reports (${byShard.get(f.n).file} and ${f.file})`);
  byShard.set(f.n, f);
  if (f.shard !== f.n) fail(`${f.file}: names shard ${f.shard}, its file is piece-${f.n}`);
}
const groups = new Map();
for (const f of found) {
  if (!Number.isInteger(f.group) || !Number.isInteger(f.j) || !Number.isInteger(f.m) || f.m < 1 || f.j < 0 || f.j >= f.m || !Array.isArray(f.members)) { fail(`shard ${f.n}: malformed piece report`); continue; }
  if (!groups.has(f.group)) groups.set(f.group, []);
  groups.get(f.group).push(f);
}
let pieces = 0;
const owns = (total, m, j) => Math.max(0, Math.ceil((total - j) / m));
for (const [g, ps] of groups) {
  const ref = ps[0], m = ref.m;
  const want = [...ref.members].sort((a, b) => a - b);
  if (want.length !== m || want[0] !== g) fail(`group ${g}: member list ${want} does not hold ${m} pieces led by ${g}`);
  for (const p of ps) {
    if (p.m !== m || p.total !== ref.total || p.digest !== ref.digest || JSON.stringify([...p.members].sort((a, b) => a - b)) !== JSON.stringify(want))
      fail(`group ${g}: shard ${p.n} disagrees with shard ${ref.n} on the Stryker pass (pieces ${m}/${p.m}, mutants ${ref.total}/${p.total}, digest ${p.digest === ref.digest ? 'same' : 'differs'}, members)`);
  }
  for (let j = 0; j < m; j++) {
    const own = ps.filter((p) => p.j === j);
    if (own.length === 0) fail(`group ${g}: piece ${j} of ${m} is missing (shard ${want[j] ?? '?'}): its re-test ranks are owned by none`);
    if (own.length > 1) fail(`group ${g}: piece ${j} of ${m} is claimed by shards ${own.map((p) => p.n)}: its re-test ranks are owned by several`);
    for (const p of own) if (p.owned !== owns(ref.total, m, j)) fail(`group ${g}: piece ${j} owns ${p.owned} mutant(s), the ranks r % ${m} == ${j} of ${ref.total} are ${owns(ref.total, m, j)}`);
  }
  const sum = ps.reduce((a, p) => a + p.owned, 0);
  if (sum !== ref.total) fail(`group ${g}: the pieces own ${sum} mutant(s) in all, the Stryker pass has ${ref.total}`);
  for (const n of want) if (!byShard.has(n)) fail(`group ${g}: no piece report for member shard ${n}`);
  pieces += ps.length;
}
console.log(`${groups.size} shard group(s), ${pieces} piece report(s), ${bad} problem(s)`);
process.exit(bad ? 1 : 0);
