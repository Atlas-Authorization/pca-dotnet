#!/usr/bin/env node
// Self-test of piece-gate.mjs with a fake shard of 3 re-test pieces (shards 10, 11, 12 over 8 in-scope mutants: ranks 0,3,6 / 1,4,7 / 2,5): the agreeing
// merge passes, and a missing piece, a duplicate owner, a disagreeing Stryker pass, wrong owned counts and a missing member report are each refused
// with the exact problem count.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const gate = path.join(path.dirname(fileURLToPath(import.meta.url)), 'piece-gate.mjs');
const mk = (n, j, over = {}) => ({ shard: n, group: 10, j, m: 3, members: [10, 11, 12], total: 8, owned: [3, 3, 2][j], digest: 'abc', ...over });
const good = [mk(10, 0), mk(11, 1), mk(12, 2)];
const solo = { shard: 20, group: 20, j: 0, m: 1, members: [20], total: 5, owned: 5, digest: 'x' };
const run = (list, extraDirs = []) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'piece-gate-'));
  list.forEach((p, i) => { const a = path.join(d, `shard-${i}`); fs.mkdirSync(a); fs.writeFileSync(path.join(a, `piece-${p.shard}.json`), JSON.stringify(p)); });
  const r = spawnSync('node', [gate, `--reports=${d}`], { encoding: 'utf8' });
  fs.rmSync(d, { recursive: true, force: true });
  return r;
};
const refuses = {
  'missing piece': [[good[0], good[2], solo], 'piece 1 of 3 is missing', 3],
  'duplicate owner': [[good[0], good[1], mk(12, 1, { owned: 2 }), solo], 'claimed by shards', 3],
  'two reports for one shard': [[...good, good[1]], 'two piece reports', 3],
  'pieces disagree on the Stryker pass': [[good[0], good[1], mk(12, 2, { digest: 'zzz' })], 'disagrees', 1],
  'owned counts are not the ranks of the piece': [[good[0], mk(11, 1, { owned: 4 }), good[2]], 'owns 4 mutant(s)', 2],
  'owned counts do not add up': [[good[0], good[1], mk(12, 2, { owned: 1 })], 'the pieces own 7', 2],
  'member without a report': [[mk(10, 0, { members: [10, 11, 12] }), mk(11, 1)], 'piece 2 of 3 is missing', 3],
};
let bad = 0;
const ok = run([...good, solo]);
if (ok.status !== 0 || !ok.stdout.includes('0 problem(s)')) { console.error(`agreeing merge must pass: ${ok.status}\n${ok.stdout}${ok.stderr}`); bad++; }
for (const [name, [list, text, problems]] of Object.entries(refuses)) {
  const r = run(list);
  if (r.status !== 1 || !r.stderr.includes(text) || !r.stdout.includes(`${problems} problem(s)`)) { console.error(`NOT refused as expected: ${name}: status ${r.status}, wanted "${text}" and ${problems} problem(s)\n${r.stdout}${r.stderr}`); bad++; }
  else console.log(`refused: ${name}`);
}
console.log(bad ? `${bad} control(s) failed` : `all ${Object.keys(refuses).length + 1} controls hold`);
process.exit(bad ? 1 : 0);
