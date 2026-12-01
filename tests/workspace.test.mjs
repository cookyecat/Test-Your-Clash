import test from "node:test";
import assert from "node:assert/strict";
import {createDemo, demoSample} from "../src/demo.js";
import {compareNodes, filterNodeNames, healthBucket, leaves, probeStats, scopeSummary} from "../src/model.js";
import {dnsEvidence} from "../src/dns-view.js";

const now = Date.UTC(2026, 0, 1);
const rows = {
  fast: {ok: 10, fail: 0, mean: 35}, slow: {ok: 2, fail: 0, mean: 75},
  jitter: {ok: 9, fail: 1, mean: 15}, threshold: {ok: 4, fail: 1, mean: 25},
  streak: {ok: 98, fail: 2, mean: 40, streak: 2}, gap: {ok: 0, fail: 0},
  timeout: {ok: 0, fail: 4, mean: null}
};
const names = Object.keys(rows);
const get = name => {
  const row = rows[name], tested = row.ok + row.fail;
  return {...row, tested, loss: tested ? 100 * row.fail / tested : null};
};

test("health buckets include the 20% boundary, consecutive failures and gaps", () => {
  assert.deepEqual(names.map(n => healthBucket(get(n))), ["stable","stable","jitter","abnormal","abnormal","pending","abnormal"]);
  assert.deepEqual(filterNodeNames(names, "T", "abnormal", get), ["threshold","streak","timeout"]);
  assert.equal(healthBucket(probeStats({samples: [{state:"error"},{state:"skipped"}]})), "pending");
});
test("best node and aggregate failure use valid samples in the chosen scope", () => {
  const s = scopeSummary(names, get);
  assert.deepEqual(s.best, {name:"fast",mean:35});
  assert.deepEqual(s.counts, {stable:2,jitter:1,abnormal:3,pending:1});
  assert.equal(s.tested,131);
  assert.equal(s.loss,8 / 131 * 100);
  assert.equal(scopeSummary(["timeout","gap"],get).best,null);
});
test("reliability sorting ranks loss before latency, then pending nodes by name", () => {
  assert.deepEqual(names.toSorted((a,b) => compareNodes(a,b,"best",1,get)),
    ["fast","slow","streak","jitter","threshold","timeout","gap"]);
  assert.deepEqual(names.toSorted((a,b) => compareNodes(a,b,"issues",1,get)).slice(0,3),["timeout","threshold","streak"]);
  assert.deepEqual(["z","a"].sort((a,b) => compareNodes(a,b,"best",1,()=>get("gap"))),["a","z"]);
});
test("demo is reproducible and each node has 24 timestamped observations", () => {
  const {rows,proxies} = createDemo(now);
  assert.deepEqual(createDemo(now),createDemo(now));
  assert.equal(new Set(rows.map(r => r.name)).size,156);
  assert.equal(leaves(proxies).length,156);
  assert.equal(new Set(rows.map(row => proxies[row.name].type)).size,4);
  const profiles = [0,0,0,0];
  let gaps = 0;
  for (const row of rows) {
    assert.equal(row.samples.length,24);
    assert.equal(row.samples.at(-1).at,now);
    assert.ok(row.samples.every((s,i) => i === 0 || s.at > row.samples[i-1].at));
    assert.deepEqual(row.samples[0], demoSample(row.index,0,now - 23 * 15000));
    const {loss, skipped} = probeStats(row);
    const bucket = loss === 0 ? 0 : loss >= 3 && loss <= 12 ? 1 : loss >= 15 && loss <= 45 ? 2 : loss === 100 ? 3 : -1;
    assert.ok(bucket >= 0,row.name + " " + loss);
    profiles[bucket]++;
    gaps += skipped;
  }
  assert.ok(gaps > 0);
  assert.deepEqual(profiles,[101,31,16,8]);
});
test("demo snapshot resolves every group selection and all twelve connection chains", () => {
  const {proxies,snapshot} = createDemo(now);
  assert.equal(snapshot.schema,"network-dashboard/v1");
  assert.equal(snapshot.groups.length,5);
  assert.equal(snapshot.connections.length,12);
  for (const group of snapshot.groups) assert.ok(leaves(proxies,group.name).includes(group.selected));
  for (const {chains:[node,group]} of snapshot.connections) assert.equal(proxies[group].now,node);
  const graph = dnsEvidence(snapshot);
  assert.ok(graph.tunEnabled && graph.resolvers.length && graph.hijack.length);
  assert.ok(graph.branches.every(([,values]) => values.length));
});
