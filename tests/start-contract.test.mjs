import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

// Execute the actual click handler against the helper's required request contract.
const source = readFileSync(new URL('../src/app.js', import.meta.url), 'utf8');
const handler = source.slice(source.indexOf('async function start()'), source.indexOf('\nfunction schedule()'));
for (const tab of ['continuous', 'quick', 'icmp']) {
  test(`${tab}: explicit Start sends consent and selected nodes to the helper`, async () => {
    const calls = [];
    const fields = {target:'cloudflare', interval:'15', timeout:'5000', workers:'4', duration:'1800'};
    const context = vm.createContext({
      busy:false, active:()=>false, conn:{kind:'helper'}, selected:new Set(['node A','node B']),
      tab:tab==='icmp'?'continuous':tab, draft:{mode:tab==='icmp'?'icmp':'https'}, $:id=>({value:fields[id]}), t:zh=>zh,
      api:async (path, request)=>{
        assert.equal(request.body.consent, true, 'helper rejects requests without explicit consent');
        calls.push({path, ...request});
      },
      pollHelper:async quick=>calls.push({quick}), render:()=>{},
      toast:message=>assert.fail(message), releaseLock:null,
    });
    await vm.runInContext(handler+'; start()', context);
    assert.equal(calls[0].path, tab==='quick'?'/api/stability/start':'/api/monitor/start');
    assert.equal(calls[0].body.mode, tab==='icmp'?'icmp':'https');
    assert.equal(calls[0].method, 'POST');
    assert.deepEqual(Array.from(calls[0].body.nodes), ['node A','node B']);
    assert.equal(calls[1].quick, tab==='quick');
    assert.equal(context.busy, false);
  });
}

test('implicit Start uses filtered order and caps a large scope without changing checkboxes', async () => {
  const matching = Array.from({length: 505}, (_, i) => "node " + (505 - i));
  const selected = new Set(), notices = [];
  let payload;
  await vm.runInNewContext(handler + '; start()', {
    busy:false, active:()=>false, conn:{kind:'helper'}, selected, filteredNames:()=>matching,
    tab:'quick', draft:{mode:'https'}, $:()=>({value:1}), t:(_,en)=>en,
    api:async (_,request)=>{ payload=request.body; }, pollHelper:async()=>{}, render:()=>{},
    toast:message=>notices.push(message), releaseLock:null
  });
  assert.deepEqual(Array.from(payload.nodes), matching.slice(0,500));
  assert.equal(selected.size,0);
  assert.ok(notices.some(message => message.includes('500')));
});
