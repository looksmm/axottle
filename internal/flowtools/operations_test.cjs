const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const test = require('node:test');
const source = readFileSync(join(__dirname, 'operations.js'), 'utf8');
const sandbox = vm.createContext({
  watchNativeRequests() {}, window: {addEventListener() {}}, document: {body: {}}, location: {pathname: '/login'},
  MutationObserver: class {observe() {}}, URLSearchParams
});
vm.runInContext(source, sandbox);
const {opsMayUpdate, opsObserved} = sandbox;
const agent = {node_id: 'ru', status: 'online', arch: 'amd64', agent_version: 'v1.3.9'};
const release = {version: 'v1.3.10', stale: false, assets: {amd64: {sha256: 'a'.repeat(64)}}};
test('queue only a newer verified stable release for an online node with an idle queue', () => {
  assert.equal(opsMayUpdate(agent, release, []), '');
  for (const [a,r,j] of [
    [{...agent,status:'offline'},release,[]], [agent,{...release,stale:true},[]],
    [agent,{...release,assets:{}},[]], [agent,{...release,version:'v1.3.8'},[]],
    [agent,{...release,version:'v1.3.9'},[]], [agent,{...release,version:'v1.3.10-beta.1'},[]],
    [agent, release, [{status:'in_progress'}]], [agent, release, undefined]
  ]) assert.notEqual(opsMayUpdate(a,r,j), '');
});
test('route health displays probe errors only for matching revision and sample', () => {
  const at='2026-12-07T10:00:00Z';
  const state={applied:{version_id:'active'},observed:{last_checked_at:at,freshness:'fresh',stale_after_seconds:60,status:'degraded',failure_cause:'upstream_egress'}};
  const health={last_checked_at:at,components:{active_revision:'active',attestation:{nodes:[{NodeName:'RU-5',VlessDial:{ok:false,error:'EOF'}}]}}};
  assert.match(opsObserved(state,health,Date.parse(at)),/RU-5 · EOF/);
  assert.match(opsObserved(state,health,Date.parse(at)+61000),/Устаревший/);
  assert.doesNotMatch(opsObserved(state,{...health,last_checked_at:'old'},Date.parse(at)),/EOF/);
  health.components.active_revision='draft';
  assert.doesNotMatch(opsObserved(state,health,Date.parse(at)),/EOF/);
});

test('fork upgrades use the reported package, independently of the upstream runtime',()=>{
  const now=Date.now(),state={package:{version:'2026.12.12'},runtime_version:'v1.3.23',last_poll:new Date(now).toISOString(),installed_manager:'2026.12.10'};
  assert.equal(sandbox.fleetDecision(state,now).install,true);
  for(const delta of [{installed_manager:''},{installed_manager:'2026.12.13'},{manager_target:'2026.12.12'},{last_poll:'invalid'},{last_poll:new Date(now-36*60000).toISOString()}]){
    assert.equal(sandbox.fleetDecision({...state,...delta},now).install,false);
  }
  assert.match(sandbox.fleetDecision({...state,installed_manager:'2026.12.12'},now).label,/подтверждена нодой/);
});
