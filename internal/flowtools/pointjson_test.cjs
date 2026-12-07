const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const test=require('node:test');
const ui=vm.createContext({});
vm.runInContext(readFileSync(join(__dirname,'pointjson.js'),'utf8'),ui);
test('Russian DIRECT keeps explicit blocks ahead of the preset and the default route last',()=>{
  const first={type:'field',ip:['geoip:private'],outboundTag:'block'};
  const last={type:'field',network:'tcp,udp',outboundTag:'proxy'};
  const cfg={dns:{queryStrategy:'UseIPv4'},routing:{rules:[first,last]},outbounds:[{tag:'DIRECT',protocol:'freedom'}]};
  ui.xjRussian(cfg);ui.xjRussian(cfg);
  assert.equal(cfg.routing.rules.length,4);assert.equal(cfg.routing.rules[0],first);assert.equal(cfg.routing.rules.at(-1),last);
  assert.equal(cfg.routing.rules[1].outboundTag,'DIRECT');assert.deepEqual(cfg.dns,{queryStrategy:'UseIPv4'});
});
test('a transit pool uses reachable entry hosts and preserves the existing gateway',()=>{
  const cfg={outbounds:[]},id='f',group={id:'g',points:['f','other']};
  assert.equal(ui.xjTransit(cfg,{id:'g',points:[id]},id).outboundTag,'proxy');
  assert.equal(ui.xjTransit(cfg,group,id).balancerTag,'flow-g');
  assert.equal(cfg.remnawave.addVirtualHostAsOutbound,true);
  assert.equal(cfg.remnawave.injectHosts[0].selectFrom,'NOT_HIDDEN');
  assert.deepEqual(Array.from(cfg.remnawave.injectHosts[0].selector.values),['other']);
  assert.equal(ui.xjTransit(cfg,{id:'g',points:['f','third']},id).balancerTag,'flow-g');
  assert.equal(cfg.routing.balancers.length,1);
  assert.deepEqual(Array.from(cfg.remnawave.injectHosts[0].selector.values),['third']);
  const dedicated={remnawave:{injectHosts:[{tagPrefix:'custom'}]}};
  assert.throws(()=>ui.xjTransit(dedicated,group,id));assert.equal(dedicated.remnawave.addVirtualHostAsOutbound,undefined);
});
