const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const test=require('node:test');

test('configurator script exposes 3 modes and calls native configurator API on GET/PUT',async()=>{
  const calls=[];
  const ui=vm.createContext({
    project:()=>'proj-1',
    fetch:async(url,opt)=>{
      calls.push({url,opt});
      return {ok:true,status:200,json:async()=>({flow_id:'flow-1',mode:'server_balancer'})};
    }
  });
  vm.runInContext(readFileSync(join(__dirname,'configurator.js'),'utf8'),ui);
  const defs=vm.runInContext('cfgDefaults',ui);
  assert.equal(defs.length,3);
  assert.deepEqual(Array.from(defs,m=>m.id),['inject_hosts','inject_hosts_relays','server_balancer']);

  const got=await ui.cfgApi('flow-1');
  assert.equal(got.mode,'server_balancer');
  assert.equal(calls[0].url,'/api/v1/connection-units/flow-1/configurator');
  assert.equal(calls[0].opt.method,undefined);

  await ui.cfgApi('flow-1',{mode:'inject_hosts'});
  assert.equal(calls[1].url,'/api/v1/connection-units/flow-1/configurator');
  assert.equal(calls[1].opt.method,'PUT');
  assert.equal(calls[1].opt.body,JSON.stringify({mode:'inject_hosts'}));
});
