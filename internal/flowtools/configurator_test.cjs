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

test('fingerprint saves independently, restores on failure and can be reset',async()=>{
  const writes=[];
  const data={mode:'inject_hosts',fingerprint:'chrome',fingerprints:['chrome','firefox','ios']};
  function element(tag,text='',classes=''){
    return {tag,textContent:text,classes,children:[],dataset:{},
      append(...nodes){this.children.push(...nodes)},
      replaceChildren(){this.children=[]},
      setAttribute(){},
      addEventListener(event,fn){this[event]=fn}
    };
  }
  const ui=vm.createContext({
    project:()=>'project',opsScope:()=>()=>true,element,
    fetch:async(url,opt)=>{
      if(opt.method==='PUT'){
        const patch=JSON.parse(opt.body);
        writes.push(patch);
        if(patch.fingerprint==='ios')return {ok:false,status:503,json:async()=>({error:'storage unavailable'})};
        Object.assign(data,patch);
      }
      return {ok:true,json:async()=>({...data})};
    }
  });
  vm.runInContext(readFileSync(join(__dirname,'configurator.js'),'utf8'),ui);
  const box=element('section');
  await ui.configuratorEditor(box,'flow');
  const select=box.children.find(el=>el.tag==='label').children.find(el=>el.tag==='select');
  const feedback=box.children.at(-1);
  assert.equal(select.value,'chrome');
  const change=async(value)=>{
    select.value=value;
    select.change();
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(select.disabled,false);
  };
  await change('firefox');
  assert.equal(select.value,'firefox');
  await change('ios');
  assert.equal(select.value,'firefox');
  assert.equal(feedback.dataset.error,'true');
  await change('');
  assert.equal(select.value,'');
  assert.equal(data.mode,'inject_hosts');
  assert.deepEqual(writes,[{fingerprint:'firefox'},{fingerprint:'ios'},{fingerprint:''}]);
});
