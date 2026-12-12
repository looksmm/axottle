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

test('one click applies a whole preset, saving and deleting do not publish or reload',async()=>{
  const requests=[];
  let reloads=0;
  const data={mode:'server_balancer',fingerprint:'',presets:[],recommended:{
    mode:'inject_hosts',fingerprint:'firefox',
    balancer_settings:{strategy:{type:'leastLoad',settings:{expected:2,maxRTT:'3s',tolerance:0.5}},
      pingConfig:{httpMethod:'HEAD',sampling:3,timeout:'5s',interval:'15s',destination:'https://test.example/path'}}
  }};
  function element(tag,text=''){
    return {tag,value:'',textContent:text,dataset:{},children:[],
      append(...children){this.children.push(...children)},
      replaceChildren(){this.children=[]},setAttribute(){},addEventListener(key,fn){this[key]=fn}
    };
  }
  const ui=vm.createContext({
    project:()=>'project',opsScope:()=>()=>true,element,flowButton:text=>element('button',text),
    window:{confirm:()=>true,location:{reload(){reloads++}}},
    fetch:async(url,opt)=>{
      assert.equal(url,'/api/v1/connection-units/f/configurator');
      if(opt.method==='PUT'){
        const {preset:p}=JSON.parse(opt.body);
        requests.push(p);
        if(p.action==='create')data.presets.push({...data.recommended,name:p.name});
        if(p.action==='delete')data.presets=[];
        if(['recommend','apply'].includes(p.action))Object.assign(data,data.recommended);
      }
      return {ok:true,json:async()=>({...data})};
    }
  });
  vm.runInContext(readFileSync(join(__dirname,'configurator.js'),'utf8'),ui);
  const root=element('section');
  await ui.configuratorEditor(root,'f');
  const all=el=>[el,...el.children.flatMap(all)];
  const click=async key=>{
    const button=all(root).find(e=>e.dataset.preset===key);
    assert.ok(button && !button.disabled);
    button.click();
    await new Promise(resolve=>setImmediate(resolve));
  };
  const input=all(root).find(e=>e.tag==='input');
  input.value='  Мой набор  ';
  input.input();
  await click('create');
  assert.equal(reloads,0);
  assert.equal(input.value,'');
  assert.ok(all(root).some(n=>n.textContent.includes('leastLoad')&&n.textContent.includes('15s')&&n.textContent.includes('firefox')));
  await click('apply');
  await click('update');
  await click('delete');
  assert.equal(reloads,1);
  await click('recommend');
  assert.equal(reloads,2);
  assert.deepEqual(requests,['create','apply','update','delete'].map(action=>({action,name:'Мой набор'})).concat({action:'recommend'}));
});
