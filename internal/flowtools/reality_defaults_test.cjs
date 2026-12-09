const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const ctx=vm.createContext({});vm.runInContext(fs.readFileSync(path.join(__dirname,'reality_defaults.js'),'utf8'),ctx);
test('resolve a site only for the selected nodes, preferring their published deployment',()=>{
  const nodes=[{id:'a',name:'A',domain:'a.example'},{id:'b',name:'B',domain:'b.example'}];
  const site={node_id:'a',domain:'site.example',enabled:true};
  assert.equal(ctx.assignedSite(['A'],nodes,[site]),'site.example');
  assert.equal(ctx.assignedSite(['B'],nodes,[site]),'b.example');
  assert.equal(ctx.assignedSite(['A','B'],nodes,[site]),'');
  assert.equal(ctx.assignedSite(['A'],[...nodes,{...nodes[0],id:'c'}],[site]),'');
  assert.equal(ctx.assignedSite(['A'],nodes,[site,{...site,domain:'other.example'}]),'');
  assert.equal(ctx.assignedSite(['A'],nodes,[{...site,enabled:false}]),'a.example');
  for(const domain of ['192.0.2.1','[::1]','https://bad.example/x','*.example','site.example:8443'])
    assert.equal(ctx.realityDomain(domain),'');
});
test('native inputs carry defaults into the draft, keep manual values and preserve a loopback target',()=>{
  class Input{
    constructor(value){this.stored=value;this.events=[];this.dataset={};}
    get value(){return this.stored;}
    set value(next){this.stored=next;}
    dispatchEvent(e){this.events.push(e.type);}
  }
  ctx.HTMLInputElement=Input;ctx.Event=Event;
  const dest=new Input('www.microsoft.com:443'),sni=new Input('www.microsoft.com');
  const dialog={querySelector:q=>q.includes('field=dest')?dest:sni};
  const state={inventory:{nodes:[{name:'One',id:'1',domain:'one.example'},{name:'Two',id:'2',domain:'two.example'}],sites:[]},
    names:['One'],edited:new Set(),auto:{}};
  ctx.setSiteFields(dialog,state);
  assert.deepEqual([dest.value,sni.value],['one.example:443','one.example']);
  state.names=['Two'];ctx.setSiteFields(dialog,state);
  assert.deepEqual([dest.value,sni.value],['two.example:443','two.example']);
  dest.value='[::1]:2053';sni.value='custom.example';state.edited.add('sni');
  state.names=['One'];ctx.setSiteFields(dialog,state);
  assert.deepEqual([dest.value,sni.value],['[::1]:2053','custom.example']);
  assert.deepEqual(dest.events,['input','input']);
});

test('the initial Done button commits the selected deployment from the Servers tab',async()=>{
  let resolveSites,section='servers',cancelled=0,snapshot,commits=0;
  const names=['NE-1'];
  class Input{
    constructor(value){this.current=value;this.dataset={};}
    get value(){return this.current;}
    set value(v){this.current=v;}
    dispatchEvent(){}
  }
  const dest=new Input('www.microsoft.com:443'),sni=new Input('www.microsoft.com');
  const handlers={};
  const action=(text,cb,label)=>({textContent:text,isConnected:true,
    querySelector:()=>label?{textContent:label}:null,closest(){return this;},click:cb});
  const security=action('Защита2',()=>{section='security';},'Защита');
  const done=action('Готово',()=>{commits++;snapshot=[dest.value,sni.value];});
  const dialog={isConnected:true,addEventListener:(type,fn)=>{handlers[type]=fn;},
    querySelector:q=>section==='security'?(q.includes('field=dest')?dest:sni):null,
    querySelectorAll:q=>q==='button'?[security,done]:section!=='servers'?[]:names.map(name=>({
      querySelector:()=>({textContent:name}),classList:{contains:()=>true}
    }))};
  const sandbox=vm.createContext({HTMLInputElement:Input,Event,project:()=>'workspace',opsSchedule(){},
    requestAnimationFrame:cb=>queueMicrotask(cb),
    opsGet:key=>key==='nodes'?Promise.resolve({nodes:[{id:'one',name:'NE-1',domain:'node.example'}]}):
      new Promise(resolve=>{resolveSites=resolve;})});
  vm.runInContext(fs.readFileSync(path.join(__dirname,'reality_defaults.js'),'utf8'),sandbox);
  sandbox.observeRealityEditor(dialog);
  const event={target:done,preventDefault(){},stopImmediatePropagation(){cancelled++;}};
  const pending=handlers.click(event);
  await handlers.click(event); // A second click while discovery is pending must not save twice.
  assert.equal(cancelled,2);
  assert.equal(section,'servers');
  resolveSites({deployments:[{node_id:'one',domain:'video.example',enabled:true}]});
  await pending;
  assert.equal(commits,1);
  assert.deepEqual(snapshot,['video.example:443','video.example']);
});
