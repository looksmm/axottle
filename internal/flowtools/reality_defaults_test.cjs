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
