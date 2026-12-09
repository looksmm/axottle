const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const test=require('node:test');
const location=new URL('https://panel.example/new/nodes');
const ctx=vm.createContext({URL,Headers,Response,AbortController,setTimeout,clearTimeout,location});
vm.runInContext(readFileSync(join(__dirname,'node_polling.js'),'utf8'),ctx);
function tab(hidden=false){return Object.assign(new EventTarget(),{hidden,querySelector:()=>null});}
const tick=()=>new Promise(r=>setImmediate(r));
test('overlapping polls share live reads, scopes and writes invalidate in-flight results',async()=>{
  const ready=[]; const f=ctx.panelReads(()=>new Promise(resolve=>ready.push(resolve)),tab());
  const path='/api/v1/nodes', h=id=>({headers:{'X-Axottle-Project':id}});
  const a=f(path,h('a')), b=f(path,h('a')), c=f(path,h('b'));
  await tick();assert.equal(ready.length,2);
  ready[0](Response.json({n:1})); ready[1](Response.json({n:2}));
  for(const [req,n] of [[a,1],[b,1],[c,2]])assert.equal((await (await req).json()).n,n);
  const d=f(path,h('a'));await tick();assert.equal(ready.length,3);ready[2](new Response('',{status:403}));assert.equal((await d).status,403);
});
test('idle poll wakes on a mutation, active campaigns and foreground reads run immediately',async()=>{
  const calls=[],page=tab();let active=false;
  const f=ctx.panelReads(async(u,o)=>{calls.push(o.method||'GET');return Response.json({campaign:active?{}:null});},page);
  const url='/api/v1/agent/cloud-init-campaign';
  await f(url);const delayed=f(url);await tick();assert.equal(calls.length,1);
  active=true;await f(url,{method:'POST'});await delayed;await f(url);
  assert.deepEqual(calls,['GET','POST','GET','GET']);
});
test('cancelled waiter leaves other readers alive; a hidden refresh wakes when visible',async()=>{
  const page=tab(true),calls=[];
  const f=ctx.panelReads(async(_,o)=>{calls.push(o.signal);return Response.json([]);},page),u='/api/v1/health/summary';
  await f(u);
  const one=new AbortController(),a=f(u,{signal:one.signal}),b=f(u);
  one.abort();await assert.rejects(a,{name:'AbortError'});await tick();assert.equal(calls.length,1);
  page.hidden=false;page.dispatchEvent(new Event('visibilitychange'));await b;assert.equal(calls.length,2);assert.equal(calls[1].aborted,false);
});
test('opening a directory link cancels only the outstanding full list',async()=>{
  const page=tab();const controls=[];
  const f=ctx.panelReads(async(u,o)=>new Promise((resolve,reject)=>{
    controls.push({signal:o.signal,resolve});
    o.signal.addEventListener('abort',()=>reject(o.signal.reason),{once:true});
  }),page);
  const a=f('/api/v1/nodes'),b=f('/api/v1/nodes/one');await tick();
  page.dispatchEvent(new Event('axottle-directory-open'));
  await assert.rejects(a,{name:'AbortError'});assert.equal(controls[1].signal.aborted,false);
  controls[1].resolve(Response.json({}));await b;
});

test('only the navigation badge opts into a scoped monitoring snapshot',async()=>{
  const requests=[],page=tab(),f=ctx.panelReads(async(u,o)=>{requests.push([new Headers(o.headers).get('X-Axottle-Health-Poll'),o.referrerPolicy]);return Response.json({})},page);
  const scope={headers:{'X-Axottle-Project':'project'}};
  const source=location.pathname;
  try{
    await f('/api/v1/health/summary',scope);
    await f('/api/v1/health/incidents?since=24h&limit=100',scope);
    await f('/api/v1/health/incidents?since=24h&limit=500',scope);
    location.pathname='/new/health';
    await f('/api/v1/health/summary',scope);
    location.pathname=source;page.querySelector=()=>({});
    await f('/api/v1/health/summary',scope);
    assert.deepEqual(requests,[['1','origin'],['1','origin'],[null,undefined],[null,undefined],[null,undefined]]);
  } finally { location.pathname=source }
});
