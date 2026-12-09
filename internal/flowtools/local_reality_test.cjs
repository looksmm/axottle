const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

test('fix only refreshes the reviewed preview; confirmation belongs to the native footer', async () => {
  const flow = 'bridge', workspace = 'project', listeners = {}, requests = [], timers = [];
  const footer = {textContent:'Подтвердить и применить', contains:el => el === footer};
  const dialog = {isConnected:true, contains:el => el === footer, querySelectorAll:() => [footer],
    addEventListener:(type,fn) => {listeners[type]=fn;}, removeEventListener() {}};
  const opener = {textContent:'Применить изменения', click() {
    this.preview = lib.watchLocalCompile(compile, {method:'POST'}, nativeCompile);
  }};
  const compile = '/api/v1/connection-units/bridge/compile';
  const base = {project_id:workspace, bundle_id:flow, id:'plan', revision:'revision'};
  const nativeCompile = async () => {requests.push('compile');return Response.json({...base,status:'failed'});};
  let now=100;
  const lib=vm.createContext({Request,Response,URL,Headers,location:new URL('https://panel.test/new/connection-units/bridge'),
    flowPath:/connection-units\/([\w-]+)/,project:()=>workspace,opsSchedule(){},performance:{now:()=>now},
    document:{querySelectorAll:()=>[opener]},setTimeout:fn=>timers.push(fn),
    fetch:async (url,options)=>{
      assert.equal(options.method,undefined);
      assert.equal(url,'/api/v1/flow-tools/local-reality/bridge/review?job=node-result');
      requests.push('review');
      return Response.json({...base,status:'compiled',issues:[]},{headers:{'X-Axottle-Review-Ms':'89000'}});
    }});
  vm.runInContext(fs.readFileSync(path.join(__dirname,'local_reality.js'),'utf8'),lib);
  const review = ()=>vm.runInContext('localReviewedPlan',lib);
  await lib.watchLocalCompile(compile,{method:'POST'},nativeCompile);
  await lib.presentLocalReview(review(),dialog,{id:'node-result',name:'NE-1'},()=>true);
  assert.equal((await (await opener.preview).json()).status,'compiled');
  assert.deepEqual(requests,['compile','review']);
  const attempt = {flow,workspace,dialog,id:'plan',revision:'revision'};
  const headers = new Headers();
  assert.equal(lib.attachLocalProof(attempt,headers).status,409);
  listeners.click({isTrusted:true,target:opener});
  assert.equal(lib.attachLocalProof(attempt,headers).status,409);
  listeners.click({isTrusted:true,target:footer});
  assert.equal(lib.attachLocalProof({...attempt,revision:'other'},headers).status,409);
  assert.equal(lib.attachLocalProof(attempt,headers),undefined);
  assert.equal(headers.get('X-Axottle-Local-Reality-Proof'),'node-result');
  assert.equal(lib.attachLocalProof(attempt,new Headers()).status,409);

  // Closing and reopening builds a new plan. Expiry returns the preview to
  // its ordinary blocked state, without sending an apply request.
  await lib.watchLocalCompile(compile,{method:'POST'},nativeCompile);
  assert.equal(review().proof,undefined);
  await lib.presentLocalReview(review(),dialog,{id:'node-result',name:'NE-1'},()=>true);
  now+=90000;
  listeners.click({isTrusted:true,target:footer});
  assert.equal(lib.attachLocalProof(attempt,new Headers()).status,409);
  timers.at(-1)();
  assert.equal((await (await opener.preview).json()).status,'failed');
  assert.deepEqual(requests,['compile','review','compile','review','compile']);
});

test('a preview checks each block once, even with an independent firewall blocker',async()=>{
  const workspace='proj',flow='bridge',requests=[],byHost=[];
  const hosts=['one','two','three'].map(block=>{
    const boxes=new Map();
    const host={dataset:{},querySelector:()=>boxes.get('nodeprobe')};
    const detail={dataset:{},textContent:'flow.reality_target_preflight_failed '+block+' [::1]:2053',closest:()=>host};
    byHost.push({host,boxes});
    return detail;
  });
  const dialog={innerText:'План изменений',querySelectorAll:q=>q.startsWith('li >')?hosts:[],isConnected:true};
  const jobs=['one','two','three'].map((block,i)=>({id:'job'+i,state:i?'planned_ready':'ready',name:block,block,
    target:{address:'[::1]:2053',sni:block+'.example'},changes:true}));
  const ctx=vm.createContext({Request,Response,URL,Headers,location:new URL('https://panel.test/new/connection-units/bridge'),
    flowPath:/connection-units\/([\w-]+)/,project:()=>workspace,opsSchedule(){},diagText:'',setTimeout(){},
    opsText(){},opsButton(){},opsActions(){},document:{querySelectorAll:()=>[dialog]},transitListeners:()=>[],
    opsMount(host,key,build){const prefix=key.split(':')[0];
      const boxes=byHost.find(v=>v.host===host).boxes;if(boxes.get(prefix)?.key===key)return;
      const box={key,setAttribute(){}};boxes.set(prefix,box);build(box);},
    fetch:async(path,o)=>{requests.push([path,o?.method]);return Response.json(jobs,{status:202});}});
  vm.runInContext(fs.readFileSync(path.join(__dirname,'local_reality.js'),'utf8'),ctx);
  const target=jobs.map(j=>({status:'tcp_failed',server_name:j.target.sni,target:j.target.address,block_ids:[j.block]}));
  const issues=jobs.map(j=>({code:'flow.reality_target_preflight_failed',severity:'error',field:'reality.dest',block_id:j.block,
    params:{probe_source:'panel',status:'tcp_failed',target:j.target.address}}));
  const p={id:'plan',revision:'rev',bundle_id:flow,project_id:workspace,status:'failed',dns_preflight:{status:'ready'},
    firewall_preflight:{status:'changes_required'},reality_preflight:{status:'blocked',targets:target},issues};
  await ctx.watchLocalCompile('/api/v1/connection-units/bridge/compile',{method:'POST'},async()=>Response.json(p));
  ctx.mountLocalReality(flow);ctx.mountLocalReality(flow);
  await new Promise(resolve=>setImmediate(resolve));ctx.mountLocalReality(flow);
  assert.deepEqual(requests,[['/api/v1/flow-tools/local-reality/bridge/checks','POST']]);
  assert.match(byHost[0].boxes.get('nodeprobe').textContent,/TLS 1.3/);
  assert.match(byHost[1].boxes.get('nodeprobe').textContent,/будет создан/);
  assert.match(byHost[2].boxes.get('nodeprobe').textContent,/будет создан/);
  assert.throws(()=>ctx.checkedJobs([jobs[0],jobs[0],jobs[2]],vm.runInContext('localReviewedPlan',ctx)));
  assert.match(ctx.localProbeLabel('n',{state:'tls_failed'},{}),/не установлено/);
});

test('resuming a saved preview can restore checks; an older read cannot displace a new compile',async()=>{
  const flow='bridge',project='workspace';
  const ctx=vm.createContext({Request,Response,URL,Headers,location:new URL('https://panel.test/new/connection-units/bridge'),
    flowPath:/connection-units\/([\w-]+)/,project:()=>project,opsSchedule(){}});
  vm.runInContext(fs.readFileSync(path.join(__dirname,'local_reality.js'),'utf8'),ctx);
  const base='/api/v1/connection-units/bridge/compile';
  const response=id=>Response.json({project_id:project,bundle_id:flow,id,revision:id});
  await ctx.watchLocalCompile(base+'-plan',{},async()=>response('first'));
  assert.equal(vm.runInContext('localReviewedPlan.id',ctx),'first');
  let finish;
  const older=ctx.watchLocalCompile(base+'-plan',{},()=>new Promise(resolve=>{finish=resolve;}));
  await ctx.watchLocalCompile(base,{method:'POST'},async()=>response('new'));
  finish(response('other'));await older;
  assert.equal(vm.runInContext('localReviewedPlan.id',ctx),'new');
});
