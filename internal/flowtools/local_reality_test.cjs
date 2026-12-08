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

test('opening a failed native preview costs no extra read and Fix requests the exact shown revision',async()=>{
  const workspace='proj',flow='bridge',requests=[],buttons=[];
  const details={textContent:'flow.reality_target_preflight_failed [::1]:2053',closest:()=>({})};
  const dialog={innerText:'План изменений',querySelectorAll:()=>[details],querySelector:()=>null,isConnected:true};
  const where=new URL('https://panel.test/new/connection-units/bridge');
  const lib=vm.createContext({Request,Response,URL,Headers,location:where,flowPath:/connection-units\/([\w-]+)/,
    project:()=>workspace,opsSchedule(){},document:{querySelectorAll:()=>[dialog]},diagStyle:'',diagText:'',
    element:(tag)=>{const e={setAttribute(){}};if(tag==='button')buttons.push(e);return e;},
    opsMount:(_owner,_kind,mount)=>mount({append(){},isConnected:true}),
    fetch:async(path,req)=>{
      requests.push([path,JSON.parse(req.body)]);
      return Response.json([{id:'job',state:'ready',name:'NE-1',changes:false}],{status:202});
    }});
  vm.runInContext(fs.readFileSync(path.join(__dirname,'local_reality.js'),'utf8'),lib);
  const issue={code:'flow.reality_target_preflight_failed',severity:'error',field:'reality.dest',block_id:'node',
    params:{probe_source:'panel',status:'tcp_failed',target:'[::1]:2053'}};
  const p={id:'plan',revision:'rev',bundle_id:flow,project_id:workspace,status:'failed',dns_preflight:{status:'ready'},
    firewall_preflight:{status:'ready'},reality_preflight:{status:'blocked'},issues:[issue]};
  const compile=()=>lib.watchLocalCompile('/api/v1/connection-units/bridge/compile',{method:'POST'},async()=>Response.json(p));
  await compile();lib.mountLocalReality(flow);
  assert.equal(buttons.length,1);assert.deepEqual(requests,[]);
  await buttons[0].onclick();
  assert.deepEqual(requests,[['/api/v1/flow-tools/local-reality/bridge/checks',{plan:'plan',revision:'rev'}]]);
  assert.equal(buttons[0].hidden,true);
  p.issues.push({code:'lint.critical'});
  await compile();lib.mountLocalReality(flow);assert.equal(buttons.length,1);
  p.issues=[{...issue,params:{...issue.params,target:'[::1]:70000'}}];
  await compile();lib.mountLocalReality(flow);assert.equal(buttons.length,1);
});
