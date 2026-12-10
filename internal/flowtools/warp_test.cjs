const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const test=require('node:test');
const lib=vm.createContext({URL,Request,Response,Date,opsDate:x=>x,location:{origin:'https://panel.test',href:'https://panel.test/new/nodes/n1',pathname:'/new/nodes/n1'}});
vm.runInContext(readFileSync(join(__dirname,'warp.js'),'utf8'),lib);
const path='/api/v1/nodes/n1/agent/tasks';
const init={method:'POST',body:JSON.stringify({kind:'warp.status',payload:{}})};
const where={node:'n1',path};
test('only the selected node native status read switches to task polling',()=>{
  assert.equal(lib.nativeWarpStatus(path+'/sync',init).node,'n1');
  for(const [u,body] of [[path+'/sync',{kind:'warp.install',payload:{}}],[path+'/sync',{kind:'warp.status',payload:{inspect_only:true}}],[path.replace('n1','n2')+'/sync',JSON.parse(init.body)],['https://other.test'+path+'/sync',JSON.parse(init.body)]]){
    assert.equal(lib.nativeWarpStatus(u,{...init,body:JSON.stringify(body)}),null);
  }
});
test('queue once, tolerate a lost read, preserve disconnected and mismatched results',async()=>{
  for(const node of ['n1','other']){
    const calls=[];
    const task={id:'tk_test',node_id:'n1',kind:'warp.status',status:'pending'};
    const send=async(url,o)=>{
      calls.push([url,o.method]);
      if(calls.length===1)return Response.json(task);
      if(calls.length===2)return new Response('',{status:503});
      return Response.json({...task,node_id:node,status:'succeeded',result:{installed:true,status:'disconnected'}});
    };
    const r=await (await lib.waitWarpStatus(send,init,where,async()=>{})).json();
    assert.equal(r.ok,node==='n1');
    assert.deepEqual(calls,[[path,'POST'],[path+'/tk_test','GET'],[path+'/tk_test','GET']]);
    if(r.ok)assert.equal(r.result.status,'disconnected');
  }
});
test('resolved verification supersedes install error only for the required services',()=>{
  const install={node_id:'n1',kind:'warp.install',status:'failed',error_message:'did not pass Cloudflare trace verification',payload:{with_psiphon:true},finished_at:'2026-12-07T17:10:00Z'};
  const status={node_id:'n1',kind:'warp.status',status:'succeeded',finished_at:'2026-12-07T17:20:00Z',result:{status:'connected',installed:true,psiphon:{connected:true}}};
  assert.equal(lib.warpInstallSummary([install,status],'n1'),null);
  assert.equal(lib.warpInstallSummary([install,{...status,node_id:'elsewhere'}],'n1').trace,true);
  assert.equal(lib.warpInstallSummary([install,{...status,payload:{inspect_only:true}}],'n1').trace,true);
});
test('a different proxy or backend cannot clear an installation failure',()=>{
  const failed={node_id:'n1',kind:'warp.install',status:'failed',error_message:'local WARP proxy port 40005 is unavailable',payload:{backend:'cloudflare_proxy',port:40005},finished_at:'2026-12-07T17:10:00Z'};
  const read={node_id:'n1',kind:'warp.status',status:'succeeded',finished_at:'2026-12-07T17:20:00Z',result:{backend:'cloudflare_proxy',status:'connected'}};
  assert.match(lib.warpInstallSummary([failed,read],'n1').text,/40005/);
  assert.notEqual(lib.warpInstallSummary([failed,{...read,result:{backend:'native_wireguard',status:'connected'}}],'n1'),null);
  assert.equal(lib.warpInstallSummary([failed,{...read,payload:{proxy_port:40005}}],'n1'),null);
});
test('explains WARP API block clearly in Russian',()=>{
  const apiFail={node_id:'n1',kind:'warp.install',status:'failed',error_message:'/usr/local/bin/axottle-warp-install.sh: exit status 1: warp-cli registration new failed (exit 1): Error: Failed to communicate with the WARP API',payload:{backend:'cloudflare_proxy',port:40000},finished_at:'2026-12-10T15:57:12Z'};
  const msg=lib.warpInstallSummary([apiFail],'n1')?.text||'';
  assert.match(msg,/api\.cloudflareclient\.com/);
  assert.match(msg,/РКН/);
});
