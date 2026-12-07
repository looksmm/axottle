const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const test=require('node:test');
const lib=vm.createContext({URL,structuredClone});
for(const file of ['listeners.js','ipv6.js'])vm.runInContext(readFileSync(join(__dirname,file),'utf8'),lib);
const ip='2001:db8:1::1', otherIP='2001:db8:2::1';

test('changing a pooled IPv6 listener detects another graph instance on the same node',async()=>{
  const member={id:'m',type:'transit_node',data:{assigned_node_ids:['ne'],advanced:{listen:ip,port:2053}}};
  const group={name:'Ordinary',members:[{node_id:'ne',enabled:true}],graph:{blocks:[member]}};
  const graph={blocks:['special','ordinary'].map(id=>({id,type:'transit_node',data:{node_group_id:id}}))};
  const check=address=>lib.draftIPv6Peer(graph,async()=>group,'special/pool/m','ne',address,2053);
  assert.equal(await check('2001:0db8:1:0::1'),'Ordinary');
  assert.equal(await check(otherIP),'');
  member.data.advanced.listen='::';assert.equal(await check(otherIP),'Ordinary');
  member.data.advanced.port=2054;assert.equal(await check(otherIP),'');
  member.data.advanced.port=2053;member.data.transport='kcp';assert.equal(await check(ip),'');
  member.data.transport='tcp';group.members[0].drained=true;assert.equal(await check(ip),'');
  group.members[0].drained=false;member.data.assigned_node_ids=['po'];assert.equal(await check(ip),'');
});

test('IPv6 changes an explicit IPv4 bind on the sender and restores it on undo',()=>{
  const data={advanced:{listen:'0.0.0.0',port:2053,sendThrough:'192.0.2.9'}};
  const network={availability:'ready',status:'ok',addresses:[
    {present:true,family:'v4',ip:'192.0.2.9'},{present:true,family:'v6',ip:otherIP}]};
  const next=lib.ipv6Fields(data,ip,[network]);
  assert.equal(next.advanced.sendThrough,otherIP);assert.equal(next.advanced.listen,ip);
  assert.equal(lib.restoreTransit(next).advanced.sendThrough,'192.0.2.9');
  next.advanced.sendThrough=ip;assert.equal(lib.restoreTransit(next).advanced.sendThrough,ip);
  assert.throws(()=>lib.ipv6Fields(data,ip,[]));
  assert.throws(()=>lib.ipv6Fields(data,ip,[network,network]));
  assert.equal(lib.ipv6Fields({advanced:{port:2053}},ip).advanced.sendThrough,undefined);
});

test('a shared-listener diagnostic names only the pair in the Engine lint issue',()=>{
  const rows=[
    {id:'a',tag:'i-a',node:'ne',listen:ip,port:2053},
    {id:'b',tag:'i-b',node:'ne',listen:ip,port:2053},
    {id:'c',tag:'i-c',node:'po',listen:ip,port:2053}
  ];
  const issue={block_id:'b',params:{lint_code:'NODE_LISTENER_CONFLICT'},message:'inbound "i-a"'};
  assert.deepEqual(Array.from(lib.conflictingTransitDraft({issues:[issue,issue]},rows),p=>Array.from(p,r=>r.id)),[['b','a']]);
  assert.equal(lib.conflictingTransitDraft({issues:[]},rows).length,0);
  rows[0].node='po';assert.equal(lib.conflictingTransitDraft({issues:[issue]},rows).length,0);
});
