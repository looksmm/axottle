const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const lib=vm.createContext({URL,structuredClone});
for(const f of ['listeners.js','ipv6.js'])vm.runInContext(fs.readFileSync(path.join(__dirname,f),'utf8'),lib);
const graphPath='/api/v1/connection-units/f/graph', first='/api/v1/node-groups/a',second='/api/v1/node-groups/b';
const ip=id=>'2001:db8::'+id;
function block(id,node){return {id,type:'transit_node',data:{assigned_node_ids:[node],advanced:{port:2053},unrelated:'keep'}};}
function setup(){
  const nodes=Array.from({length:7},(_,i)=>({id:String(i+1),name:'node '+(i+1)}));
  const graph={id:'graph',updated_at:'1',blocks:[{...block('entry','7'),type:'entry_node'}],edges:[]};
  const db=new Map([[graphPath,graph],['/api/v1/nodes',{nodes}]]),writes=[];
  for(const [j,gid] of ['a','b'].entries()){
    const ids=nodes.slice(j*3,j*3+3).map(n=>n.id),members=ids.map(node_id=>({node_id,enabled:true}));
    graph.blocks.push({id:gid,type:'transit_node',data:{node_group_id:gid}});
    graph.edges.push({id:'edge'+gid,source_block_id:'entry',target_block_id:gid});
    db.set('/api/v1/node-groups/'+gid,{name:gid,type:'transit',revision:4,flow_usage_count:1,policy:{},members,
      graph:{edges:[],blocks:ids.map(n=>block('member'+n,n))}});
  }
  for(const {id} of nodes){
    db.set('/api/v1/nodes/'+id+'/network',{node_id:id,availability:'ready',status:'ok',addresses:[{ip:ip(id),family:'v6',present:true}]});
    db.set('/api/v1/flow-tools/transit-dns/'+id,{host:id+'.example',addresses:['192.0.2.1',ip(id)]});
  }
  const read=async url=>structuredClone(db.get(url));
  const write=async(url,headers,body)=>{
    writes.push(url);const current=db.get(url);
    if(url===graphPath){assert.equal(headers['X-Axottle-Graph-Stamp'],'graph@1');db.set(url,{...current,...body,updated_at:'2'});return;}
    assert.equal(body.expected_revision,current.revision);db.set(url,{...current,...structuredClone(body),revision:current.revision+1});
  };
  const ctx=()=>lib.inspectTransit('f','',read);
  return {db,read,write,writes,ctx};
}

test('two pools of six exits save once per pool, confirm readback and restore the original settings',async()=>{
  const {ctx,db,read,write,writes}=setup(),original=structuredClone(db.get(first).graph.blocks);
  const c=await ctx(),p=await lib.validateTransit(c,'enable');
  assert.equal(p.rows.length,6);assert.ok(p.rows.every(r=>r.change&&!r.issue));
  const progress=[];assert.equal(await lib.saveTransit(c,p,read,write,n=>progress.push(n)),6);
  assert.deepEqual(progress,[3,6]);assert.deepEqual(writes,[first,second]);
  const after=await ctx();assert.ok((await lib.validateTransit(after,'enable')).rows.every(r=>!r.change&&!r.issue));
  const undo=await lib.validateTransit(after,'restore');await lib.saveTransit(after,undo,read,write,()=>{});
  assert.deepEqual(db.get(first).graph.blocks,original);
});

test('one bad AAAA prevents all writes, drained nodes and unrelated edges are excluded',async()=>{
  const {ctx,db,read,write,writes}=setup();
  db.get(second).members[2].drained=true;db.get('/api/v1/flow-tools/transit-dns/4').addresses.push(ip(8));
  const c=await ctx(),p=await lib.validateTransit(c,'enable');
  assert.equal(p.rows.length,5);assert.match(p.rows.find(r=>r.id==='4').issue,/AAAA/);
  await assert.rejects(lib.saveTransit(c,p,read,write,()=>{}));assert.deepEqual(writes,[]);
  const edge=await lib.inspectTransit('f','edgea',read);assert.equal(edge.rows.length,3);
  db.get(first).protected=true;await assert.rejects(ctx(),/редактируемый пул/);
});
test('failed second pool reports confirmed first pool and retry writes only the remainder',async()=>{
  const {ctx,read,write,writes}=setup(),c=await ctx(),p=await lib.validateTransit(c,'enable'),progress=[];
  await assert.rejects(lib.saveTransit(c,p,read,async(...args)=>{
    if(args[0]===second)throw Error('offline');await write(...args);
  },n=>progress.push(n)),/offline/);
  assert.deepEqual(progress,[3]);
  const retry=await ctx(),next=await lib.validateTransit(retry,'enable');
  await lib.saveTransit(retry,next,read,async(...args)=>{await write(...args);throw Error('response lost');},()=>{});
  assert.deepEqual(writes,[first,second]);
});
test('single-node branches write the graph once and preserve access and egress',async()=>{
  const {ctx,db,read,write,writes}=setup(),graph=db.get(graphPath);
  const targets=graph.blocks.slice(1);
  targets.forEach((b,i)=>Object.assign(b,block(b.id,String(i+1))));
  graph.blocks.push({id:'internet',type:'internet',data:{domainStrategy:'UseIPv4'}});
  const fork=await ctx(),p=await lib.validateTransit(fork,'enable');
  await lib.saveTransit(fork,p,read,write,()=>{});assert.deepEqual(writes,[graphPath]);
  const after=db.get(graphPath);assert.deepEqual(after.blocks[0],graph.blocks[0]);assert.deepEqual(after.blocks[3],graph.blocks[3]);
  assert.equal(after.blocks[1].data.unrelated,'keep');assert.equal(after.blocks[2].data.address,ip(2));
});
test('ambiguous address requires explicit choice, conflicting proposed listeners are detected before save',async()=>{
  const {ctx,db}=setup(),graph=db.get(graphPath),node=db.get('/api/v1/nodes/1/network');
  node.addresses.push({ip:ip(9),family:'v6',present:true});
  graph.blocks.slice(1).forEach(b=>Object.assign(b,block(b.id,'1')));
  const c=await ctx();
  assert.ok((await lib.validateTransit(c,'enable')).rows.every(r=>r.issue?.includes('Выберите')));
  assert.ok((await lib.validateTransit(c,'enable',new Map([['a',ip(9)],['b',ip(9)]]))).rows.every(r=>r.issue?.includes('2053')));
  assert.ok((await lib.validateTransit(c,'enable',new Map([['a',ip(1)],['b',ip(9)]]))).rows.every(r=>r.change&&!r.issue));
});
test('a concurrent pool edit stops a queued write and retry shows fresh state',async()=>{
  const {ctx,db,read,write,writes}=setup(),c=await ctx(),p=await lib.validateTransit(c,'enable');
  db.get(first).revision++;
  await assert.rejects(lib.saveTransit(c,p,read,write,()=>{}),/изменился/);assert.deepEqual(writes,[]);
});
test('restoring wildcard bindings checks both address families',()=>{
  assert.equal(lib.transitOverlap('::',true,'0.0.0.0',false),false);
  assert.equal(lib.transitOverlap('::',false,'192.0.2.1',false),true);
  assert.equal(lib.transitOverlap('192.0.2.1',false,'0.0.0.0',false),true);
  assert.equal(lib.transitOverlap(ip(1),true,ip(2),true),false);
});
test('transient reads retry once and persistent failures explain the affected resource in Russian',async()=>{
  lib.AbortSignal=AbortSignal;
  let calls=0;
  const read=async()=>++calls===1?{status:503}:{ok:true,json:async()=>({ok:true})};
  const result=await lib.readTransit('/api/v1/nodes','test',()=>true,read,async()=>{});
  assert.equal(result.ok,true);assert.equal(calls,2);
  calls=0;
  await assert.rejects(lib.readTransit('/api/v1/nodes','test',()=>true,async()=>{calls++;throw Error('signal timed out');},async()=>{}),/список нод. Панель временно не отвечает/);
  assert.equal(calls,2);
  calls=0;
  await assert.rejects(lib.readTransit('/api/v1/nodes','test',()=>true,async()=>{calls++;return {status:403};},async()=>{}),/Недостаточно прав/);
  assert.equal(calls,1);
});
