const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const lib=vm.createContext({URL,structuredClone,crypto:require('node:crypto').webcrypto});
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
test('a switch reads network evidence for just its bridge and writes only the selected pool member',async()=>{
  const {db,read,write,writes}=setup(),paths=[];
  const tracked=async path=>{paths.push(path);return read(path);};
  db.get(second).protected=true;
  const before=await lib.transitTopology('f','',tracked);
  assert.equal(before.rows.length,6);
  assert.ok(before.rows.find(r=>r.id==='4').problem);
  assert.ok(paths.every(p=>!p.includes('/network')&&!p.includes('transit-dns')));
  db.get('/api/v1/flow-tools/transit-dns/2').addresses=[];
  const siblings=structuredClone(db.get(first).graph.blocks.slice(1));
  const original=structuredClone(db.get(first).graph.blocks);
  const c=await lib.inspectTransit('f','edgea',tracked,'a/pool/member1');
  assert.deepEqual(paths.filter(p=>p.endsWith('/network')).sort(),['/api/v1/nodes/1/network','/api/v1/nodes/7/network']);
  const p=await lib.validateTransit(c,'enable');
  assert.equal(p.rows.length,1);assert.equal(p.rows[0].issue,undefined);
  await lib.saveTransit(c,p,tracked,write,()=>{});
  assert.deepEqual(writes,[first]);assert.deepEqual(db.get(first).graph.blocks.slice(1),siblings);
  const undo=await lib.inspectTransit('f','edgea',tracked,'a/pool/member1','restore');
  await lib.saveTransit(undo,await lib.validateTransit(undo,'restore'),tracked,write,()=>{});
  assert.deepEqual(db.get(first).graph.blocks,original);
});

test('manual IPv6 switches back only with a matching public IPv4 and preserves the transport',async()=>{
  const {db,read}=setup(),member=db.get(first).graph.blocks[0];
  Object.assign(member.data,{address:ip(1),sockopt:{v6only:true},transport:'grpc'});
  Object.assign(member.data.advanced,{listen:ip(1),sendThrough:ip(7)});
  // An old snapshot may already point at IPv6.
  member.data.axottle_transit_v1={address:ip(1),listen:ip(1),v6only:true,port:2053};
  const add=(id,v)=>db.get('/api/v1/nodes/'+id+'/network').addresses.push({ip:v,present:true,family:'v4'});
  add('1','10.0.0.1');add('1','1.1.1.1');add('7','8.8.8.8');
  const dns=db.get('/api/v1/flow-tools/transit-dns/1');
  const plan=async()=>lib.validateTransit(await lib.inspectTransit('f','edgea',read,'a/pool/member1','restore'),'restore');
  dns.addresses=['10.0.0.1'];assert.match((await plan()).rows[0].issue,/IPv4/);
  dns.addresses=['1.1.1.1'];const r=(await plan()).rows[0];
  assert.equal(r.issue,undefined);assert.equal(r.wanted.advanced.listen,'1.1.1.1');assert.equal(r.wanted.advanced.sendThrough,'8.8.8.8');
  assert.equal(r.wanted.transport,'grpc');assert.equal(r.wanted.advanced.port,2053);assert.equal(lib.transitUsesV6(r.wanted),false);
  assert.equal(r.wanted.axottle_transit_v1,undefined);
});

test('the switch shows IPv6 enabled only when the dial and listener agree',()=>{
  const data={address:ip(1),advanced:{listen:ip(1)},sockopt:{v6only:true}};
  assert.equal(lib.transitConfiguredV6(data),true);
  assert.equal(lib.transitConfiguredV6({...data,address:'node.example'}),false);
  assert.equal(lib.transitConfiguredV6({...data,advanced:{listen:ip(2)}}),false);
  assert.equal(lib.transitConfiguredV6({...data,sockopt:{v6only:false}}),false);
});

function pairedPools(){
  const env=setup(),{db,read}=env;
  const outer=db.get(first),inner=db.get(second);
  inner.members=[{node_id:'1',enabled:true}];
  inner.graph.blocks=[block('other','1')];
  for(const [pool,tag] of [[outer,'one'],[inner,'two']]){
    const d=pool.graph.blocks[0].data;
    Object.assign(d,{protocol:'vless',transport:'tcp',security:'reality',flow:'xtls-rprx-vision',
      reality:{dest:'1.example:443',serverNames:['1.example'],shortIds:[]},role:tag});
  }
  const pub=outer.graph.blocks[0].data;
  Object.assign(pub,{address:ip(1),sockopt:{v6only:true}});pub.advanced.listen=ip(1);
  for(const [id,address] of [['1','1.1.1.1'],['7','8.8.8.8']])
    db.get('/api/v1/nodes/'+id+'/network').addresses.push({ip:address,family:'v4',present:true});
  db.get('/api/v1/flow-tools/transit-dns/1').addresses=['1.1.1.1',ip(1)];
  async function prepare(side,mode){
    const c=await lib.inspectTransit('f','edge'+side,read,side==='b'?'b/pool/other':'a/pool/member1',mode);
    return [c,await lib.validateTransit(c,mode)];
  }
  return {...env,prepare};
}
test('both pool roles share a physical IPv6 socket, report enabled on either edge, and detach independently',async()=>{
  for(const detach of ['a','b']){
    const {db,read,write,writes,prepare}=pairedPools();
    const [ctx,plan]=await prepare('b','enable');
    assert.ok(plan.shared);assert.ok(plan.rows.every(r=>!r.issue));
    await lib.saveTransit(ctx,plan,read,write,()=>{});
    assert.deepEqual(writes,[second,first]);
    for(const edge of ['a','b']){
      const c=await lib.transitTopology('f','edge'+edge,read);
      const row=c.rows.find(r=>r.id==='1');assert.ok(lib.sharedRoles(row));
      const [_,again]=await prepare(edge,'enable');assert.ok(again.rows.every(r=>!r.change&&!r.issue));
    }
    const before=[first,second].map(path=>db.get(path).graph.blocks[0].data);
    assert.deepEqual(before.map(d=>d.advanced.listen),[ip(1),'::1']);
    assert.deepEqual(before.map(d=>d.reality.dest),['[::1]:2053','1.example:443']);
    assert.ok(before.every(d=>d.address===ip(1)&&d.advanced.port===2053&&d.advanced.sendThrough===ip(7)));
    assert.notEqual(before[0].reality.shortIds[0],before[1].reality.shortIds[0]);
    const [undo,undoPlan]=await prepare(detach,'restore');
    assert.ok(undoPlan.rows.every(r=>!r.issue));
    await lib.saveTransit(undo,undoPlan,read,write,()=>{});
    const after=[first,second].map(path=>db.get(path).graph.blocks[0].data);
    assert.deepEqual(after.map(d=>d.role),['one','two']);assert.ok(after.every(d=>d.reality.dest==='1.example:443'));
    assert.equal(after[detach==='a'?0:1].advanced.listen,'1.1.1.1');
    assert.equal(after[detach==='a'?1:0].advanced.listen,ip(1));
  }
});
test('failed paired update rolls back only the confirmed revision',async()=>{
  const {db,read,write,writes,prepare}=pairedPools(),original=structuredClone(db.get(second).graph);
  const [ctx,plan]=await prepare('b','enable');
  await assert.rejects(lib.saveTransit(ctx,plan,read,async(...args)=>{
    if(args[0]===first)throw Error('offline');await write(...args);
  },()=>{}),/offline/);
  assert.deepEqual(writes,[second,second]);assert.deepEqual(db.get(second).graph.blocks,original.blocks);
});
test('different services, ambiguous credentials and unpaired local listeners cannot claim a shared port',async()=>{
  for(const kind of ['different','ids','orphan','third']){
    const {db,prepare}=pairedPools(),a=db.get(first).graph.blocks[0],b=db.get(second).graph.blocks[0];
    if(kind==='different')b.data.reality.serverNames=['other.example'];
    if(kind==='ids'){a.data.reality.shortIds=['aa00'];b.data.reality.shortIds=['aa'];}
    if(kind==='orphan'){b.data.advanced.listen='::1';b.data.reality.serverNames=['other.example'];}
    if(kind==='third'){
      const graph=db.get(graphPath),other=block('third','1');
      other.data.advanced.listen=ip(1);graph.blocks.push(other);
    }
    const [ctx,p]=await prepare('b','enable');
    assert.ok(p.rows.some(r=>r.issue),kind);
    await assert.rejects(lib.saveTransit(ctx,p,async()=>{},async()=>assert.fail('write'),()=>{}));
  }
});

test('the canvas loads names without full node documents and preserves scoped inventory fallback',async()=>{
  const {db,read}=setup(),paths=[];
  const compact='/api/v1/flow-tools/node-directory',full='/api/v1/nodes';
  const scoped=async p=>{paths.push(p);return read(p)};
  db.set(compact,{rows:db.get(full).nodes.map(n=>({node_id:n.id,name:n.name}))});
  const ctx=await lib.transitTopology('f','',scoped);
  assert.equal(ctx.rows.length,6);assert.equal(ctx.names.get('7'),'node 7');
  assert.ok(paths.includes(compact));assert.ok(!paths.includes(full));
  for(const rows of [null,Array(1001).fill({node_id:'1',name:'A'})]){
    paths.length=0;db.set(compact,{rows});
    assert.equal((await lib.flowNodeNames(scoped)).get('7'),'node 7');
    assert.deepEqual(paths,[compact,full]);
  }
});

test('shared non-protected pools (flow_usage_count > 1) and single-node orphaned ::1 can toggle IPv6 cleanly',async()=>{
  const {db,read,write}=setup();
  const pool=db.get(first);
  pool.flow_usage_count=2;
  // Simulate GE-4/NE-2 orphaned ::1 on single node without peer on same port
  pool.graph.blocks[0].data.advanced.listen='::1';
  pool.graph.blocks[0].data.reality={dest:'1.example:443',serverNames:['1.example']};
  const ctx=await lib.inspectTransit('f','',read);
  const row=ctx.rows.find(r=>r.id==='1');
  assert.equal(row.problem,'');
  const plan=await lib.validateTransit(ctx,'enable');
  assert.equal(plan.rows.find(r=>r.id==='1').issue,undefined);
  assert.equal(plan.rows.find(r=>r.id==='1').wanted.advanced.listen,ip(1));
  const saved=await lib.saveTransit(ctx,plan,read,write,()=>{});
  assert.ok(saved>=1);
});
