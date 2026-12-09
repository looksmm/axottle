const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const test=require('node:test');
const lib=vm.createContext({URL,structuredClone});
vm.runInContext(readFileSync(join(__dirname,'listeners.js'),'utf8'),lib);
const address='2a0d:d940:b230:100b::1', source='2a04:bac0:2000:4a0::1';
function plan(port=2053,peerPort=port,neighbor=2053){
  const blocks=['ne','po'].map(id=>({id:'group/pool/'+id,type:'transit_node'}));
  const ports=[neighbor,port],remote=[neighbor,peerPort];
  const entry={body:{outbounds:[]},outbound_block_ids:{},outbound_node_ids:{}};
  const transit={body:{inbounds:[]},inbound_block_ids:{},inbound_node_ids:{}};
  for(const [i,node] of ['ne','po'].entries()){
    entry.body.outbounds.push({tag:'o'+node,protocol:'vless',settings:{vnext:[{port:remote[i]}]}});
    entry.outbound_block_ids['o'+node]=blocks[i].id;entry.outbound_node_ids['o'+node]=[node];
    transit.body.inbounds.push({tag:'i'+node,protocol:'vless',listen:address,port:ports[i]});
    transit.inbound_block_ids['i'+node]=blocks[i].id;transit.inbound_node_ids['i'+node]=[node];
  }
  return {resolved_graph_snapshot:{blocks},profiles:[entry,transit]};
}
const row=lib.transitListeners(plan())[1];
test('a pooled migration checks compiled peers and other members',()=>{
  assert.equal(lib.verifyPortPlan(plan(),plan(2054),row,2054),true);
  assert.equal(lib.verifyPortPlan(plan(),plan(2054,2053),row,2054),false);
  assert.equal(lib.verifyPortPlan(plan(),plan(2054,2054,2054),row,2054),false);
  const other=plan(2054);
  other.profiles[0].outbound_node_ids.opo=['ne'];
  assert.equal(lib.verifyPortPlan(plan(),other,row,2054),false);
});
test('scope a collision to the selected node and block',()=>{
  const t={free:false,owners:[{process:'rw-core',pid:91}],sockets:[{local_addr:':::2053'}]};
  assert.equal(lib.portMismatch(row,t,''),true);
  t.sockets=[{local_addr:'['+address+']:2053'}];
  assert.equal(lib.portMismatch(row,t,'flow.listener_port_conflict group/pool/ne ne'),false);
  assert.equal(lib.portMismatch(row,t,'flow.listener_port_conflict group/pool/po po'),true);
  assert.equal(lib.portMismatch(row,{...t,free:true},'flow.listener_port_conflict group/pool/po po'),false);
});
test('edit only a single assigned node in a private, unprotected pool',()=>{
  const graph={blocks:[{id:'group',data:{node_group_id:'g'}}]};
  const block={id:'po',type:'transit_node',data:{assigned_node_ids:['po'],advanced:{port:2053,listen:address}}};
  const group={id:'g',protected:false,flow_usage_count:1,members:[{node_id:'po',enabled:true}],graph:{blocks:[block]}};
  assert.equal(lib.editableTransit(graph,group,row),block);
  assert.throws(()=>lib.editableTransit(graph,{...group,flow_usage_count:2},row));
  assert.throws(()=>lib.editableTransit(graph,{...group,protected:true},row));
  assert.throws(()=>lib.editableTransit(graph,group,{...row,port:2054}));
  graph.blocks.push({...graph.blocks[0],id:'another'});
  assert.throws(()=>lib.editableTransit(graph,group,row));
});
test('only an exact incoming UFW rule verifies the source-specific IPv6 action',()=>{
  const r={from:source,to:address+' 2054/tcp',action:'ALLOW IN'};
  assert.equal(lib.exactUfwRule(r,source,address,2054),true);
  for(const change of [{from:'45.144.179.78'},{to:'2054/tcp (v6)'},{action:'DENY IN'},{to:address+' 2053/tcp'},{from:'Anywhere (v6)'}])
    assert.equal(lib.exactUfwRule({...r,...change},source,address,2054),false);
});
test('never substitutes an adjacent port for a configured transit port',()=>{
  assert.equal(lib.configuredTransitPort({},2053),2053);
  assert.equal(lib.configuredTransitPort({axottle_transit_v1:{port:2053}},2054),2053);
  for(const port of [null,undefined,0,65536,'2054'])
    assert.equal(lib.configuredTransitPort({axottle_transit_v1:{port}},443),443);
});
test('a lost apply response is reconciled against the request body, never the latest draft',()=>{
  const a={flow:'f',workspace:'p',id:'plan',revision:'r'};
  const u={id:'f',project_id:'p',active_version_id:'v'};
  const v={id:'v',bundle_id:'f',compile_plan_id:'plan',status:'applied',normalized_model:{compile_revision:'r'}};
  const match=(a,u,v)=>lib.submittedVersion(a,u,v,'f','p');
  assert.equal(match(a,u,v),true);
  for(const changed of [{flow:'other'},{workspace:'other'},{id:'other'},{revision:'other'}])
    assert.equal(match({...a,...changed},u,v),false);
  assert.equal(match(null,u,v),false);
  assert.equal(match(a,{...u,active_version_id:'old'},v),false);
  assert.equal(match(a,u,{...v,status:'failed'}),false);
  for(const error of ['','Технические деталиcodeflow.apply_failedmessageHTTP 503','Failed to fetch'])
    assert.equal(lib.ambiguousApply(error),true);
  for(const error of ['flow.listener_port_conflict','flow.apply_failed message access denied','HTTP 409'])
    assert.equal(lib.ambiguousApply(error),false);
});
test('Engine may recompile the submitted draft before committing its active version',()=>{
  const a={flow:'f',workspace:'p',id:'preview',revision:'r',ordinary:true,previous:'v35',draft:'d'};
  const u={id:'f',project_id:'p',active_version_id:'v36'};
  const v={id:'v36',bundle_id:'f',compile_plan_id:'rebuilt',status:'applied',
    normalized_model:{compile_revision:'r',source_draft_version_id:'d'}};
  const classify=(attempt=a,unit=u,version=v)=>lib.activeRevision(attempt,unit,version,'f','p');
  assert.equal(classify(),'recompiled');
  for(const delta of [{ordinary:false},{previous:'v36'},{previous:undefined},{draft:'other'}])
    assert.equal(classify({...a,...delta}),'same');
  for(const delta of [{revision:'another'},{flow:'other'},{workspace:'other'}])
    assert.equal(classify({...a,...delta}),'pending');
  assert.equal(classify(a,{...u,active_version_id:'v37'}),'pending');
  assert.equal(classify(a,u,{...v,status:'failed'}),'pending');
});

test('two sockets on one port retain separate ownership, including incomplete legacy evidence',()=>{
  let t={free:false,owners:[{process:'nginx',pid:18,socket_inode:'52'}],sockets:[
    {local_addr:'[::1]:2053',inode:'52'},
    {local_addr:'['+row.listen+']:2053',inode:'53'}]};
  assert.equal(lib.boundSocket(row,t).owners.length,0);
  assert.equal(lib.portMismatch(row,t,''),false);
  t.sockets[1].owners=[{process:'nginx',pid:18,socket_inode:'53'}];
  assert.equal(lib.portMismatch(row,t,''),true);
  assert.equal(lib.conflictLocation({error:{code:'flow.listener_port_conflict',block_id:row.id,params:{node_id:row.node,listen_address:row.listen,port:2053}}}).node,row.node);
});

test('the firewall review names both routes and drops consent when a new plan fails',()=>{
  let note;
  const box={isConnected:true,querySelector:()=>note,prepend:n=>{note=n}};
  const ctx=vm.createContext({
    project:()=> 'project',element:()=>({dataset:{},rows:[],remove:()=>{note=undefined}}),
    opsText:(n,text)=>n.rows.push(text)
  });
  vm.runInContext(readFileSync(join(__dirname,'listeners.js'),'utf8'),ctx);
  const review={rules:['RU → NE-2','RU → GE-4'],token:'a'.repeat(64)};
  const plan={bundle_id:'bridge',project_id:'project',id:'reviewed',revision:'v',status:'compiled',cascade_firewall_review:review};
  ctx.showCascadeReview(box,plan,'bridge','project');
  assert.deepEqual(note.rows.slice(1),review.rules);
  assert.equal(note.dataset.plan,'reviewed');
  assert.equal(note.dataset.cascadeReview,review.token);
  ctx.showCascadeReview(box,{...plan,status:'failed'},'bridge','project');
  assert.equal(note,undefined);
});

test('the compiled port view keeps no profile credentials or readiness decisions',()=>{
  const p={...plan(),id:'plan',revision:'rev',status:'failed'};
  p.profiles[0].body.outbounds[0].settings.vnext[0].users=[{id:'secret-client'}];
  p.resolved_graph_snapshot.blocks[1].data={secret:'secret-key',axottle_transit_v1:{port:443}};
  p.firewall_preflight={rules:[{node_id:'po',block_ids:[row.id],port:2053,protocol:'tcp',source_node_id:'ru',source_mode:'upstream_node',secret:'secret-rule'}]};
  const view=lib.listenerPlanView(p),second=view.rows[1];
  assert.equal(second.canMove,true);assert.equal(second.reserved,false);
  assert.equal(second.expectedPort,443);assert.equal(second.rules[0].source_node_id,'ru');
  assert.doesNotMatch(JSON.stringify(view),/secret|profiles|status|outbounds/);
});

test('one open compile dialog reuses its port view and a new compile or edit invalidates it',async()=>{
  const raw={...plan(),id:'plan',revision:'rev',bundle_id:'bridge',project_id:'project'};
  let path='/new/connection-units/bridge',workspace='project',calls=0;
  const dialog={isConnected:true};
  const ctx=vm.createContext({URL,Request,Headers,flowPath:/connection-units\/([\w-]+)/,
    location:{get pathname(){return path},origin:'https://panel.test',href:'https://panel.test'+path},
    document:{querySelector:()=>null},project:()=>workspace,
    panelReads:f=>f,window:{fetch:async()=>{calls++;return Response.json(raw)}}});
  vm.runInContext(readFileSync(join(__dirname,'listeners.js'),'utf8'),ctx);
  ctx.watchNativeRequests();
  await ctx.window.fetch('/api/v1/connection-units/bridge/compile',{method:'POST'});
  assert.equal(ctx.takeListenerView('bridge','another',dialog),null);
  for(let i=0;i<2;i++)assert.equal(ctx.takeListenerView('bridge',workspace,dialog).rows[1].port,2053);
  assert.equal(calls,1);
  assert.equal(ctx.takeListenerView('bridge',workspace,{isConnected:true}),null);
  await ctx.window.fetch('/api/v1/node-groups/group',{method:'PUT'});
  assert.equal(ctx.takeListenerView('bridge',workspace,dialog),null);
});

test('reading a listener uses agent evidence; a firewall write rejects a changed upstream',async()=>{
  const buttons=[],tasks=[];
  const listen='2001:db8:1::1',src='2001:db8:2::1';
  const ctx=vm.createContext({URL,opsActions:()=>({replaceChildren(){}}),opsButton:(_,label,fn)=>buttons.push(fn),
    opsText(){},transitChoices:n=>n.ips,opsGet:async path=>({node_id:path.split('/')[1],ips:[path.includes('/ru/')?src:listen]}),
    opsWrite:async(_,__,{kind})=>{
      tasks.push(kind);
      const result=kind==='ufw.status'?{enabled:true,rules:[]}:{action:'allow_port',requires_enhanced_confirmation:false,
        commands:['ufw allow in from '+src+' to '+listen+' port 2053 proto tcp']};
      return {ok:true,result};
    }});
  vm.runInContext(readFileSync(join(__dirname,'listeners.js'),'utf8'),ctx);
  const compiled={...plan(),id:'plan',revision:'r'};
  compiled.profiles[1].body.inbounds[1].listen=listen;
  compiled.firewall_preflight={rules:[{block_ids:[row.id],node_id:'po',port:2053,protocol:'tcp',source_mode:'upstream_node',source_node_id:'ru'}]};
  const view=ctx.listenerPlanView(compiled);
  let reads=0;
  await ctx.portFirewall({},view.rows[1],view,async()=>{reads++;return {...compiled,firewall_preflight:{rules:[]}}},()=>{});
  await buttons.shift()();
  assert.equal(reads,0);
  await assert.rejects(buttons.shift()(),/Маршрут изменился/);
  assert.equal(reads,1);assert.deepEqual(tasks,['ufw.status','ufw.preview']);
});
