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
test('a late reply is confirmed only for the exact applied plan and draft',()=>{
  const plan={id:'p',revision:'r',version_id:'draft',bundle_id:'f',project_id:'project'};
  const unit={active_version_id:'v'};
  const version={id:'v',bundle_id:'f',status:'applied',compile_plan_id:'p',normalized_model:{compile_revision:'r',source_draft_version_id:'draft'}};
  const match=(u,v)=>lib.matchesActivePlan(plan,u,v,'f','project');
  assert.equal(match(unit,version),true);
  assert.equal(match({active_version_id:'older'},version),false);
  for(const diff of [{status:'draft'},{bundle_id:'other'},{compile_plan_id:'old'},{normalized_model:{compile_revision:'r',source_draft_version_id:'other'}}])
    assert.equal(match(unit,{...version,...diff}),false);
  assert.equal(lib.matchesActivePlan(plan,unit,version,'f','different-project'),false);
});
