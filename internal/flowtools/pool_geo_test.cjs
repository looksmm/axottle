const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const test=require('node:test');

const ui=vm.createContext({Intl});
vm.runInContext(readFileSync(join(__dirname,'region.js'),'utf8'),ui);
vm.runInContext(readFileSync(join(__dirname,'pool_geo.js'),'utf8'),ui);

test('geminiStatusForRow flags RU/BY/CN as restricted and NL/US/DE as available',()=>{
  const ru=ui.geminiStatusForRow({google:'Russia',cloudflare:'RU'});
  assert.equal(ru.state,'bad');
  assert.match(ru.label,/Ограничено/);

  const nl=ui.geminiStatusForRow({google:'Netherlands',cloudflare:'NL'});
  assert.equal(nl.state,'ok');
  assert.match(nl.label,/Доступно/);

  const fallback=ui.geminiStatusForRow({google:'',google_issue:'consent',cloudflare:'US'});
  assert.equal(fallback.state,'ok');
  assert.match(fallback.label,/Доступно/);

  const empty=ui.geminiStatusForRow({google:'',google_issue:'timeout',cloudflare:'',trace_issue:'timeout'});
  assert.equal(empty.state,'muted');
});

test('poolMemberList and poolEgressModes detect WARP+Psiphon nodes in transit pool graph',()=>{
  const group={
    members:[{node_id:'n1',enabled:true,drained:false},{node_id:'n2',enabled:false,drained:false}],
    graph:{
      blocks:[
        {id:'b1',type:'transit_node',data:{assigned_node_ids:['n1']}},
        {id:'b3',type:'transit_node',data:{assigned_node_ids:['n3']}},
        {id:'w1',type:'warp',data:{with_psiphon:true,required_on_nodes:['n1']}}
      ],
      edges:[{source_block_id:'b1',target_block_id:'w1'}]
    }
  };
  const members=ui.poolMemberList(group);
  assert.deepEqual(Array.from(members,m=>m.id),['n1','n2','n3']);
  const egress=ui.poolEgressModes(group);
  assert.equal(egress.get('n1'),'WARP + Psiphon');
  assert.equal(egress.get('n2'),undefined);
});
