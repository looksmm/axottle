// The native compiler uses the transit block's address to dial and its
// advanced.listen to bind. Keep TLS names and the final outbound independent.
function transitChoices(data, networks) {
  function candidates(n) {
    if (!n || n.availability!=='ready' || n.status!=='ok') return [];
    return [...new Set((n.addresses||[]).filter(a=>a.family==='v6' && a.present && !a.standby &&
      typeof a.ip==='string' && /^[23][\da-f]{3}:[\da-f:]+$/i.test(a.ip)).map(a=>a.ip))];
  }
  if(networks.some(n=>!candidates(n).length))return [];
  return candidates(data);
}
function ipv6Fields(data,ip,sources=[]) {
  const backup={...(data.axottle_transit_v1 || {port:data.advanced?.port??null,address:data.address??null,listen:data.advanced?.listen??null,v6only:data.sockopt?.v6only??null})};
  const advanced={...data.advanced,listen:ip};
  for(const key of ['sendThrough','send_through']){
    const bind=advanced[key];
    if(typeof bind!=='string'||!/^\d+\.\d+\.\d+\.\d+$/.test(bind))continue;
    const candidates=sources.length===1?transitChoices(sources[0],[]):[];
    if(candidates.length!==1||!sources[0].addresses.some(a=>a.family==='v4'&&a.present&&a.ip===bind))
      throw Error('У входа задан исходящий IPv4 '+bind+'. Выберите исходящий IPv6 в настройках транспорта.');
    backup.bindings={...backup.bindings,[key]:{previous:bind,selected:candidates[0]}};
    advanced[key]=candidates[0];
  }
  return {...data,axottle_transit_v1:backup,address:ip,advanced,sockopt:{...data.sockopt,v6only:true}};
}
function restoreTransit(data) {
  const prior=data.axottle_transit_v1;
  const result={...data,advanced:{...data.advanced},sockopt:{...data.sockopt}};
  for(const [object,key] of [[result,'address'],[result.advanced,'listen'],[result.sockopt,'v6only']]){
    if(prior[key]===null)delete object[key];else object[key]=prior[key];
  }
  for(const key of ['sendThrough','send_through']){
    const bind=prior.bindings?.[key];
    if(bind&&result.advanced[key]===bind.selected)result.advanced[key]=bind.previous;
  }
  delete result.axottle_transit_v1;
  if(!Object.keys(result.sockopt).length)delete result.sockopt;
  return result;
}
// Compare the current draft, including independently edited pool graphs.
// The same port on another physical node is a valid, common configuration.
function transitOverlap(a,aOnly,b,bOnly){
  const first=portIP(a||'0.0.0.0'),second=portIP(b||'0.0.0.0');
  if(first==='*'||second==='*'||first===second)return true;
  if(first==='::')return second.includes(':')||!aOnly;
  if(second==='::')return first.includes(':')||!bOnly;
  return first==='0.0.0.0'&&!second.includes(':')||second==='0.0.0.0'&&!first.includes(':');
}
async function draftIPv6Peer(graph,loadGroup,own,node,ip,port,v6only=true) {
  const parents=graph.blocks.filter(b=>['entry_node','transit_node'].includes(b.type));
  const groups=new Map();
  await Promise.all([...new Set(parents.map(b=>b.data.node_group_id).filter(Boolean))].map(async id=>groups.set(id,await loadGroup(id))));
  for(const parent of parents){
    const group=groups.get(parent.data.node_group_id);
    if(group&&!group.members.some(m=>m.node_id===node&&m.enabled&&!m.drained))continue;
    for(const b of group?group.graph.blocks:[parent]){
      if(!transitNode(b)||!transitIDs(b).includes(node))continue;
      const id=group?parent.id+'/pool/'+b.id:b.id;
      const udp=['udp','hysteria','hysteria2','tuic','quic','kcp','mkcp','wireguard'];
      if(id===own||[b.data.transport||parent.data.transport,b.data.protocol||parent.data.protocol].some(v=>udp.includes(String(v).toLowerCase())))continue;
      const listen=b.data.advanced?.listen??parent.data.advanced?.listen,otherPort=Number(b.data.advanced?.port??b.data.port??parent.data.advanced?.port??parent.data.port);
      if(otherPort===Number(port)&&transitOverlap(listen,b.data.sockopt?.v6only,ip,v6only))return group?.name||b.data.name||b.id;
    }
  }
  return '';
}
function nativeGraph(g) {
  const strip=({graph_id,bundle_id,...value})=>structuredClone(value);
  return {layout:structuredClone(g.layout||{}),blocks:g.blocks.map(strip),edges:g.edges.map(strip)};
}
const transitNode = b => ['entry_node','transit_node'].includes(b.type);
const transitIDs = b => b.data.assigned_node_ids?.length ? b.data.assigned_node_ids : [b.data.assigned_node_id].filter(Boolean);
const poolPath = id => '/api/v1/node-groups/'+encodeURIComponent(id);
const sameV6 = (a,b) => portIP(a).includes(':') && portIP(a)===portIP(b);
function transitAddress(row,choice) {
  const {data,ips,dns}=row;
  if(!ips.length)throw Error('Нет публичного IPv6 в сетевых данных ноды.');
  if(dns){
    const records=dns.addresses?.filter(ip=>ip.includes(':'))||[];
    const match=ips.find(ip=>records.length&&records.every(record=>sameV6(ip,record)));
    if(!match)throw Error('Проверьте AAAA для '+dns.host+'.');
    return match;
  }
  if(choice && ips.includes(choice))return choice;
  for(const current of [data.address,data.advanced?.listen]){
    const match=ips.find(ip=>sameV6(ip,current));
    if(match)return match;
  }
  if(ips.length===1)return ips[0];
  throw Error('Выберите один из IPv6 ноды.');
}
function cachedRead(read){
  const cache=new Map();
  return path=>{
    if(!cache.has(path))cache.set(path,read(path));
    return cache.get(path);
  };
}
async function flowNodeNames(get) {
  // The graph uses IDs and labels only. Operators without directory access can
  // still use the inventory provided by their normal nodes permission.
  let directory;
  try { directory=await get('/api/v1/flow-tools/node-directory'); } catch {}
  const rows=directory?.rows;
  if(Array.isArray(rows)&&rows.length<=1000&&rows.every(r=>typeof r?.node_id==='string'&&typeof r.name==='string')){
    const names=new Map(rows.map(r=>[r.node_id,r.name]));
    if(names.size===rows.length)return names;
  }
  const {nodes}=await get('/api/v1/nodes');
  return new Map(nodes.map(n=>[n.id,n.name]));
}
// Inventory and editability are visible before any network diagnostics start.
async function transitTopology(flow,edge,read) {
  const get=cachedRead(read),path='/api/v1/connection-units/'+encodeURIComponent(flow)+'/graph';
  const [reply,names]=await Promise.all([get(path),flowNodeNames(get)]);
  const graph=reply.graph||reply;
  const groups=new Map();
  const byID=new Map(graph.blocks.map(b=>[b.id,b]));
  const links=graph.edges.map(link=>({link,from:byID.get(link.source_block_id),to:byID.get(link.target_block_id)}))
    .filter(x=>x.from&&transitNode(x.from)&&x.to?.type==='transit_node');
  if(!links.length)throw Error('В этой части холста нет связей между нодами.');
  await Promise.all([...new Set(graph.blocks.filter(transitNode).map(b=>b.data.node_group_id).filter(Boolean))].map(async id=>groups.set(id,await get(poolPath(id)))));
  function members(b) {
    const group=groups.get(b.data.node_group_id);
    if(!group)return transitIDs(b).map(id=>({id,b}));
    const allowed=new Set(group.members.filter(m=>m.enabled&&!m.drained).map(m=>m.node_id));
    const list=group.graph.blocks.filter(transitNode).flatMap(b=>transitIDs(b).filter(id=>allowed.has(id)).map(id=>({id,b})));
    for(const id of allowed)if(!list.some(m=>m.id===id))list.push({id});
    return list;
  }
  const rows=[];
  for(const {link,from,to} of links){
    const gid=to.data.node_group_id,group=groups.get(gid),sources=members(from),targets=members(to);
    const shared=group&&(group.protected||group.flow_usage_count!==1||graph.blocks.filter(b=>b.data.node_group_id===gid).length!==1);
    const multiple=graph.edges.filter(e=>e.target_block_id===to.id).length>1;
    for(const {id,b} of targets.length?targets:[{id:''}]){
      let problem='';
      if(shared)problem='Для этой связи нужен отдельный редактируемый пул.';
      else if(multiple)problem='У этого входа несколько связей. Выделите для него отдельный блок.';
      else if(!sources.length||!targets.length)problem='У связи нет активных нод с обеих сторон.';
      else if(!b||sources.some(s=>!s.b)||transitIDs(b).length!==1||group&&(group.graph.edges||[]).filter(e=>e.target_block_id===b.id).length>1)
        problem='У участника нет отдельного блока ноды.';
      const member=b?.id||id;
      rows.push({id,key:group?to.id+'/pool/'+member:to.id,name:names.get(id)||id||to.label||'Выход',b,data:b?.data||{},
        sources,edge:link.id,group,gid,parent:to.id,path:group?poolPath(gid):path,
        port:b?.data?.advanced?.port??b?.data?.port??to.data.advanced?.port??to.data.port,problem});
    }
  }
  for(const row of rows){
    const peers=rows.filter(other=>other.id===row.id&&Number(other.port)===Number(row.port));
    if(peers.length!==2)continue;
    const peer=peers.find(other=>other!==row);
    if(sharedSite(row,peer))row.peer=peer;
  }
  return {path,graph,groups,names,rows:edge?rows.filter(r=>r.edge===edge):rows,get};
}
async function inspectTransit(flow,edge,read,key,mode='enable') {
  const ctx=await transitTopology(flow,edge,read);
  if(key!==undefined){
    ctx.selectedKey=key;
    ctx.rows=ctx.rows.filter(r=>r.key===key);
    if(ctx.rows.length!==1)throw Error('Состав моста изменился. Откройте список заново.');
  }
  const network=id=>ctx.get('/api/v1/nodes/'+encodeURIComponent(id)+'/network').then(n=>n.node_id===id?n:null);
  const queue=ctx.rows.slice();
  async function worker(){
    while(queue.length){
      const row=queue.shift();
      if(row.problem)throw Error(row.problem);
      if(mode==='restore'&&!sharedRoles(row)&&row.data.axottle_transit_v1&&!transitUsesV6(restoreTransit(row.data)))continue;
      try{
        const [net,dns,src]=await Promise.all([network(row.id),row.group?ctx.get('/api/v1/flow-tools/transit-dns/'+encodeURIComponent(row.id)):null,
          Promise.all(row.sources.map(s=>network(s.id)))]);
        row.net=net;row.ips=transitChoices(net,[]);row.dns=dns;row.src=src;
      }catch(e){row.issue=e.message||'Не удалось получить сетевые данные или DNS.';}
    }
  }
  await Promise.all(Array.from({length:Math.min(3,queue.length)},worker));
  return ctx;
}
function transitUsesV6(data){
  const bind=portIP(data.advanced?.listen);
  return (bind.includes(':')&&bind!=='::') || portIP(data.address).includes(':') || data.sockopt?.v6only===true;
}
function transitConfiguredV6(data){
  return data.sockopt?.v6only===true && sameV6(data.address,data.advanced?.listen);
}
// Two independent pool roles may terminate on the same node. The public
// REALITY socket forwards the other handshake to a node-local listener.
function sharedSite(row,peer){
  if(!peer||!row.group||!peer.group||row.gid===peer.gid||row.id!==peer.id||
    row.sources.length!==1||peer.sources.length!==1||row.sources[0].id!==peer.sources[0].id||
    !Number.isInteger(Number(row.port))||Number(row.port)<1||Number(row.port)>65535)return '';
  for(const {data:d} of [row,peer]){
    if((d.flow && d.flow!=='xtls-rprx-vision')||d.protocol!=='vless'||d.security!=='reality'||!['tcp','raw'].includes(d.transport)||
       d.fallbacks?.enabled||d.fallbacks?.items?.length||Object.keys(d.transport_settings||{}).length)return '';
  }
  if((row.data.flow||'')!==(peer.data.flow||''))return '';
  const names=row.data.reality?.serverNames,other=peer.data.reality?.serverNames;
  if(names?.length!==1||other?.length!==1||names[0]!==other[0]||
    typeof names[0]!=='string'||!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(names[0]))return '';
  const site=names[0]+':443',loop='[::1]:'+Number(row.port);
  return [row,peer].every(r=>[site,loop].includes(r.data.reality.dest))?site:'';
}
function sharedRoles(row){
  const peer=row.peer;
  if(!peer)return null;
  const outer=transitConfiguredV6(row.data)?row:peer,inner=outer===row?peer:row;
  const local='[::1]:'+Number(row.port);
  if(!transitConfiguredV6(outer.data)||inner.data.sockopt?.v6only!==true||outer.data.reality.dest!==local||
    portIP(inner.data.advanced?.listen)!=='::1'||!sameV6(inner.data.address,outer.data.address)||
    inner.data.reality.dest!==sharedSite(row,peer))return null;
  return {outer,inner};
}
function pairShortIds(data){
  const ids=data.reality.shortIds||[];
  if(!Array.isArray(ids)||ids.some(v=>typeof v!=='string'||!/^(?:[0-9a-f]{2}){1,8}$/i.test(v)))
    throw Error('Для общего входа проверьте short ID обеих ролей REALITY.');
  if(ids.length)return ids;
  return [Array.from(crypto.getRandomValues(new Uint8Array(8)),v=>v.toString(16).padStart(2,'0')).join('')];
}
function planSharedTransit(ctx,plan,mode){
  const selected=plan.rows[0],row=ctx.rows[0],peer=row.peer,roles=sharedRoles(row);
  if(selected.issue)return;
  // A normal single-pool edit is sufficient until the second role needs the public socket.
  if(mode==='restore'&&!roles)return;
  if(mode==='enable'&&roles)return;
  if(mode==='enable'&&(!transitConfiguredV6(peer.data)||!sameV6(peer.data.address,selected.ip)))return;
  try{
    if(peer.problem||row.problem)throw Error(peer.problem||row.problem);
    const site=sharedSite(row,peer);
    const dest='[::1]:'+Number(row.port);
    const withReality=(data,target,ids)=>({...data,reality:{...data.reality,dest:target,shortIds:ids}});
    let mine,theirs;
    if(mode==='restore'){
      // The selected role moves to its verified IPv4. Its remaining sibling
      // takes the public IPv6 and goes directly to the original HTTPS target.
      mine=manualIPv4({...row,data:row.data});
      delete mine.axottle_transit_v1;
      mine={...mine,reality:{...mine.reality,dest:site}};
      theirs={...peer.data,advanced:{...peer.data.advanced,listen:peer.data.address},reality:{...peer.data.reality,dest:site}};
    }else{
      if(row.issue||!row.dns||row.dns.host!==row.data.reality.serverNames[0])throw Error(row.issue||'Проверьте домен общего входа.');
      if(row.data.reality.dest!==site||!(peer.data.reality.dest===site||peer.data.reality.dest===dest&&portIP(row.data.advanced?.listen)==='::1'))throw Error('Проверьте цепочку локальных входов этой ноды.');
      const current=selected.wanted||row.data;
      // Engine-managed pool members can dial a dual-stack hostname. Pin
      // the sending family as well as the receiving socket.
      function sourceBind(d){
        const advanced={...d.advanced},ips=transitChoices(row.src[0],[]);
        const binds=[advanced.sendThrough,advanced.send_through].filter(Boolean);
        if(binds.some(bind=>!ips.some(ip=>sameV6(bind,ip)))||(!binds.length&&ips.length!==1))
          throw Error('Выберите исходящий IPv6 входной ноды.');
        if(!binds.length)advanced.sendThrough=ips[0];
        return {...d,advanced};
      }
      const mineIDs=pairShortIds(current),peerIDs=pairShortIds(peer.data);
      const full=x=>x.toLowerCase().padEnd(16,'0');
      if(mineIDs.some(a=>peerIDs.some(b=>full(a)===full(b))))throw Error('Обе роли используют одинаковый short ID REALITY.');
      mine=withReality(sourceBind(current),site,mineIDs);
      mine.advanced.listen='::1';
      theirs=withReality(sourceBind(peer.data),dest,peerIDs);
    }
    function set(r,data,entry){
      if(!transitEqual(r.data,data)){
        entry.wanted=data;entry.change=true;
        const graph=nativeGraph(r.group.graph);
        graph.blocks.find(b=>b.id===r.b.id).data=data;
        plan.drafts.set(r.path,graph);plan.groups.set(r.gid,{...r.group,graph});
      }
    }
    set(row,mine,selected);
    const other={...peer,change:false};set(peer,theirs,other);
    plan.rows.push(other);plan.shared=true;
  }catch(e){selected.issue=e.message;}
}
// A manually configured IPv6 listener has no saved IPv4 settings. Only move
// it when the inventory identifies a single matching IPv4 for this endpoint.
function manualIPv4(row) {
  if(row.issue)throw Error(row.issue);
  const publicV4=ip=>{
    if(typeof ip!=='string'||!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip))return false;
    const octets=ip.split('.').map(Number),[a,b,c]=octets;
    return octets.every(n=>n<256)&&a>0&&a<224&&a!==10&&a!==127&&!(a===169&&b===254)&&
      !(a===172&&b>=16&&b<=31)&&!(a===192&&(b===168||b===0&&[0,2].includes(c)))&&
      !(a===100&&b>=64&&b<=127)&&!(a===198&&(b===18||b===19||b===51&&c===100))&&!(a===203&&b===0&&c===113);
  };
  const addresses=n=>n?.availability==='ready'&&n.status==='ok'?
    [...new Set((n.addresses||[]).filter(a=>a.family==='v4'&&a.present&&!a.standby&&publicV4(a.ip)).map(a=>a.ip))]:[];
  const v4=addresses(row.net);
  const dns=row.dns?.addresses?.filter(ip=>!ip.includes(':'));
  const ip=dns?(dns.length===1&&v4.includes(dns[0])?dns[0]:null):(v4.length===1?v4[0]:null);
  if(!ip)throw Error('Для возврата на IPv4 нужен однозначный IPv4 ноды'+(row.dns?' и совпадающая A-запись '+row.dns.host:'')+'.');
  if(!row.src?.length||row.src.some(n=>!addresses(n).length))throw Error('У входа нет подтверждённого IPv4.');
  const data=row.data,advanced={...data.advanced,listen:ip};
  for(const k of ['sendThrough','send_through']){
    if(!portIP(advanced[k]).includes(':'))continue;
    const source=row.src.length===1&&row.src[0];
    const ips=addresses(source);
    if(ips.length!==1||!transitChoices(source,[]).some(ip=>sameV6(ip,advanced[k])))throw Error('Проверьте исходящий адрес на входной ноде.');
    advanced[k]=ips[0];
  }
  return {...data,address:ip,advanced,sockopt:{...data.sockopt,v6only:false}};
}
function transitPlan(ctx,mode,choices=new Map()){
  const graph=nativeGraph(ctx.graph),drafts=new Map([[ctx.path,graph]]),groups=new Map(ctx.groups);
  const rows=ctx.rows.map(r=>({...r,issue:undefined,change:false}));
  for(const [i,row] of rows.entries()){
    try{
      const data=row.data,paired=sharedRoles(row);
      const localTarget='[::1]:'+Number(row.port),isLocal=portIP(data.advanced?.listen)==='::1';
      if(mode==='enable'&&paired)continue;
      if(!paired && (data.reality?.dest===localTarget||isLocal&&data.reality?.dest)){
        throw Error('Проверьте связь публичного и локального входов этой ноды.');
      }
      if(mode==='restore'){
        if(!data.axottle_transit_v1&&!transitUsesV6(data))continue;
        const prior=data.axottle_transit_v1?restoreTransit(data):data;
        row.wanted=transitUsesV6(prior)?manualIPv4({...ctx.rows[i],data:prior}):prior;
      }else{
        if(ctx.rows[i].issue)throw Error(ctx.rows[i].issue);
        const unread=row.sources.find((_,i)=>!row.src[i]);
        if(unread)throw Error((ctx.names.get(unread.id)||unread.id)+' · панель не получила сетевые данные входа.');
        const offline=row.sources.find((_,i)=>!transitChoices(row.src[i],[]).length);
        if(offline)throw Error((ctx.names.get(offline.id)||offline.id)+' · у входа нет подтверждённого IPv6.');
        row.ip=transitAddress(row,choices.get(row.key));
        const next=ipv6Fields(data,row.ip,row.src);
        if(sameV6(data.address,row.ip)&&sameV6(data.advanced?.listen,row.ip)&&data.sockopt?.v6only===true&&
          ['sendThrough','send_through'].every(k=>next.advanced[k]===data.advanced?.[k]))continue;
        row.wanted=next;
      }
      if(!drafts.has(row.path)){
        const edited=nativeGraph(row.group.graph);
        drafts.set(row.path,edited);groups.set(row.gid,{...row.group,graph:edited});
      }
      drafts.get(row.path).blocks.find(b=>b.id===row.b.id).data=row.wanted;
      row.change=true;
    }catch(e){row.issue=e.message;}
  }
  return {rows,graph,groups,drafts};
}
async function validateTransit(ctx,mode,choices){
  const plan=transitPlan(ctx,mode,choices);
  if(ctx.selectedKey&&ctx.rows[0]?.peer)planSharedTransit(ctx,plan,mode);
  for(const row of plan.rows){
    if(row.issue || (!row.change && mode==='restore'))continue;
    const data=row.wanted||row.data;
    const listen=data.advanced?.listen;
    // A restored wildcard can also intersect an existing IPv6 binding.
    const peer=await draftIPv6Peer(plan.graph,id=>plan.groups.get(id),row.key,row.id,listen,data.advanced?.port??row.port,data.sockopt?.v6only===true);
    if(peer)row.issue='Порт '+row.port+' уже назначен в «'+peer+'».';
  }
  return plan;
}
function transitEqual(a,b){
  if(!a||!b)return false;
  const backup=v=>{
    if(!v)return null;
    return [v.port,v.address,v.listen,v.v6only,...['sendThrough','send_through'].flatMap(k=>[v.bindings?.[k]?.previous,v.bindings?.[k]?.selected])];
  };
  return a.reality?.dest===b.reality?.dest&&JSON.stringify(a.reality?.shortIds)===JSON.stringify(b.reality?.shortIds)&&a.address===b.address&&a.advanced?.listen===b.advanced?.listen&&a.sockopt?.v6only===b.sockopt?.v6only&&
    ['sendThrough','send_through'].every(k=>a.advanced?.[k]===b.advanced?.[k])&&
    JSON.stringify(backup(a.axottle_transit_v1))===JSON.stringify(backup(b.axottle_transit_v1));
}
function transitStamp(ctx){
  return JSON.stringify([ctx.graph.id,ctx.graph.updated_at,[...ctx.groups].map(([id,g])=>[id,g.revision]).sort()]);
}
async function saveTransit(ctx,plan,read,write,progress){
  if(!plan.shared)return writeTransit(ctx,plan,read,write,progress);
  const completed=[];
  for(const row of plan.rows){
    const pool=await read(row.path);
    if(pool.revision!==row.group.revision||pool.protected||pool.flow_usage_count!==1)
      throw Error('Пул изменился. Обновите проверку.');
  }
  try{
    const count=await writeTransit(ctx,plan,read,write,(done,total,saved,path)=>{
      completed.push({saved,path});progress(done,total,saved,path);
    });
    for(const row of plan.rows){
      const pool=await read(row.path);
      const current=pool.graph?.blocks?.find(b=>b.id===row.b.id)?.data;
      if(!transitEqual(current,row.wanted||row.data))throw Error('Общий вход изменился при сохранении.');
    }
    return count;
  }catch(error){
    // Native pool updates use separate revision counters. Undo only our
    // confirmed write, with its exact revision, if the second update failed.
    for(const {saved,path} of completed.reverse()){
      const row=plan.rows.find(r=>r.path===path);
      try{
        const uncertain=plan.rows.find(r=>r.path!==path);
        const remote=await read(uncertain.path);
        const state=remote.graph?.blocks?.find(b=>b.id===uncertain.b.id)?.data;
        if(!transitEqual(state,uncertain.data))throw Error();
        const current=await read(path);
        if(current.revision!==saved.revision||current.protected||current.flow_usage_count!==1)throw Error();
        const graph=nativeGraph(current.graph);
        const block=graph.blocks.find(b=>b.id===row.b.id);
        if(!block||!transitEqual(block.data,row.wanted))throw Error();
        // Only undo the transport fields this edit touched. A confirmed
        // readback can already contain an unrelated concurrent graph edit.
        for(const [section,keys] of [[null,['address','axottle_transit_v1']],['advanced',['listen','sendThrough','send_through']],
          ['sockopt',['v6only']],['reality',['dest','shortIds']]]){
          const from=section?row.data[section]:row.data;
          const to=section?block.data[section]:block.data;
          if(!to)continue;
          for(const key of keys){
            if(Object.hasOwn(from||{},key))to[key]=from[key];else delete to[key];
          }
          if(section&&!from&&!Object.keys(to).length)delete block.data[section];
        }
        const body={name:current.name,type:current.type,policy:current.policy,members:current.members,
          graph,expected_revision:current.revision};
        try{await write(path,{'Content-Type':'application/json'},body);}catch{}
        const result=await read(path);
        if(!transitEqual(result.graph?.blocks?.find(b=>b.id===row.b.id)?.data,row.data))throw Error();
      }catch{throw Error('Не удалось подтвердить обе части общего входа. Обновите список перед применением.');}
    }
    throw error;
  }
}
async function writeTransit(ctx,plan,read,write,progress){
  if(plan.rows.some(r=>r.issue))throw Error('Сначала устраните ошибки.');
  const changed=plan.rows.filter(r=>r.change);
  const paths=[...new Set(changed.map(r=>r.path).filter(path=>path!==ctx.path))];
  if(changed.some(r=>r.path===ctx.path))paths.push(ctx.path);
  let confirmed=0;
  for(const path of paths){
    const rows=changed.filter(r=>r.path===path),group=rows[0].group;
    const reply=await read(ctx.path),fresh=reply.graph||reply;
    if(fresh.id!==ctx.graph.id||fresh.updated_at!==ctx.graph.updated_at)throw Error('Холст изменился. Обновите проверку.');
    const headers={'Content-Type':'application/json'},edited=plan.drafts.get(path);
    let body=edited;
    if(group){
      const g=await read(path);
      if(group.revision!==g.revision||g.protected||g.flow_usage_count!==1)throw Error('Пул изменился. Обновите проверку.');
      body={name:g.name,type:g.type,policy:g.policy,members:g.members,graph:edited,expected_revision:g.revision};
    }else headers['X-Axottle-Graph-Stamp']=ctx.graph.id+'@'+ctx.graph.updated_at;
    let cause;
    try{await write(path,headers,body);}catch(e){cause=e;}
    // Engine may have committed even if the HTTP response was lost.
    let actual,saved;
    try{actual=await read(path);saved=actual.graph||actual;}catch{}
    if(!rows.every(r=>transitEqual(saved?.blocks?.find(b=>b.id===r.b.id)?.data,r.wanted)))
      throw Error(cause?.message||'Панель не подтвердила запись. Обновите проверку.');
    confirmed+=rows.length;progress(confirmed,changed.length,actual,path);
  }
  return confirmed;
}
async function readTransit(path,workspace,live,request=fetch,wait=ms=>new Promise(resolve=>setTimeout(resolve,ms))){
  const subject=path.endsWith('/graph')?'холст':path.endsWith('/nodes')?'список нод':path.includes('/node-groups/')?'пул':path.includes('/transit-dns/')?'DNS ноды':'сетевые данные ноды';
  const unavailable='Не удалось загрузить '+subject+'. Панель временно не отвечает.';
  for(let attempt=0;attempt<2;attempt++){
    if(!live())throw Error('Выбор маршрута изменился.');
    let res;
    try{
      res=await request(path,{headers:{'X-Axottle-Project':workspace},cache:'no-store',signal:AbortSignal.timeout(14000)});
      if(res.ok)return await res.json();
    }catch{res=null;}
    if(res&&!([429,502,503,504].includes(res.status))){
      if(res.status===401)throw Error('Войдите в панель заново.');
      if(res.status===403)throw Error('Недостаточно прав для просмотра.');
      throw Error('Не удалось загрузить '+subject+' · HTTP '+res.status+'.');
    }
    const backoff=Number(res?.headers?.get('Retry-After'));
    if(attempt||backoff>4)throw Error(unavailable);
    await wait(Math.max(800,backoff*1000||0));
  }
}
function openTransitEditor(trigger,flow,edge=''){
  if(document.querySelector('dialog.axo-transit'))return;
  const {dialog,close}=flowDialog('IPv6 каскадов',trigger);
  const workspace=project(),url=location.pathname;
  const live=()=>dialog.isConnected&&workspace===project()&&url===location.pathname;
  const read=path=>readTransit(path,workspace,live);
  const write=async(path,headers,body)=>{
    if(!live())throw Error('Выбор маршрута изменился.');
    let res;
    try{res=await fetch(path,{method:'PUT',headers:{...headers,'X-Axottle-Project':workspace},body:JSON.stringify(body),signal:AbortSignal.timeout(30000)});}
    catch{throw Error('Ответ на сохранение не получен. Проверьте черновик ещё раз.');}
    if(!res.ok)throw Error(res.status===409?'Черновик изменился. Обновите проверку.':'Ошибка сохранения · HTTP '+res.status);
  };
  const list=element('div','','axo-transit-list');
  const status=element('p','Загружаем мосты…','axo-transit-status');
  status.setAttribute('role','status');status.dataset.state='busy';
  dialog.append(status,list);
  let snapshot,dirty=false,saving=false;
  function message(value,state=''){status.textContent=value;status.dataset.state=state;}
  function lock(value){
    saving=value;close.disabled=value;
    for(const input of list.querySelectorAll('button,select'))input.disabled=value||input.dataset.blocked==='true';
  }
  dialog.oncancel=e=>{if(saving)e.preventDefault();};
  dialog.addEventListener('close',()=>{
    if(dirty&&workspace===project()&&url===location.pathname)location.reload();
  },{once:true});
  function render(ctx){
    snapshot=ctx;list.replaceChildren();
    for(const [index,row] of ctx.rows.entries()){
      const item=element('div','','axo-bridge-row'),body=element('div','','axo-bridge-name');
      const from=row.sources.map(s=>ctx.names.get(s.id)||s.id).join(', ')||'Вход';
      const label=from+' → '+row.name;
      body.append(element('strong',label));
      if(row.group)body.append(element('small',row.group.name));
      const toggle=element('button','','axo-bridge-switch axo-hit axo-focus-ring');toggle.type='button';
      toggle.setAttribute('role','switch');toggle.setAttribute('aria-label',[label,row.group?.name].filter(Boolean).join(' · '));
      const pair=sharedRoles(row);
      const configured=!!pair||transitConfiguredV6(row.data);
      toggle.setAttribute('aria-checked',String(configured));
      toggle.disabled=!!row.problem;toggle.dataset.blocked=String(!!row.problem);
      toggle.append(element('span',''));
      item.append(body,toggle);
      const note=element('div',row.problem||(pair?'Общий TCP/'+row.port+' · '+row.peer.group.name:(!configured&&transitUsesV6(row.data)?'IPv6 настроен частично':'')),'axo-bridge-note');note.setAttribute('role','status');note.id='axo-bridge-note-'+index;
      toggle.setAttribute('aria-describedby',note.id);item.append(note);list.append(item);
      toggle.onclick=()=>void change(row,toggle,note);
    }
    const bridges=ctx.rows.filter(r=>r.id&&r.sources.length&&r.b);
    if(bridges.length){
      const details=element('details','','axo-transit-details');
      details.append(element('summary','Проверить соединение'));
      const evidence=element('div','','axo-transit-extra');details.append(evidence);list.append(details);
      details.ontoggle=()=>{
        evidence.replaceChildren();
        if(!details.open)return;
        const select=picker(evidence,'Мост',bridges.map((r,i)=>[String(i),[
          r.sources.map(s=>ctx.names.get(s.id)||s.id).join(', ')+' → '+r.name,r.group?.name
        ].filter(Boolean).join(' · ')]));
        const result=element('div','');evidence.append(result);
        function check(){
          const r=bridges[Number(select.value)];result.replaceChildren();
          if(r)showIPv6Evidence(result,flow,r.edge,r.sources,r,ctx.names);
        }
        select.onchange=check;check();
      };
    }
    message(ctx.rows.length?'':'В этом маршруте нет мостов.');
  }
  async function load(){
    message('Загружаем мосты…','busy');list.replaceChildren();
    try{if(!workspace)throw Error('Выберите проект в панели.');
      const ctx=await transitTopology(flow,edge,read);if(live())render(ctx);}
    catch(e){if(live()){
      message(e.message,'error');const retry=flowButton('Повторить');retry.onclick=load;list.append(retry);
    }}
  }
  async function change(row,toggle,note,choice){
    if(saving||!live())return;
    const wasOn=toggle.getAttribute('aria-checked')==='true';
    const mode=wasOn?'restore':'enable';
    lock(true);toggle.setAttribute('aria-busy','true');note.dataset.state='';note.textContent='Проверяем мост…';
    try{
      const latest=await inspectTransit(flow,row.edge,read,row.key,mode);
      if(!live())return;
      const fresh=latest.rows[0];
      if(transitStamp(snapshot)!==transitStamp(latest)||!transitEqual(row.data,fresh.data))
        throw Error('Черновик изменился. Обновите список мостов.');
      const plan=await validateTransit(latest,mode,new Map([[row.key,choice]]));
      const checked=plan.rows[0];
      if(plan.rows.some(r=>r.issue)){
        if(!wasOn&&!fresh.group&&fresh.ips?.length>1&&checked.issue==='Выберите один из IPv6 ноды.'){
          note.textContent='';
          const select=picker(note,'IPv6',[['','Выберите адрес'],...fresh.ips.map(ip=>[ip,ip])]);
          select.onchange=()=>{if(select.value)void change(row,toggle,note,select.value);};
          return;
        }
        throw Error(plan.rows.find(r=>r.issue).issue);
      }
      note.textContent='Сохраняем…';
      const receipts=new Map();
      await saveTransit(latest,plan,read,write,(_done,_total,saved,path)=>{dirty=true;receipts.set(path,saved);});
      if(!live())return;
      // The write already read the complete saved object back from the Engine.
      const after=await transitTopology(flow,edge,path=>receipts.has(path)?Promise.resolve(receipts.get(path)):latest.get(path));
      if(!live())return;
      const actual=after.rows.find(r=>r.edge===row.edge&&r.key===row.key);
      if(!actual||!transitEqual(actual.data,checked.wanted||checked.data))
        throw Error('Не удалось подтвердить настройки моста. Обновите список.');
      render(after);
      const msg='Сохранено в черновике · '+actual.name;
      message(msg,'ok');
      const next=[...list.querySelectorAll('[role=switch]')].find(b=>b.getAttribute('aria-label')===toggle.getAttribute('aria-label'));
      queueMicrotask(()=>next?.focus());
      try{sessionStorage.setItem('axo.transit.notice',JSON.stringify({flow,workspace,message:msg,time:Date.now()}));}catch{}
    }catch(e){if(live()){
      note.dataset.state='error';note.textContent=e.message;
      const retry=flowButton('Обновить список','ghost');retry.onclick=load;note.append(retry);
    }}finally{toggle.removeAttribute('aria-busy');lock(false);}
  }
  void load();
}
function transitControls(anchor,flow){
  let b=anchor.parentElement.querySelector('[data-transit-bulk]');
  if(!b){
    b=flowButton('IPv6 каскадов');b.setAttribute('aria-haspopup','dialog');b.dataset.transitBulk='';anchor.before(b);
  }
  b.onclick=()=>openTransitEditor(b,flow);
  const raw=sessionStorage.getItem('axo.transit.notice');
  let n;try{n=JSON.parse(raw);}catch{return;}
  const parent=b.parentElement,old=parent.querySelector('[data-transit-notice]');
  if(!n||n.workspace!==project()||n.flow!==flow||Date.now()-n.time>15000){old?.remove();return;}
  if(old)return;
  const notice=element('span',n.message,'axo-transit-receipt');notice.dataset.transitNotice='';notice.setAttribute('role','status');b.before(notice);
  setTimeout(()=>notice.remove(),Math.max(1,15000-(Date.now()-n.time)));
}
