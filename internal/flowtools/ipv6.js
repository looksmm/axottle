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
      if(!['entry_node','transit_node'].includes(b.type)||!(b.data.assigned_node_ids||[b.data.assigned_node_id]).includes(node))continue;
      const id=group?parent.id+'/pool/'+b.id:b.id;
      const udp=['udp','hysteria','hysteria2','tuic','quic','kcp','mkcp','wireguard'];
      if(id===own||[b.data.transport,b.data.protocol].some(v=>udp.includes(String(v).toLowerCase())))continue;
      const listen=b.data.advanced?.listen,otherPort=Number(b.data.advanced?.port??b.data.port);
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
const sameV6 = (a,b) => !!a && !!b && a.includes(':') && portIP(a)!=='' && portIP(a)===portIP(b);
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
async function inspectTransit(flow,edge,read) {
  const get=cachedRead(read),path='/api/v1/connection-units/'+encodeURIComponent(flow)+'/graph';
  const [graph,{nodes}]=await Promise.all([get(path),get('/api/v1/nodes')]);
  const names=new Map(nodes.map(n=>[n.id,n.name])),groups=new Map();
  const links=graph.edges.map(link=>({link,from:graph.blocks.find(b=>b.id===link.source_block_id),to:graph.blocks.find(b=>b.id===link.target_block_id)}))
    .filter(x=>(!edge||x.link.id===edge)&&x.from&&transitNode(x.from)&&x.to?.type==='transit_node');
  if(!links.length)throw Error('В этой части холста нет связей между нодами.');
  await Promise.all([...new Set(graph.blocks.filter(transitNode).map(b=>b.data.node_group_id).filter(Boolean))].map(async id=>groups.set(id,await get(poolPath(id)))));
  function members(b){
    const g=groups.get(b.data.node_group_id);
    if(!g)return transitIDs(b).map(id=>({id,b}));
    const allowed=new Set(g.members.filter(m=>m.enabled&&!m.drained).map(m=>m.node_id));
    const list=g.graph.blocks.filter(transitNode).flatMap(b=>transitIDs(b).filter(id=>allowed.has(id)).map(id=>({id,b})));
    if([...allowed].some(id=>!list.some(m=>m.id===id)))throw Error((g.name||'Пул')+' · у участника нет блока ноды.');
    return list;
  }
  const network=id=>get('/api/v1/nodes/'+encodeURIComponent(id)+'/network').then(n=>n.node_id===id?n:null);
  const rows=[];
  for(const {link,from,to} of links){
    const gid=to.data.node_group_id,group=groups.get(gid),sources=members(from),targets=members(to);
    if(!sources.length||!targets.length)throw Error('У связи нет активных нод с обеих сторон.');
    if(group&&(group.protected||group.flow_usage_count!==1||graph.blocks.filter(b=>b.data.node_group_id===gid).length!==1))
      throw Error(group.name+' · для этой связи нужен отдельный редактируемый пул.');
    if(graph.edges.filter(e=>e.target_block_id===to.id).length>1)throw Error('Этот вход используется несколькими связями. Выделите для него отдельный блок.');
    const src=await Promise.all(sources.map(s=>network(s.id).catch(()=>null)));
    for(const {id,b} of targets){
      if(transitIDs(b).length!==1 || group&&group.graph.edges.filter(e=>e.target_block_id===b.id).length>1)
        throw Error((names.get(id)||id)+' · нужен отдельный блок ноды.');
      const own=group?to.id+'/pool/'+b.id:b.id;
      rows.push({id,key:own,name:names.get(id)||id,b,data:b.data,src,sources,edge:link.id,group,gid,
        parent:to.id,path:group?poolPath(gid):path,port:b.data.advanced?.port??b.data.port});
    }
  }
  // Limit concurrent requests to the Engine when opening large pools.
  const queue=rows.slice();
  async function worker(){
    while(queue.length){
      const row=queue.shift();
      try{
        const [net,dns]=await Promise.all([network(row.id),row.group?get('/api/v1/flow-tools/transit-dns/'+encodeURIComponent(row.id)):null]);
        row.ips=transitChoices(net,[]);row.dns=dns;
      }catch{row.issue='Не удалось получить сетевые данные или DNS.';}
    }
  }
  await Promise.all(Array.from({length:Math.min(3,rows.length)},worker));
  return {path,graph,groups,names,rows};
}
function transitPlan(ctx,mode,choices=new Map()){
  const graph=nativeGraph(ctx.graph),drafts=new Map([[ctx.path,graph]]),groups=new Map(ctx.groups);
  const rows=ctx.rows.map(r=>({...r,issue:undefined,change:false}));
  for(const [i,row] of rows.entries()){
    try{
      const data=row.data;
      if(mode==='restore'){
        if(!data.axottle_transit_v1)continue;
        row.wanted=restoreTransit(data);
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
  return a.address===b.address&&a.advanced?.listen===b.advanced?.listen&&a.sockopt?.v6only===b.sockopt?.v6only&&
    ['sendThrough','send_through'].every(k=>a.advanced?.[k]===b.advanced?.[k])&&
    JSON.stringify(backup(a.axottle_transit_v1))===JSON.stringify(backup(b.axottle_transit_v1));
}
function transitStamp(ctx){
  return JSON.stringify([ctx.graph.id,ctx.graph.updated_at,[...ctx.groups].map(([id,g])=>[id,g.revision]).sort()]);
}
async function saveTransit(ctx,plan,read,write,progress){
  if(plan.rows.some(r=>r.issue))throw Error('Сначала устраните ошибки.');
  const changed=plan.rows.filter(r=>r.change);
  const paths=[...new Set(changed.map(r=>r.path).filter(path=>path!==ctx.path))];
  if(changed.some(r=>r.path===ctx.path))paths.push(ctx.path);
  let confirmed=0;
  for(const path of paths){
    const rows=changed.filter(r=>r.path===path),group=rows[0].group;
    const fresh=await read(ctx.path);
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
    let saved;
    try{const actual=await read(path);saved=group?actual.graph:actual;}catch{}
    if(!rows.every(r=>transitEqual(saved?.blocks?.find(b=>b.id===r.b.id)?.data,r.wanted)))
      throw Error(cause?.message||'Панель не подтвердила запись. Обновите проверку.');
    confirmed+=rows.length;progress(confirmed,changed.length);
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
  const dialog=element('dialog','','axo-transit');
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
  const top=element('div','','axo-transit-head'),title=element('h2','Каскад по IPv6');
  title.id='axo-transit-title';dialog.setAttribute('aria-labelledby',title.id);
  const close=element('button','×','xj-btn xj-icon');close.type='button';close.setAttribute('aria-label','Закрыть');
  top.append(title,close);
  const status=element('p','','axo-transit-status');status.setAttribute('role','status');
  const list=element('div','','axo-transit-list');
  const details=element('details','','axo-transit-details'),summary=element('summary','Подробности'),extra=element('div','','axo-transit-extra');
  details.append(summary,extra);
  const foot=element('div','','axo-transit-foot'),primary=element('button','','xj-btn xj-primary');primary.type='button';
  foot.append(primary);dialog.append(top,status,list,details,foot);document.body.append(dialog);dialog.showModal();
  let ctx,plan,mode='enable',busy=false,writing=false,dirty=false,confirmed=0,generation=0,saved=false;
  const choices=new Map();
  function message(value,state=''){status.textContent=value;status.dataset.state=state;}
  function button(label,disabled=false){primary.textContent=label;primary.disabled=disabled;}
  function dismiss(){
    if(writing)return;
    const refresh=dirty&&live();dialog.close();dialog.remove();
    if(refresh)location.reload();else if(trigger.isConnected)trigger.focus();
  }
  close.onclick=dismiss;dialog.oncancel=e=>{e.preventDefault();dismiss();};
  dialog.onclick=e=>{if(e.target===dialog){const r=dialog.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)dismiss();}};
  function lock(value){
    busy=value;close.disabled=writing;primary.setAttribute('aria-busy',String(value));
    for(const input of dialog.querySelectorAll('select, .axo-transit-extra button'))input.disabled=value;
  }
  function options(){
    const choicesByNode=ctx.rows.map(r=>[r.key,r.name]);
    extra.replaceChildren();
    const rows=element('div','','axo-transit-members');
    for(const row of plan.rows){
      const text=row.issue?'Нужна проверка':mode==='restore'?(row.change?'К возврату':'Без изменений'):(row.ip||'');
      const p=element('p',''),name=element('span',row.name),value=element('span',text);p.append(name,value);rows.append(p);
    }
    extra.append(rows);
    if(ctx.rows.some(r=>r.data.axottle_transit_v1)){
      const flip=element('button',mode==='restore'?'Вернуться к IPv6':'Вернуть прежние настройки','xj-btn xj-link');flip.type='button';
      flip.onclick=()=>{mode=mode==='restore'?'enable':'restore';details.open=false;void preview();};extra.append(flip);
    }
    const checks=element('details','','axo-transit-details'),label=element('summary','Проверить соединение'),host=element('div','','axo-transit-extra');
    checks.append(label,host);extra.append(checks);
    checks.ontoggle=()=>{
      if(!checks.open||host.childElementCount)return;
      const selected=picker(host,'Выход',choicesByNode);
      const evidence=element('div','');host.append(evidence);
      const change=()=>{
        evidence.replaceChildren();
        const row=ctx.rows.find(r=>r.key===selected.value);
        showIPv6Evidence(evidence,flow,row.edge,row.sources,row,ctx.names);
      };
      selected.onchange=change;change();
    };
  }
  async function preview(){
    const seq=++generation;button('Проверяем…',true);
    const next=await validateTransit(ctx,mode,choices);
    if(seq!==generation||!live())return;
    plan=next;list.replaceChildren();details.hidden=false;options();
    const issues=plan.rows.filter(r=>r.issue),changes=plan.rows.filter(r=>r.change);
    for(const row of issues){
      const item=element('div','','axo-transit-issue'),name=element('strong',row.name),reason=element('span',row.issue);
      item.append(name,reason);
      if(!row.group&&row.ips?.length>1&&row.issue==='Выберите один из IPv6 ноды.'){
        const select=picker(item,'IPv6',[['','Выберите адрес'],...row.ips.map(ip=>[ip,ip])]);
        select.onchange=()=>{choices.set(row.key,select.value);void preview();};
      }
      list.append(item);
    }
    if(issues.length){message('Требуют внимания · '+issues.length,'error');button('Проверить снова');primary.onclick=load;return;}
    if(!changes.length){
      message(mode==='restore'?'Возвращать нечего.':'IPv6 уже настроен · '+plan.rows.length+' из '+plan.rows.length,'ok');
      button('Готово');primary.onclick=dismiss;return;
    }
    message('Переходов в черновике · '+plan.rows.length);
    button((mode==='restore'?'Вернуть настройки':'Включить IPv6')+' · '+changes.length);
    primary.onclick=save;
  }
  async function load(){
    if(busy)return;lock(true);
    list.replaceChildren();details.hidden=true;details.open=false;
    message('Проверяем ноды…','busy');button('Проверяем…',true);
    try{ctx=await inspectTransit(flow,edge,read);if(live())await preview();}
    catch(e){if(live()){message(e.message,'error');button('Проверить снова');primary.onclick=load;}}
    finally{lock(false);}
  }
  async function save(){
    if(busy||saved)return;writing=true;lock(true);confirmed=0;details.open=false;
    message('Сохраняем черновик…','busy');button('Сохраняем…',true);
    try{
      const latest=await inspectTransit(flow,edge,read);
      if(transitStamp(ctx)!==transitStamp(latest))throw Error('Настройки изменились. Обновите проверку.');
      const current=await validateTransit(latest,mode,choices);
      if(current.rows.some(r=>r.issue)||current.rows.length!==plan.rows.length||current.rows.some((r,i)=>{
        const was=plan.rows[i];return r.key!==was.key||r.change!==was.change||r.change&&!transitEqual(r.wanted,was.wanted);
      }))throw Error('Адреса или настройки изменились. Обновите проверку.');
      await saveTransit(latest,current,read,write,(done,total)=>{
        confirmed=done;dirty=true;message('Сохраняем · '+done+' из '+total,'busy');
      });
      if(!live())return;
      saved=true;details.hidden=true;
      const msg='Сохранено в черновике · '+confirmed+' из '+confirmed;
      message(msg,'ok');button('Сохранено',true);
      try{sessionStorage.setItem('axo.transit.notice',JSON.stringify({flow,workspace,message:msg,time:Date.now()}));}catch{}
      setTimeout(()=>{if(live())dismiss();},1100);
    }catch(e){if(live()){
      message((confirmed?'Подтверждено · '+confirmed+'. ':'')+e.message,'error');
      button('Проверить снова');primary.onclick=load;
    }}finally{writing=false;lock(false);}
  }
  void load();
}
function transitControls(anchor,flow){
  let b=anchor.parentElement.querySelector('[data-transit-bulk]');
  if(!b){
    b=element('button','IPv6 каскадов','xj-btn');b.type='button';b.dataset.transitBulk='';anchor.before(b);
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
