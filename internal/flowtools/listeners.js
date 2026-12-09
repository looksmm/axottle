// Look up both endpoints in the native compiler's tag-to-block maps. Members of
// the same pool can share a profile and a port while running on different nodes.
function transitListeners(plan) {
  const blocks=new Map((plan.resolved_graph_snapshot?.blocks||[]).map(b=>[b.id,b]));
  const rows=[];
  for(const p of plan.profiles||[])for(const i of p.body?.inbounds||[]){
    const id=p.inbound_block_ids?.[i.tag],nodes=p.inbound_node_ids?.[i.tag];
    if(blocks.get(id)?.type!=='transit_node'||nodes?.length!==1||!Number.isInteger(i.port))continue;
    if(!['vless','vmess','trojan'].includes(i.protocol)||!['tcp','raw','grpc','xhttp','splithttp','ws','httpupgrade'].includes(i.streamSettings?.network||'tcp'))continue;
    const node=nodes[0],rules=(plan.firewall_preflight?.rules||[]).filter(r=>r.node_id===node&&r.block_ids?.includes(id)&&r.port===i.port&&r.protocol==='tcp');
    rows.push({id,node,tag:i.tag,port:i.port,listen:i.listen||'0.0.0.0',name:rules[0]?.node_name||blocks.get(id).label||node,rules});
  }
  return rows;
}
function hasTransitPeers(plan,row) {
  let matches=0;
  for(const p of plan.profiles||[])for(const [tag,id] of Object.entries(p.outbound_block_ids||{})){
    if(id!==row.id)continue;
    const ids=p.outbound_node_ids?.[tag],o=p.body?.outbounds?.find(x=>x.tag===tag);
    const peers=o?.settings?.vnext;
    if(ids?.length!==1||ids[0]!==row.node||!peers?.length||!peers.every(v=>v.port===row.port))return false;
    matches++;
  }
  return matches>0;
}
function portIP(value) {
  if(typeof value!=='string')return '';
  if(value.includes(':')){try{return new URL('http://['+value+']/').hostname.slice(1,-1);}catch{return '';}}
  return value;
}
function socketIP(socket) {
  const addr=socket.local_addr||'';
  return portIP(addr.slice(0,addr.lastIndexOf(':')).replace(/^\[|\]$/g,''));
}
function ownersKey(t) {
  const owners=(t.owners||[]).map(o=>[o.process,o.pid,o.container].join('/')).sort();
  return JSON.stringify([owners,(t.sockets||[]).map(socketIP).sort()]);
}
// Only a socket-specific observation identifies the owner of the selected bind.
function boundSocket(row,t){
  const addr=portIP(row.listen),matches=(t.sockets||[]).filter(s=>socketIP(s)===addr);
  if(matches.length!==1)return null;
  const s=matches[0];
  const owners=s.owners?.length?s.owners:(s.inode?(t.owners||[]).filter(o=>o.socket_inode===s.inode):[]);
  return {owners,inode:s.inode};
}
async function offerSocketRepair(card,row,live){
  const path='flow-tools/agent-policy/'+encodeURIComponent(row.node);
  const p=await opsGet(path);live();
  const standard=p.runtime_version==='v1.3.23';
  const build=p.package?.version;
  const target=standard?build:p.source_available;
  const current=standard?p.installed_manager:p.runtime_version;
  if(!target||!current||!p.agent||!standard&&!current.startsWith('looksmm-'))return;
  if(current===target){opsText(card,'Установлена текущая версия. Повторите проверку, когда диагностика ноды будет доступна.');return;}
  if(p.manager_target===target||p.source_target===target){opsText(card,'Обновление уже в очереди этой ноды.');return;}
  opsButton(opsActions(card),'Исправить учёт порта на '+row.name,async b=>{
    live();const now=await opsGet(path);live();
    if(now.agent!==p.agent||now.runtime_version!==p.runtime_version||now.installed_manager!==p.installed_manager)throw Error('Агент изменился. Повторите проверку.');
    const body=standard?{agent:p.agent,manager_target:target,installed_manager:current}:{agent:p.agent,source_target:target};
    const ack=await opsWrite(path,'PUT',body);live();
    if(ack.manager_target!==target&&ack.source_target!==target&&ack.installed_manager!==target&&ack.runtime_version!==target)throw Error('Панель не подтвердила заказ обновления.');
    b.remove();opsText(card,'Обновление заказано для '+row.name+'. После отчёта ноды нажмите «Проверить порты каскада».');
  });
}
function conflictLocation(doc){
  for(const entry of [doc?.error,doc,...(Array.isArray(doc?.issues)?doc.issues:[])]){
    if(entry?.code!=='flow.listener_port_conflict')continue;
    const p=entry.params||entry.details?.params||{};
    if(typeof p.node_id==='string'&&typeof p.listen_address==='string'&&Number.isInteger(p.port))
      return {id:entry.block_id||entry.block,node:p.node_id,port:p.port,listen:p.listen_address};
  }
}
function portMismatch(row,t,errorText) {
  if(t.free)return false;
  const reported=errorText.includes('flow.listener_port_conflict')&&errorText.includes(row.id)&&errorText.includes(row.node);
  const target=portIP(row.listen),specific=!['','::','0.0.0.0','*'].includes(target);
  const addresses=(t.sockets||[]).map(socketIP);
  const wildcard=addr=>addr==='*'||addr===(target.includes(':')?'::':'0.0.0.0');
  const oldBind=specific&&addresses.some(wildcard);
  const other=boundSocket(row,t)?.owners.some(o=>o.process&&!['rw-core','xray'].includes(o.process));
  return reported || oldBind || (other&&addresses.some(a=>a===target||wildcard(a)));
}
function sameListener(a,b) {
  return a.id===b.id&&a.node===b.node&&a.tag===b.tag&&a.port===b.port&&portIP(a.listen)===portIP(b.listen);
}
function conflictingTransitDraft(plan,rows) {
  const found=[];
  for(const issue of plan.issues||[]){
    if(issue.params?.lint_code!=='NODE_LISTENER_CONFLICT')continue;
    const row=rows.find(r=>r.id===issue.block_id);
    if(!row)continue;
    const peer=rows.find(r=>r.id!==row.id&&r.node===row.node&&r.port===row.port&&
      (portIP(r.listen)===portIP(row.listen)||issue.message?.includes('"'+r.tag+'"')));
    if(peer&&!found.some(pair=>pair.includes(row)&&pair.includes(peer)))found.push([row,peer]);
  }
  return found;
}
async function inspectTCP(node,port,live) {
  const path='node-diagnostics/nodes/'+encodeURIComponent(node)+'/listeners';
  live();
  let task=await opsWrite(path,'POST',{port});
  const id=task.id;
  for(let i=0;i<32;i++){
    live();
    if(task.status==='succeeded'){
      const t=task.result?.targets?.find(t=>t.port===port&&t.protocol==='tcp');
      if(!t?.supported||typeof t.free!=='boolean')break;
      return t;
    }
    if(!id||!['queued','pending','running','dispatched','assigned','in_progress','sent','processing','claimed','leased'].includes(task.status))break;
    await pause(900);live();task=await opsGet(path+'/'+encodeURIComponent(id));
  }
  throw Error('Агент не подтвердил состояние TCP/'+port+'. Повторите проверку.');
}
function editableTransit(graph,group,row) {
  const [parent,member,...rest]=row.id.split('/pool/');
  const main=graph.blocks.find(b=>b.id===parent);
  if(!main||rest.length)throw Error('Не удалось однозначно определить блок маршрута.');
  if(member){
    if(!group||!main.data.node_group_id||group.id!==main.data.node_group_id||group.protected!==false||group.flow_usage_count!==1||
       graph.blocks.filter(b=>b.data?.node_group_id===group.id).length!==1||
       !group.members.some(m=>m.node_id===row.node&&m.enabled&&!m.drained))
      throw Error('Пул общий, защищён или состав изменился. Для независимого переноса выделите ноде отдельный блок или пул.');
  }else if(main.data?.node_group_id)throw Error('Выберите конкретного участника пула.');
  const b=member?group.graph.blocks.find(b=>b.id===member):main;
  if(b?.type!=='transit_node'||b.data.assigned_node_ids?.length!==1||b.data.assigned_node_ids[0]!==row.node||
     (b.data.advanced?.port!=null&&Number(b.data.advanced.port)!==row.port)||
     (b.data.advanced?.listen&&portIP(b.data.advanced.listen)!==portIP(row.listen)))
    throw Error('Настройки блока изменились или блок общий для нескольких нод. Обновите план.');
  return b;
}
function reservedPorts(plan,row) {
  const busy=new Set();
  for(const p of plan.profiles||[])for(const i of p.body?.inbounds||[]){
    const nodes=p.inbound_node_ids?.[i.tag]||p.node_ids;
    if(!nodes?.length||nodes.includes(row.node))busy.add(i.port);
  }
  return busy;
}
// A dialog displays the exact compile response the operator opened. Retain
// only listener metadata; profiles contain credentials and are never cached.
function listenerPlanView(plan) {
  if(!plan.id||!plan.revision||!Array.isArray(plan.profiles)||!Array.isArray(plan.resolved_graph_snapshot?.blocks))return null;
  const rows=transitListeners(plan);
  const blocks=new Map(plan.resolved_graph_snapshot.blocks.map(b=>[b.id,b.data]));
  const groups=new Map((plan.node_group_resolutions||[]).map(g=>[g.block_id,g.group_name]));
  for(const row of rows){
    row.rules=row.rules.map(({source_node_id,source_mode,source_name})=>({source_node_id,source_mode,source_name}));
    row.expectedPort=configuredTransitPort(blocks.get(row.id),row.port);
    row.group=groups.get(row.id.split('/pool/')[0])||row.tag;
    if(row.expectedPort!==row.port){
      row.canMove=hasTransitPeers(plan,row);
      row.reserved=reservedPorts(plan,row).has(row.expectedPort);
    }
  }
  return {id:plan.id,revision:plan.revision,rows,conflicts:conflictingTransitDraft(plan,rows)};
}
let openListenerPlan=null;
function takeListenerView(flow,workspace,dialog) {
  const cached=openListenerPlan;
  if(!cached||cached.flow!==flow||cached.workspace!==workspace||Date.now()>cached.until||
     !dialog.isConnected||(cached.dialog&&cached.dialog!==dialog))return null;
  cached.dialog=dialog;
  return cached.view;
}
function configuredTransitPort(data,currentPort) {
  // Ports captured when enabling IPv6 belong to this exact graph member.
  // Existing graphs without a saved value keep their explicitly configured port.
  const port=data?.axottle_transit_v1?.port;
  return Number.isInteger(port)&&port>0&&port<=65535?port:currentPort;
}
function exactUfwRule(r,source,dest,port) {
  const from=(r.from||'').replace(/\/128$/,'');
  const to=(r.to||'').replace(/\s*\(v6\)\s*$/i,'').trim().split(/\s+/);
  return r.action==='ALLOW IN'&&portIP(from)===portIP(source)&&to.length===2&&
    portIP(to[0].replace(/\/128$/,''))===portIP(dest)&&to[1]===port+'/tcp';
}
async function portFirewall(box,row,plan,readPlan,live) {
  const src=new Set(row.rules.map(r=>r.source_node_id));
  if(!row.listen.includes(':')||src.size!==1||!row.rules.every(r=>r.source_mode==='upstream_node')||!src.values().next().value)return;
  const source=src.values().next().value;
  const task=async(kind,payload)=>{
    live();
    const res=await opsWrite('nodes/'+encodeURIComponent(row.node)+'/agent/tasks/sync','POST',{kind,payload});
    if(!res.ok||!res.result)throw Error('Агент не подтвердил '+kind+'. Проверьте раздел UFW этой ноды.');
    return res.result;
  };
  async function review(revalidate=true){
    live();
    if(revalidate){
      const fresh=await readPlan();
      const current=transitListeners(fresh).find(r=>sameListener(r,row));
      if(fresh.revision!==plan.revision||!current?.rules.length||!current.rules.every(v=>v.source_node_id===source&&v.source_mode==='upstream_node'))
        throw Error('Маршрут изменился. Откройте свежий план.');
    }
    live();
    const [a,b]=await Promise.all([source,row.node].map(id=>opsGet('nodes/'+encodeURIComponent(id)+'/network')));
    const ips=transitChoices(a,[]),dest=transitChoices(b,[]).find(ip=>portIP(ip)===portIP(row.listen));
    if(a.node_id!==source||b.node_id!==row.node||ips.length!==1||!dest)throw Error('Источник или адрес назначения IPv6 неоднозначен. Проверьте адреса нод.');
    const ufw=await task('ufw.status',{});
    if(ufw.enabled!==true||!Array.isArray(ufw.rules))throw Error('Активный UFW не подтверждён. Проверьте сетевой экран ноды и хостера.');
    const payload={action:'allow_port',port:row.port,protocol:'tcp',source:ips[0],destination:dest,direction:'in',protected_ports:[22]};
    return {payload,found:ufw.rules.some(r=>exactUfwRule(r,ips[0],dest,row.port))};
  }
  const action=opsActions(box);
  opsButton(action,'Проверить доступ в UFW по IPv6',async()=>{
    const result=await review(false);live();action.replaceChildren();
    if(result.found){opsText(action,'В UFW есть адресное правило IPv6 для этой связи.');return;}
    const p=result.payload,expected='ufw allow in from '+p.source+' to '+p.destination+' port '+p.port+' proto tcp';
    const preview=async()=>{
      const v=await task('ufw.preview',p);
      if(v.requires_enhanced_confirmation!==false||v.action!=='allow_port'||v.commands?.length!==1||v.commands[0]!==expected)throw Error('Проверьте предложенное правило во вкладке UFW ноды.');
    };
    await preview();live();
    opsText(action,'Адресное правило для '+p.source+' → ['+p.destination+']:'+p.port+' не найдено.');
    opsButton(action,'Разрешить TCP/'+p.port+' от '+row.rules[0].source_name,async()=>{
      const again=await review();live();
      if(JSON.stringify(again.payload)!==JSON.stringify(p))throw Error('Адрес ноды изменился. Повторите проверку.');
      if(!again.found){
        await preview();live();
        await task('ufw.apply_rule',{...p,confirmed:true,enhanced_confirmed:false});
      }
      if(!(await review()).found)throw Error('Правило не подтверждено повторным чтением UFW. Проверьте вкладку UFW.');
      live();action.replaceChildren();opsText(action,'UFW подтвердил правило для этой связи.');
    });
  });
}
async function portDraft(unit,row) {
  const graph=await opsGet(unit+'/graph');
  const main=graph.blocks.find(b=>b.id===row.id.split('/pool/')[0]);
  const groupPath=main?.data?.node_group_id?'node-groups/'+encodeURIComponent(main.data.node_group_id):null;
  const group=groupPath?await opsGet(groupPath):null;
  const block=editableTransit(graph,group,row);
  return {graph,group,block,path:groupPath||unit+'/graph'};
}
async function writePort(draft,port,live) {
  const {group,graph,block,path}=draft;
  const edited=nativeGraph(group?group.graph:graph);
  const target=edited.blocks.find(b=>b.id===block.id);
  target.data.advanced={...target.data.advanced,port};
  live();
  if(group){
    await opsWrite(path,'PUT',{name:group.name,type:group.type,policy:group.policy,members:group.members,graph:edited,expected_revision:group.revision});
  }else{
    await query('/api/v1/'+path,'PUT',{'Content-Type':'application/json','X-Axottle-Graph-Stamp':graph.id+'@'+graph.updated_at},JSON.stringify(edited));
  }
}
function verifyPortPlan(before,after,row,port) {
  const next=transitListeners(after),desired={...row,port};
  if(!next.some(r=>sameListener(r,desired))||!hasTransitPeers(after,desired))return false;
  const prior=transitListeners(before);
  return prior.length===next.length && prior.filter(r=>!sameListener(r,row)).every(r=>next.some(n=>sameListener(n,r))&&
    (!hasTransitPeers(before,r)||hasTransitPeers(after,r)));
}
// Keep only the identity sent by the native Apply button. Reading /compile-plan
// after an error can return a different draft, even for this same dialog.
let submittedApply=null,applySequence=0;
function rememberApply(input,init) {
  const request=input instanceof Request?input:null;
  if((init?.method||request?.method||'GET').toUpperCase()!=='POST')return;
  const url=new URL(request?.url||input,location.href);
  const flow=url.pathname.match(/^\/api\/v1\/connection-units\/([\w-]+)\/apply$/)?.[1];
  if(!flow||url.origin!==location.origin||location.pathname.match(flowPath)?.[1]!==flow)return;
  const dialog=[...document.querySelectorAll('[role=dialog]')].find(d=>(d.textContent||'').includes('План изменений'));
  if(!dialog)return;
  const workspace=project(),attempt={workspace,flow,dialog,sequence:++applySequence};
  submittedApply=attempt;
  const record=raw=>{
    try {
      const body=JSON.parse(raw);
      if(typeof body.expected_compile_plan_id==='string'&&typeof body.expected_compile_revision==='string'){
        attempt.id=body.expected_compile_plan_id;
        attempt.revision=body.expected_compile_revision;
        attempt.ordinary=Object.entries(body).every(([key,value])=>
          ['expected_compile_plan_id','expected_compile_revision'].includes(key) || value===false);
      }
    }catch{}
  };
  if(typeof init?.body==='string')record(init.body);
  else if(request&&!init?.body)void request.clone().text().then(record).catch(()=>{});
  return attempt;
}
async function beforeApply(a,fetcher){
  // A new plan ID can be generated inside Apply. Record the active version
  // before sending the POST so an old or concurrent receipt cannot confirm it.
  try{
    const r=await fetcher('/api/v1/connection-units/'+encodeURIComponent(a.flow),{
      headers:{'X-Axottle-Project':a.workspace},cache:'no-store',signal:AbortSignal.timeout(2500)
    });
    if(!r.ok)return;
    const u=await r.json();
    if(u.id===a.flow && u.project_id===a.workspace && u.draft_version_id){
      a.previous=u.active_version_id||null;
      a.draft=u.draft_version_id;
    }
  }catch{}
}
// Publication and the final post-apply receipt are separate durable events.
// Only report the version after it matches the submitter's current draft.
function watchApplyProgress(a, fetcher) {
  const box=a.dialog;
  let timer, badge, stopped=false;
  const controller=new AbortController();
  const live=()=>!stopped && submittedApply===a && box.isConnected && project()===a.workspace && location.pathname.match(flowPath)?.[1]===a.flow;
  const display=text=>{
    if(!badge){
      badge=element('p','',diagText);
      badge.setAttribute('role','status');
      const body=box.querySelector('[data-ops-kind=listener]')||box;
      body.append(badge);
    }
    badge.textContent=text;
  };
  const path='/api/v1/connection-units/'+encodeURIComponent(a.flow);
  const get=async path=>{
    const response=await fetcher(path,{headers:{'X-Axottle-Project':a.workspace},cache:'no-store',
      signal:AbortSignal.any([controller.signal,AbortSignal.timeout(6000)])});
    if(response.ok)return response.json();
  };
  const check=async()=>{
    if(!live())return;
    if(!document.hidden){
      if(!badge)display('Применение выполняется. Ожидаем подтверждение Engine.');
      try{
        const u=await get(path);
        if(live() && u?.id===a.flow && u.project_id===a.workspace && u.active_version_id &&
            a.previous!==undefined && u.active_version_id!==a.previous){
          const v=await get(path+'/versions/'+encodeURIComponent(u.active_version_id));
          if(live() && Number.isInteger(v?.version_number) && ['exact','recompiled'].includes(activeRevision(a,u,v,a.flow,a.workspace))){
            display('Версия v'+v.version_number+' активна. Ожидаем итог проверок.');
            return;
          }
        }
      }catch{}
    }
    if(live())timer=setTimeout(check,20000);
  };
  timer=setTimeout(check,15000);
  return ()=>{stopped=true; clearTimeout(timer); controller.abort(); badge?.remove();};
}
// Keep only the reviewed rule summary. Native compile/recheck can complete
// after the dialog mounts, so update the same element on each compile response.
let cascadeReview=null,cascadeCompileSequence=0;
function showCascadeReview(box,plan,flow,workspace){
  if(!box?.isConnected||project()!==workspace)return;
  const old=box.querySelector('[data-cascade-review]');
  if(!plan||plan.bundle_id!==flow||plan.project_id!==workspace||plan.status!=='compiled'||!Array.isArray(plan.cascade_firewall_review?.rules)){
    old?.remove();return;
  }
  const {token,rules}=plan.cascade_firewall_review;
  if(!/^[a-f0-9]{64}$/.test(token)||!rules.length)return;
  if(old?.dataset.cascadeReview===token)return;
  const note=element('div','','grid gap-1');note.dataset.cascadeReview=token;
  Object.assign(note.dataset,{plan:plan.id,revision:plan.revision,flow,workspace});
  opsText(note,'При подтверждении агент проверит и при необходимости добавит адресные правила UFW.');
  for(const row of rules)opsText(note,row);
  if(old)old.replaceWith(note);else box.prepend(note);
}
function watchNativeRequests(){
  const original=panelReads(window.fetch.bind(window));
  window.fetch=function(input,init){
    const req=input instanceof Request?input:null,url=new URL(req?.url||input,location.href);
    const resource=url.origin===location.origin&&url.pathname.match(/^\/api\/v1\/connection-units\/([\w-]+)\/(compile|compile-plan)$/);
    const method=(init?.method||req?.method||'GET').toUpperCase();
    if(method==='GET' && url.origin===location.origin && url.pathname==='/api/v1/nodes' && /^\/new\/nodes\/?$/.test(location.pathname)){
      queueMicrotask(mountNodeDirectory);
    }
    const writing=resource?.[2]==='compile'&&method==='POST';
    if(!['GET','HEAD'].includes(method)&&!writing&&url.origin===location.origin&&
       /^\/api\/v1\/(?:auth|projects|connection-units|node-groups)(?:\/|$)/.test(url.pathname)){
      ++cascadeCompileSequence;
      openListenerPlan=null;
    }
    if(resource&&(writing||resource[2]==='compile-plan'&&method==='GET')){
      const compileFlow=resource[1],workspace=project();
      const sequence=writing?++cascadeCompileSequence:cascadeCompileSequence;
      const panelBox=()=>document.querySelector('[role=dialog] [data-ops-kind=listener]');
      if(writing){openListenerPlan=null;cascadeReview=null;showCascadeReview(panelBox(),null,compileFlow,workspace);}
      return original.call(this,input,init).then(async response=>{
        if(response.ok)try{
          const plan=await response.clone().json();
          if(sequence===cascadeCompileSequence&&(writing||!cascadeReview||cascadeReview.bundle_id!==compileFlow||cascadeReview.project_id!==workspace)&&plan.bundle_id===compileFlow&&plan.project_id===workspace){
            const {bundle_id,project_id,status,id,revision,cascade_firewall_review}=plan;
            cascadeReview={bundle_id,project_id,status,id,revision,cascade_firewall_review};
            if(writing&&project()===workspace&&location.pathname.match(flowPath)?.[1]===compileFlow){
              const dialog=panelBox()?.closest('[role=dialog]')||null;
              openListenerPlan={flow:compileFlow,workspace,dialog,until:Date.now()+120000,view:listenerPlanView(plan)};
            }
            if(location.pathname.match(flowPath)?.[1]===compileFlow)showCascadeReview(panelBox(),cascadeReview,compileFlow,workspace);
          }
        }catch{}
        return response;
      });
    }
    let site;
    try{site=nativeSiteInstall(input,init);}catch{}
    if(site)return handleSiteInstall(site,input,init,original.bind(this));
    let warp,attempt;
    try{warp=nativeWarpStatus(input,init);attempt=rememberApply(input,init);}catch{}
    if(attempt)return beforeApply(attempt,original.bind(this)).then(async()=>{
      const headers=new Headers(init?.headers??(input instanceof Request?input.headers:undefined));
      headers.set('X-Axottle-Apply-Receipt','2');
      const note=attempt.dialog.querySelector('[data-cascade-review]')?.dataset;
      if(note&&note.plan===attempt.id&&note.revision===attempt.revision&&note.workspace===attempt.workspace&&note.flow===attempt.flow)headers.set('X-Axottle-Cascade-Review',note.cascadeReview);
      const finishProgress=watchApplyProgress(attempt,original.bind(this));
      let response;
      try{response=await original.call(this,input,{...init,headers});}finally{finishProgress();}
      if((response.ok||response.status===409) && response.headers.get('X-Axottle-Apply-Receipt')==='verified'){
        let data;
        try{
          const warning=response.headers.get('X-Axottle-Apply-Warning');
          data=warning?JSON.parse(warning):await response.clone().json();
        }catch{}
        if(data?.code==='flow.apply_partial' && data.result?.status==='partial')attempt.partial=data.result;
        if(response.ok && data?.status==='partial' && data.apply_version_id && Number.isInteger(data.version_number)){
          attempt.completedWarning=data;
          opsSchedule();
        }
      }
      if(!response.ok&&response.status!==503){
        try{attempt.conflict=conflictLocation(await response.clone().json());}catch{}
      }
      attempt.notForwarded=response.status===503 && response.headers.get('X-Axottle-Apply-State')==='not-forwarded';
      return response;
    });
    if(warp)return waitWarpStatus(original.bind(this),init,warp).then(reply=>{
      if(location.pathname.replace(/\/$/,'')==='/new/nodes/'+warp.node){
        const history=document.querySelector('[data-ops-kind=warp]');
        history?.dispatchEvent(new Event('axottle-warp-reviewed'));
      }
      return reply;
    });
    return original.apply(this,arguments);
  };
}
function submittedVersion(a,u,v,flow,workspace){
  return !!a?.id && !!a.revision && a.flow===flow && a.workspace===workspace &&
    u?.project_id===workspace && u.id===flow && u.active_version_id===v?.id && !!v?.id &&
    v.bundle_id===flow && v.status==='applied' && v.compile_plan_id===a.id &&
    v.normalized_model?.compile_revision===a.revision;
}
function activeRevision(a,u,v,flow,workspace){
  if(submittedVersion(a,u,v,flow,workspace))return a.ordinary===false && a.previous===v.id?'same':'exact';
  if(!a?.id||!a.revision||a.flow!==flow||a.workspace!==workspace||u?.project_id!==workspace||
     u.id!==flow||!v?.id||u.active_version_id!==v.id||v.bundle_id!==flow||v.status!=='applied'||
     v.normalized_model?.compile_revision!==a.revision)return 'pending';
  if(a.ordinary && a.draft && a.previous!==undefined && v.id!==a.previous &&
     v.normalized_model.source_draft_version_id===a.draft)return 'recompiled';
  return 'same';
}
function ambiguousApply(text){
  if(/flow\.[a-z_]+/i.test(text.replace(/flow\.apply_failed/gi,'')))return false;
  return !text.trim() || /HTTP\s+(502|503|504)\b|timed?\s*out|networkerror|failed to fetch|gateway timeout|network request failed/i.test(text) ||
    !/message|correlation|HTTP\s+\d{3}|params/i.test(text);
}
function partialMessage(receipt) {
  const reasons={
    remnawave_sync_timeout:'Remnawave не завершил синхронизацию за отведённое время.',
    transit_squad_check:'Проверка сквада отметила только служебные входы каскада.',
    panel_bindings:'В выбранном скваде отсутствует часть привязок входов.',
    runtime_routes:'Проверка ещё не подтвердила все пути маршрута.'
  };
  return ['Версия применена частично.',...Object.keys(reasons).filter(key=>receipt.issues?.includes(key)).map(key=>reasons[key])].join(' ');
}
function mountApplyWarning(flow){
  const a=submittedApply, out=a?.completedWarning,main=document.querySelector('main');
  if(!main)return;
  if(!out||a.flow!==flow||a.workspace!==project()){
    main.querySelector(':scope > [data-ops-kind=applywarning]')?.remove();
    return;
  }
  opsMount(main,'applywarning:'+flow+':'+out.apply_version_id,box=>{
    box.setAttribute('role','status');
    opsText(box,'Сохранена v'+out.version_number+'. '+partialMessage(out));
    const actions=opsActions(box);
    opsLink(actions,'Здоровье маршрута','/new/health#flow-'+encodeURIComponent(flow));
    opsButton(actions,'Закрыть',()=>{delete a.completedWarning;box.remove();});
  },true);
}
function mountVersionOutcome(flow) {
  if(new URLSearchParams(location.search).get('tab')!=='versions')return;
  const marker=[...document.querySelectorAll('main span')].find(e=>/^(текущая|current)$/i.test(e.textContent.trim()));
  const label=marker?.parentElement;
  const number=label?.textContent && [...label.children].find(e=>/^v[0-9]+$/.test(e.textContent.trim()))?.textContent.trim();
  if(!number)return;
  opsMount(label.parentElement,'versionresult:'+flow+':'+number,box=>{
    box.hidden=true;
    const live=opsScope(box),unit='connection-units/'+encodeURIComponent(flow);
    void (async()=>{
      try{
        const u=await opsGet(unit);
        if(!live()||u.id!==flow||u.project_id!==project()||!u.active_version_id)return;
        const {outcome}=await opsGet('flow-tools/apply-outcome/'+encodeURIComponent(flow)+'/'+encodeURIComponent(u.active_version_id));
        if(!live()||!outcome||outcome.apply_version_id!==u.active_version_id||'v'+outcome.version_number!==number)return;
        if(outcome.status==='partial'){
          opsText(box,partialMessage(outcome));
          box.hidden=false;
        }
      }catch{}
    })();
  });
}
function showApplyReceipt(dialog,flow) {
  const existing=dialog.querySelector('[data-ops-kind=receipt]');
  const workspace=project(),unit='connection-units/'+encodeURIComponent(flow);
  const a=submittedApply?.workspace===workspace&&submittedApply.flow===flow&&submittedApply.dialog===dialog?submittedApply:null;
  const title=[...dialog.querySelectorAll('div,p,strong,h3,h4')].find(e=>!e.childElementCount&&e.textContent.trim()==='Не удалось применить Flow');
  const nativePartial=a?.partial && [...dialog.querySelectorAll('details')].find(d=>d.textContent.includes('flow.apply_partial'));
  const content=title?.parentElement||nativePartial?.parentElement,details=content?.querySelector('details');
  if(!content||(!a?.partial && !ambiguousApply(details?.textContent||''))){
    existing?.remove();return;
  }
  opsMount(content,'receipt:'+flow+':'+(a?.id||'unknown')+':'+(a?.revision||'')+':'+(a?.sequence||0),box=>{
    const live=opsScope(box);
    box.setAttribute('role','status');
    if(a?.partial){
      box.dataset.partial='true';
      opsText(box,'Версия v'+a.partial.version_number+' записана. '+partialMessage(a.partial));
      const row=opsActions(box);
      opsLink(row,'Здоровье маршрута','/new/health#flow-'+encodeURIComponent(flow));
      opsLink(row,'Версии Flow','/new/connection-units/'+encodeURIComponent(flow)+'?tab=versions');
      return;
    }
    if(a?.notForwarded){
      opsText(box,'Core не смог связаться с Engine до отправки плана. Черновик доступен. После восстановления панели можно повторить применение.');
      opsLink(opsActions(box),'Версии Flow','/new/connection-units/'+encodeURIComponent(flow)+'?tab=versions');
      return;
    }
    let running=false;
    const valid=()=>live()&&(!a||a===submittedApply)&&content.contains(title)&&ambiguousApply(content.querySelector('details')?.textContent||'');
    async function check(){
      if(running)return;
      running=true;box.replaceChildren();delete box.dataset.partial;delete box.dataset.saved;
      const transport=details?.textContent.match(/HTTP\s+(502|503|504)/i)?.[0];
      const status=element('p','Сверяем результат с историей Flow…',diagText);box.append(status);
      if(a?.id && transport)box.dataset.checking='true';
      try{
        const until=Date.now()+8.5*60*1000;
        for(let delay=0;;delay=delay?Math.min(delay*2,30000):2000){
          if(delay)await pause(Math.min(delay,Math.max(0,until-Date.now())));
          if(!valid())return;
          try{
            const u=await opsGet(unit);
            const v=u.active_version_id?await opsGet(unit+'/versions/'+encodeURIComponent(u.active_version_id)):null;
            if(!valid())return;
            const result=activeRevision(a,u,v,flow,workspace);
            if(result==='exact'||result==='recompiled'){
              box.dataset.saved='true';
              const log=await opsGet('flow-tools/apply-outcome/'+encodeURIComponent(flow)+'/'+encodeURIComponent(v.id)).catch(()=>null);
              if(!valid())return;
              const receipt=log?.outcome?.apply_version_id===v.id && log.outcome.compile_plan_id===v.compile_plan_id?log.outcome:null;
              const active='Активна v'+v.version_number+' от '+opsDate(v.applied_at)+'. ';
              if(receipt&&['applied','partial'].includes(receipt.status)){
                status.textContent=active+(receipt.status==='partial'?partialMessage(receipt):'Применение завершено, проверки пройдены.');
                box.dataset[receipt.status==='partial'?'partial':'confirmed']='true';
              }else{
                status.textContent=active+'Конфигурация записана. Итог завершающих проверок пока не подтверждён.';
                // A version is committed before the final checks. Keep polling
                // for their outcome while the journal is available.
                if(log && Date.now()<until)continue;
              }
              break;
            }
            status.textContent=(v?.status==='applied'?'Активна v'+v.version_number+' от '+opsDate(v.applied_at)+'. ':'')+
              (result==='same'?'В этой версии уже есть отправленная конфигурация. Завершение этой операции пока не подтверждено.':
               a?.id?'Ожидаем запись отправленной конфигурации в Engine.':'Идентификатор отправленного плана неизвестен.');
          }catch{if(valid())status.textContent='Engine пока не ответил на проверку активной версии.';}
          if(!a?.id||Date.now()>=until)break;
        }
        if(!valid())return;
        const row=opsActions(box);
        if(!box.dataset.confirmed&&!box.dataset.partial)opsButton(row,'Сверить версию',check);
        opsLink(row,'Версии Flow','/new/connection-units/'+encodeURIComponent(flow)+'?tab=versions');
        opsLink(row,'Здоровье маршрута','/new/health#flow-'+encodeURIComponent(flow));
      }finally{delete box.dataset.checking;running=false;}
    }
    void check();
  },true);
}
const listenerGuards=new WeakMap();
function mountTransitListeners(flow) {
  if(!document.querySelector('[role=dialog]'))return;
  const dialog=[...document.querySelectorAll('[role=dialog]')].find(d=>(d.textContent||'').includes('План изменений'));
  const root=dialog?.querySelector('[class*="overflow-y-auto"]');
  if(!root||!project())return;
  showApplyReceipt(dialog,flow);
  opsMount(root,'listener:'+flow,box=>{
    const unit='connection-units/'+encodeURIComponent(flow),scope=opsScope(box);
    const live=()=>{if(!scope())throw Error('План закрыт или выбран другой проект.');};
    const readPlan=async()=>{
      live();const p=await opsGet(unit+'/compile-plan');live();
      if(p.bundle_id!==flow||p.project_id!==project()||!p.revision)throw Error('Откройте свежий план этого маршрута.');
      return p;
    };
    let stale=false,saving=false,sequence=0;
    function guard(e){
      if(e.target.closest?.('button')?.textContent.trim()==='Проверить заново')submittedApply=null;
      if((stale||saving)&&e.target.closest?.('button')?.textContent.includes('Подтвердить и применить')){
        e.preventDefault();e.stopImmediatePropagation();
      }
    }
    listenerGuards.get(dialog)?.abort();
    const guardCtl=new AbortController();
    listenerGuards.set(dialog,guardCtl);
    dialog.addEventListener('click',guard,{capture:true,signal:guardCtl.signal});
    const controls=opsActions(box),out=element('div','','grid gap-2');out.setAttribute('role','status');box.append(out);
    function reopen(){
      location.reload();
    }
    async function check(){
      const number=++sequence,valid=()=>{live();if(number!==sequence)throw Error('Проверка обновлена.');};
      out.replaceChildren();
      const p=takeListenerView(flow,project(),dialog)||listenerPlanView(await readPlan());
      valid();
      if(!p)throw Error('Компилятор не вернул данные о портах этого плана.');
      const {rows,conflicts:duplicates}=p,errorText=dialog.textContent;
      if(duplicates.length){
        for(const [a,b] of duplicates){
          const names=[a,b].map(r=>r.group);
          opsText(out,a.name+' · TCP/'+a.port+' · '+names.join(' и ')+'. Обе ветки создают вход на '+a.listen+'.');
          opsText(out,'Оставьте один транзитный блок для этой ноды и направьте ветки к нему. Условия выхода задайте на связях после общего входа.');
        }
        return;
      }
      const recent=submittedApply?.dialog===dialog&&submittedApply.workspace===project()&&submittedApply.flow===flow&&submittedApply.id===p.id?submittedApply.conflict:null;
      const detail=[...dialog.querySelectorAll('details')].find(d=>d.textContent.includes('flow.listener_port_conflict'))?.textContent||'';
      let implicated=recent?rows.find(r=>r.node===recent.node&&r.port===recent.port&&portIP(r.listen)===portIP(recent.listen)&&(!recent.id||recent.id===r.id)):
        rows.find(r=>detail.includes(r.id)&&detail.includes(r.node));
      if(!implicated && ((dialog.textContent||'').includes('Порт уже используется')||detail)){
        try{
          const audit=await opsGet('audit-log?limit=80');valid();
          const events=(Array.isArray(audit)?audit:audit.events||audit.entries||audit.items||[]).filter(e=>e.resource_id===flow&&e.resource_type==='connection_unit'&&e.action==='connection_units.apply');
          const last=events.sort((a,b)=>Date.parse(b.created_at)-Date.parse(a.created_at))[0],m=last?.metadata;
          if(last?.status==='failed'&&m?.issue_code==='flow.listener_port_conflict'&&m.project_id===project()){
            implicated=rows.find(r=>r.node===m.node_id&&r.id===m.block_id&&r.port===m.port&&portIP(r.listen)===portIP(m.listen_address));
            if(implicated)opsText(out,'Последняя ошибка применения · '+opsDate(last.created_at)+' · '+implicated.name+'. Проверяем текущее состояние.');
          }
        }catch{valid();}
      }
      if(!rows.length){opsText(out,'В плане нет назначенных нодам транзитных TCP-входов.');return;}
      async function display(row){
        valid();
        const card=element('div','','grid gap-1');out.append(card);
        const status=element('p',row.name+' · TCP/'+row.port+' · опрашиваем агента…',diagText);card.append(status);
        const stillHere=()=>{valid();if(!card.isConnected)throw Error('Выбор ноды изменился.');};
        try{
          const socket=await inspectTCP(row.node,row.port,stillHere);stillHere();
          const binding=boundSocket(row,socket);
          const owners=(binding?.owners||[]).map(o=>(o.process||'процесс')+(o.pid?' (PID '+o.pid+')':'')).join(', ');
          const addrs=[...new Set((socket.sockets||[]).map(socketIP).filter(Boolean))].join(', ');
          status.textContent=row.name+' · '+row.listen+' · TCP/'+row.port+' · '+(socket.free?'порт свободен':binding?(owners||'агент не указал владельца этого сокета'):'точная привязка отсутствует')+'.';
          const port=row.expectedPort;
          if(port===row.port){
            if(binding&&!binding.owners.length){
              opsText(card,'Порт занят на этом адресе. В отчёте агента нет связи между сокетом и PID. Для проверки нужен агент с учётом владельца каждого сокета.');
              await offerSocketRepair(card,row,stillHere);
            }else if(portMismatch(row,socket,detail)||row===implicated&&!socket.free){
              const ownName=(binding?.owners||[]).some(o=>['rw-core','xray'].includes(o.process));
              opsText(card,ownName?'Штатный TCP/'+port+' сохранён. Агент видит работающий вход. Сверьте его адрес и зафиксированную версию Flow перед перепривязкой.':'Штатный TCP/'+port+' занят. Владельца можно проверить в службах ноды.');
              opsLink(opsActions(card),'Владелец порта','/new/nodes/'+encodeURIComponent(row.node));
              const unitState=await opsGet(unit);stillHere();
              if(unitState.state?.applied?.transition==='applying')
                opsText(card,'Engine ещё не подтвердил новую версию. Повторный запуск может затронуть действующие соединения.');
              opsLink(opsActions(card),'Версии Flow','/new/connection-units/'+encodeURIComponent(flow)+'?tab=versions');
            }else if(socket.free&&errorText.includes('flow.listener_port_conflict')&&errorText.includes(row.id)&&errorText.includes(row.node)){
              const retry=[...dialog.querySelectorAll('button')].find(b=>b.textContent.trim()==='Проверить заново');
              if(retry)opsButton(opsActions(card),'Пересобрать план на TCP/'+row.port,()=>retry.click());
            }else if(!socket.free&&addrs)opsText(card,(socket.sockets||[]).some(s=>socketIP(s)===portIP(row.listen))?'Адрес слушателя совпадает с планом.':'Для этого входа конфликт адресов не подтверждён.');
            await portFirewall(card,row,p,readPlan,stillHere);return;
          }
          if(!row.canMove)throw Error('Компилятор не подтвердил порт у обеих сторон каскада. Проверьте связь в холсте.');
          const draft=await portDraft(unit,row);stillHere();
          if(configuredTransitPort(draft.block.data,row.port)!==port)throw Error('Штатный порт в черновике изменился. Обновите план.');
          if(row.reserved||!(await inspectTCP(row.node,port,stillHere)).free)
            throw Error('Штатный TCP/'+port+' занят. Проверьте владельца на ноде.');
          stillHere();opsText(card,'Штатный TCP/'+port+' свободен. Панель может восстановить его у обеих сторон каскада.');
          opsButton(card,'Вернуть штатный TCP/'+port+' в черновике',async()=>{
            if(saving||stale)return;
            saving=true;let attempted=false;
            try{
              const fresh=await readPlan(),current=transitListeners(fresh).find(r=>sameListener(r,row));
              if(!current||p.revision!==fresh.revision||!hasTransitPeers(fresh,current)||reservedPorts(fresh,current).has(port))throw Error('План изменился. Проверьте его заново.');
              const latest=await portDraft(unit,current);
              if(latest.path!==draft.path||latest.graph.id!==draft.graph.id||latest.graph.updated_at!==draft.graph.updated_at||
                latest.group?.revision!==draft.group?.revision)throw Error('Черновик изменился. Повторите проверку.');
              const owner=await inspectTCP(row.node,row.port,stillHere);
              if(socket.free!==owner.free||ownersKey(socket)!==ownersKey(owner)||configuredTransitPort(latest.block.data,row.port)!==port||!(await inspectTCP(row.node,port,stillHere)).free)
                throw Error('Состояние портов изменилось. Повторите проверку.');
              stillHere();attempted=true;await writePort(latest,port,stillHere);
              stillHere();const compiled=await opsWrite(unit+'/compile','POST',{});
              if(compiled.bundle_id!==flow||compiled.project_id!==project()||!verifyPortPlan(fresh,compiled,row,port))
                throw Error('Обе стороны переноса не подтверждены компилятором. Проверьте порт в черновике.');
              stillHere();out.replaceChildren();opsText(out,'Черновик сохранён. Компилятор подтвердил TCP/'+port+' у входа и на предыдущем узле.');
              await portFirewall(out,{...row,port,rules:transitListeners(compiled).find(r=>sameListener(r,{...row,port})).rules},compiled,readPlan,live);
            }catch(e){if(scope())opsText(out,e.message);}
            finally{
              saving=false;
              if(attempted&&scope()){
                stale=true;controls.replaceChildren();
                const confirm=[...dialog.querySelectorAll('button')].find(b=>b.textContent.includes('Подтвердить и применить'));
                if(confirm)confirm.disabled=true;
                opsButton(controls,'Обновить холст',reopen);
                opsText(out,'После проверки обновите холст и откройте «Применить изменения» для нового плана.');
              }
            }
          });
        }catch(e){if(scope()&&card.isConnected)opsText(card,e.message);}
      }
      if(implicated){await display(implicated);return;}
      if(rows.length<=4){for(const row of rows)await display(row);return;}
      const choose=picker(out,'Нода',rows.map((r,i)=>[String(i),r.name+' · '+r.listen+' · TCP/'+r.port]));
      const initial=Array.from(out.children);
      choose.onchange=async()=>{if(saving||stale)return;for(const child of [...out.children])if(!initial.includes(child))child.remove();await display(rows[Number(choose.value)]);};
      await display(rows[Number(choose.value)]);
    }
    const workspace=project();
    if(cascadeReview?.bundle_id===flow&&cascadeReview.project_id===workspace)showCascadeReview(box,cascadeReview,flow,workspace);
    opsButton(controls,'Проверить порты каскада',async()=>{if(!saving&&!stale)await check();});
  });
  const box=root.querySelector('[data-ops-kind=listener]');
  const dialogText=dialog.textContent||'';
  const conflict=dialogText.includes('flow.listener_port_conflict')||dialogText.includes('NODE_LISTENER_CONFLICT')||dialogText.includes('Порт уже используется');
  if(box&&conflict&&!box.dataset.portConflict){
    box.dataset.portConflict='1';
    const button=[...box.querySelectorAll('button')].find(b=>b.textContent==='Проверить порты каскада');
    if(button&&!button.disabled)button.click();
  }else if(box&&!conflict&&box.dataset.portConflict)delete box.dataset.portConflict;
}
