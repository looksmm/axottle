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
async function draftIPv6Peer(graph,loadGroup,own,node,ip,port) {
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
      if(otherPort===Number(port)&&(listen==='::'||listen==='*'||portIP(listen)===portIP(ip)))return group?.name||b.data.name||b.id;
    }
  }
  return '';
}
function nativeGraph(g) {
  const strip=({graph_id,bundle_id,...value})=>structuredClone(value);
  return {layout:structuredClone(g.layout||{}),blocks:g.blocks.map(strip),edges:g.edges.map(strip)};
}
async function edgeIPv6(menu,action,flow,edge) {
  const prior=menu.querySelector('[data-ipv6-editor]');
  if(prior){prior.remove();return;}
  const box=element('div','','grid gap-2 px-2.5 py-2 text-[12px] text-[var(--axo-text)]');
  box.dataset.ipv6Editor='';action.after(box);
  for(const name of ['pointerdown','click','keydown'])box.addEventListener(name,e=>{if(e.key!=='Escape')e.stopPropagation();});
  const status=element('p','Проверяем IPv6 на нодах…',diagText);box.append(status);status.setAttribute('role','status');
  const workspace=project(),url=location.pathname;
  const live=()=>box.isConnected&&project()===workspace&&location.pathname===url;
  const unit='/api/v1/connection-units/'+encodeURIComponent(flow);
  async function get(path){
    if(!live())throw Error('Выбор маршрута изменился.');
    return query(path,'GET');
  }
  function singleHop(graph,blockID){
    if((graph.edges||[]).filter(e=>e.target_block_id===blockID).length>1)
      throw Error('Несколько связей используют один вход. Для отдельной настройки выделите ему собственный блок.');
  }
  try{
    const graph=await get(unit+'/graph');
    const link=graph.edges.find(e=>e.id===edge);
    const block=id=>graph.blocks.find(b=>b.id===id);
    const from=block(link?.source_block_id),to=block(link?.target_block_id);
    if(!from||!['entry_node','transit_node'].includes(from.type)||to?.type!=='transit_node')throw Error('Выберите связь между двумя серверными блоками.');

    const groups=new Map();
    async function members(b) {
      const gid=b.data.node_group_id;
      if(!gid)return (b.data.assigned_node_ids||[]).map(id=>({id,block:b}));
      if(!groups.has(gid))groups.set(gid,await get('/api/v1/node-groups/'+encodeURIComponent(gid)));
      const group=groups.get(gid), allowed=new Set(group.members.filter(m=>m.enabled&&!m.drained).map(m=>m.node_id));
      return group.graph.blocks.filter(p=>['entry_node','transit_node'].includes(p.type)).flatMap(p=>
        (p.data.assigned_node_ids||[]).filter(id=>allowed.has(id)).map(id=>({id,block:p})));
    }
    const src=await members(from),targets=await members(to);
    if(!src.length||!targets.length)throw Error('Сначала назначьте ноды обоим блокам.');
    const gid=to.data.node_group_id,group=groups.get(gid);
    const shared=group && (group.protected || group.flow_usage_count!==1 || graph.blocks.filter(b=>b.data.node_group_id===gid).length!==1);
    const {nodes}=await get('/api/v1/nodes'),names=new Map(nodes.map(n=>[n.id,n.name]));
    const networks=new Map();
    async function net(id) {
      if(!networks.has(id))networks.set(id,get('/api/v1/nodes/'+encodeURIComponent(id)+'/network').then(n=>n.node_id===id?n:null));
      return networks.get(id);
    }
    const sources=await Promise.all(src.map(s=>net(s.id).catch(()=>null)));
    const sourceReady=sources.every(n=>transitChoices(n,[]).length);
    if(!live())return;
    status.remove();
    const target=picker(box,'Выход',targets.map(t=>[t.block.id+'|'+t.id,names.get(t.id)||t.id]));
    const options=element('div','','grid gap-2');box.append(options,status);
    let epoch=0;
    async function selectTarget() {
      const token=++epoch;
      options.replaceChildren();status.textContent='Подбираем адрес…';
      try{
        const chosen=targets.find(t=>t.block.id+'|'+t.id===target.value),b=chosen.block;
        showIPv6Evidence(options,flow,edge,src,chosen,names);
        singleHop(graph,to.id);
        if(shared)throw Error('Для изменения общего или защищённого пула выделите отдельный пул на этой связи.');
        if(targets.filter(x=>x.block.id===b.id).length!==1 || b.data.assigned_node_ids.length!==1)
          throw Error('Блок назначен нескольким нодам. Для разных адресов используйте отдельные блоки в пуле.');
        if(group)singleHop(group.graph,b.id);
        const addresses=transitChoices(await net(chosen.id).catch(()=>null),sources);
        const dns=group?await get('/api/v1/flow-tools/transit-dns/'+encodeURIComponent(chosen.id)).catch(()=>({host:names.get(chosen.id),addresses:[],unavailable:true})):null;
        const sameIP=(a,b)=>{try{return new URL('http://['+a+']/').hostname===new URL('http://['+b+']/').hostname;}catch{return false;}};
        const note=dns?'Пул подключается по '+dns.host+'. Участник будет принимать каскад только по IPv6.':'Исходящее соединение будет использовать выбранный IPv6.';

        if(!live()||token!==epoch)return;
        if(!b.data.axottle_transit_v1){
          if(!sourceReady)throw Error('У исходной ноды нет подтверждённого публичного IPv6. Обновите сетевые данные ноды.');
          if(!addresses.length)throw Error('У выхода нет подтверждённого публичного IPv6. Обновите сетевые данные ноды.');
        }
        const own=group?to.id+'/pool/'+b.id:b.id,port=b.data.advanced?.port??b.data.port;
        const loadGroup=id=>get('/api/v1/node-groups/'+encodeURIComponent(id));
        const conflicts=new Map();
        await Promise.all(addresses.map(async a=>conflicts.set(a,await draftIPv6Peer(graph,async id=>{
          if(!groups.has(id))groups.set(id,loadGroup(id));
          return groups.get(id);
        },own,chosen.id,a,port))));
        if(!live()||token!==epoch)return;
        const choices=addresses.map(a=>[a,a]);
        if(b.data.axottle_transit_v1)choices.push(['restore','Вернуть прежнюю настройку']);
        const ip=picker(options,'IPv6',choices);
        if(addresses.includes(b.data.address))ip.value=b.data.address;
        const save=element('button','Сохранить IPv6',action.className);
        save.type='button';options.append(save);
        function state(){
          let bindChange=false,problem='';
          if(ip.value!=='restore'){
            try{
              const next=ipv6Fields(b.data,ip.value,sources);
              bindChange=['sendThrough','send_through'].some(k=>next.advanced[k]!==b.data.advanced?.[k]);
            }catch(e){problem=e.message;}
          }
          const peer=conflicts.get(ip.value);
          if(peer)problem='В '+peer+' уже настроен вход ['+ip.value+']:'+port+' на этой ноде. Откройте план Flow, чтобы посмотреть обе ветки.';
          const same=!bindChange&&b.data.address===ip.value&&b.data.advanced?.listen===ip.value&&b.data.sockopt?.v6only===true;
          const reachable=ip.value==='restore'||(sourceReady&&(!dns||(dns.addresses.some(a=>sameIP(a,ip.value)) && dns.addresses.filter(a=>a.includes(':')).every(a=>sameIP(a,ip.value)))));
          save.disabled=!!problem||same||!reachable;
          status.textContent=problem||(!reachable?(!sourceReady?'Проверьте IPv6 исходной ноды.':dns?.unavailable?'Панель не получила данные DNS. Откройте связь заново для повторной проверки.':'Проверьте AAAA для '+dns.host+': записи должны вести на выбранный IPv6.'):ip.value==='restore'?'Будут восстановлены прежние параметры этой связи.':
            (same?'Выбрано в черновике. ':'')+note+(bindChange?' Исходящий адрес также сменится на IPv6.':'')+(!same?' Затем нажмите «Применить изменения».':''));
        }
        ip.onchange=state;state();
        save.onclick=async()=>{
          if(!live())return;
          save.disabled=target.disabled=ip.disabled=true;
          try{
            const fresh=await get(unit+'/graph');
            if(fresh.id!==graph.id||fresh.updated_at!==graph.updated_at)throw Error('Маршрут изменился. Откройте связь заново.');
            if(ip.value!=='restore'){
              const peer=await draftIPv6Peer(fresh,loadGroup,own,chosen.id,ip.value,port);
              if(peer)throw Error('Этот IPv6 и порт уже назначены входу в '+peer+'. Обновите холст.');
              const n=await get('/api/v1/nodes/'+encodeURIComponent(chosen.id)+'/network');
              if(n.node_id!==chosen.id||!transitChoices(n,[]).includes(ip.value))throw Error('Адрес ноды изменился. Откройте связь заново.');
            }
            const edited=nativeGraph(group?group.graph:graph);
            const wanted=ip.value==='restore'?restoreTransit(b.data):ipv6Fields(b.data,ip.value,sources);
            edited.blocks.find(part=>part.id===b.id).data=wanted;
            let path=unit+'/graph',body=edited;
            const headers={'Content-Type':'application/json','X-Axottle-Graph-Stamp':graph.id+'@'+graph.updated_at};
            if(group){
              path='/api/v1/node-groups/'+encodeURIComponent(gid);
              const latest=await get(path);
              if(latest.revision!==group.revision||latest.flow_usage_count!==1||latest.protected)throw Error('Пул изменился. Откройте связь заново.');
              body={name:group.name,type:group.type,policy:group.policy,members:group.members,graph:edited,expected_revision:group.revision};
              delete headers['X-Axottle-Graph-Stamp'];
            }
            if(!live())return;
            const res=await fetch(path,{method:'PUT',headers:{...headers,'X-Axottle-Project':workspace},body:JSON.stringify(body)});
            if(!res.ok)throw Error(res.status===409?'Черновик изменился. Откройте связь заново.':'Сохранение не подтверждено · HTTP '+res.status);
            const saved=await get(path);
            const data=(group?saved.graph:saved).blocks.find(x=>x.id===b.id)?.data;
            if(!data||data.address!==wanted.address||data.advanced?.listen!==wanted.advanced?.listen||data.sockopt?.v6only!==wanted.sockopt?.v6only||
              ['sendThrough','send_through'].some(k=>data.advanced?.[k]!==wanted.advanced?.[k]))throw Error('Панель не подтвердила параметры. Откройте связь заново.');
            let message='Черновик сохранён.';
            if(ip.value!=='restore' && src.length===1){
              try{
                const measured=await api('/api/v1/flow-tools/links/'+encodeURIComponent(flow)+'/'+encodeURIComponent(edge),
                  {source:src[0].id,target:chosen.id,mode:'tcp'});
                const host=measured.address?.match(/^\[([^\]]+)\]:/);
                if(host&&sameIP(host[1],ip.value)&&typeof measured.result?.tcp_ms==='number'){
                  message+=' TCP '+(names.get(src[0].id)||'')+' → '+(names.get(chosen.id)||'')+' по IPv6: '+ms(measured.result.tcp_ms)+'.';
                }else{message+=' Доступность нового IPv6 пока не подтверждена.';}
              }catch{message+=' Доступность нового IPv6 пока не подтверждена.';}
            }
            if(project()!==workspace||location.pathname!==url)return;
            sessionStorage.setItem('axo.transit.notice',JSON.stringify({flow,workspace,message,time:Date.now()}));
            location.reload();
          }catch(e){if(live())status.textContent=e.message;}
          finally{target.disabled=ip.disabled=false;state();}
        };
      }catch(e){if(live()&&token===epoch)status.textContent=e.message;}
    }
    target.onchange=selectTarget;await selectTarget();
  }catch(e){if(live())status.textContent=e.message;}
}

function transitNotice(button,flow) {
  const raw=sessionStorage.getItem('axo.transit.notice');
  if(!raw)return;
  let n;try{n=JSON.parse(raw);}catch{return;}
  if(n.workspace!==project()||n.flow!==flow||Date.now()-n.time>600000)return;
  if(button.parentElement.querySelector('[data-transit-notice]'))return;
  const notice=element('span',n.message,diagText);
  notice.dataset.transitNotice='';notice.setAttribute('role','status');
  button.before(notice);
}
