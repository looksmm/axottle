// Adds a native "Гео" tab (Холст | Настройки | Гео) to Transit Pool pages
// (/new/connection-units/<poolID>?kind=transit_pool) so operators can inspect
// and test direct / WARP / Psiphon regions & Gemini eligibility for every node in the pool.
const geminiRestrictedCodes=new Set(['RU','SU','BY','CN','HK','IR','KP','SY','CU','VE','AF']);

function geminiStatusForRow(row){
  if(!row)return {label:'Нет данных',state:'muted'};
  let gCode=googleRegionCode(row.google);
  if(gCode==='SU')gCode='RU';
  const cfCode=row.cloudflare&&row.cloudflare!=='XX'&&row.cloudflare!=='ZZ'?row.cloudflare:'';
  const code=gCode||cfCode;
  if(!code){
    const issue=row.google_issue||row.trace_issue;
    return {label:issue?regionIssue(issue):'Нет данных',state:'muted'};
  }
  const name=regionLabel(code)||code;
  if(geminiRestrictedCodes.has(code))return {label:'Ограничено · '+name,state:'bad'};
  return {label:'Доступно · '+name,state:'ok'};
}

function poolEgressModes(group){
  const byNode=new Map();
  const blocks=group?.graph?.blocks||[];
  const edges=group?.graph?.edges||[];
  const byID=new Map(blocks.map(b=>[b.id,b]));
  for(const b of blocks){
    if(b.type==='warp'){
      const label=b.data?.with_psiphon?'WARP + Psiphon':'WARP';
      for(const nid of b.data?.required_on_nodes||[])byNode.set(nid,label);
      for(const e of edges){
        if(e.target_block_id!==b.id)continue;
        const src=byID.get(e.source_block_id);
        for(const nid of (src?.data?.assigned_node_ids?.length?src.data.assigned_node_ids:[src?.data?.assigned_node_id].filter(Boolean))){
          byNode.set(nid,label);
        }
      }
    }
  }
  return byNode;
}

function poolMemberList(group){
  const map=new Map();
  for(const m of group?.members||[]){
    if(m?.node_id)map.set(m.node_id,{id:m.node_id,enabled:m.enabled!==false,drained:Boolean(m.drained)});
  }
  for(const b of group?.graph?.blocks||[]){
    if(!['transit_node','entry_node'].includes(b.type))continue;
    const ids=b.data?.assigned_node_ids?.length?b.data.assigned_node_ids:[b.data?.assigned_node_id].filter(Boolean);
    for(const id of ids){
      if(id&&!map.has(id))map.set(id,{id,enabled:true,drained:false});
    }
  }
  return [...map.values()];
}

function isTransitPoolView(){
  try{return new URLSearchParams(location.search).get('kind')==='transit_pool';}
  catch{return false;}
}

function findPoolTablist(){
  for(const list of document.querySelectorAll('main [role="tablist"]')){
    const tabs=[...list.querySelectorAll(':scope > [role="tab"], [role="tab"]')];
    const hasCanvas=tabs.some(t=>['Холст','Canvas'].includes(t.textContent.trim()));
    const hasSettings=tabs.some(t=>['Настройки','Settings'].includes(t.textContent.trim()));
    if(hasCanvas&&hasSettings)return {list,tabs};
  }
  return null;
}

function mountPoolGeoTab(poolID){
  if(!poolID||!isTransitPoolView()){
    document.querySelector('[data-axo-pool-geo-tab]')?.remove();
    document.querySelector('[data-ops-kind="poolgeo"]')?.remove();
    document.querySelector('[data-axo-geo-open]')?.removeAttribute('data-axo-geo-open');
    return;
  }
  const found=findPoolTablist();
  if(!found)return;
  const {list,tabs}=found;
  const scope=[project(),poolID].join('/');
  let geoTab=list.querySelector('[data-axo-pool-geo-tab]');
  const refTab=tabs.find(t=>!t.dataset.axoPoolGeoTab&&t.getAttribute('aria-selected')==='false')||tabs.find(t=>!t.dataset.axoPoolGeoTab);

  if(!geoTab){
    geoTab=document.createElement('button');
    geoTab.type='button';
    geoTab.setAttribute('role','tab');
    geoTab.textContent='Гео';
    geoTab.dataset.axoPoolGeoTab='1';
    geoTab.dataset.axoPoolScope=scope;
    geoTab.className=(refTab?.className?refTab.className+' ':'')+'axo-pool-geo-tab';
    geoTab.setAttribute('aria-selected','false');
    list.append(geoTab);
  }
  if(geoTab.dataset.axoPoolScope!==scope){
    geoTab.dataset.axoPoolScope=scope;
    geoTab.setAttribute('aria-selected','false');
  }

  // Locate the main content wrapper containing the tablist and tab content panels.
  const host=list.closest('main')||list.parentElement?.parentElement||list.parentElement;
  if(!host)return;

  const toggleNativePanels=hide=>{
    // Find direct content container after the tablist header bar.
    let anchor=list;
    while(anchor.parentElement && anchor.parentElement!==host && anchor.parentElement.querySelectorAll('[role="tablist"]').length===1 && !anchor.nextElementSibling){
      anchor=anchor.parentElement;
    }
    const parent=anchor.parentElement||host;
    let sib=anchor.nextElementSibling;
    while(sib){
      if(sib.dataset?.opsKind!=='poolgeo'){
        if(hide){
          if(sib.dataset.axoPrevDisplay===undefined)sib.dataset.axoPrevDisplay=sib.style.display||'';
          sib.style.display='none';
        }else if(sib.dataset.axoPrevDisplay!==undefined){
          sib.style.display=sib.dataset.axoPrevDisplay;
          delete sib.dataset.axoPrevDisplay;
        }
      }
      sib=sib.nextElementSibling;
    }
    return {parent,anchor};
  };

  function openGeo(){
    const {parent,anchor}=toggleNativePanels(true);
    list.dataset.axoGeoOpen='true';
    geoTab.setAttribute('aria-selected','true');
    opsMount(parent,'poolgeo:'+poolID,box=>{
      anchor.after(box);
      box.className='xj-card axo-pool-geo';
      void poolGeoPanel(box,poolID);
    });
    const box=parent.querySelector('[data-ops-kind="poolgeo"]');
    if(box)box.hidden=false;
    try{
      const u=new URL(location.href);
      if(u.searchParams.get('tab')!=='geo'){u.searchParams.set('tab','geo');history.replaceState(null,'',u.pathname+u.search+u.hash);}
    }catch{}
  }

  function closeGeo(){
    if(list.dataset.axoGeoOpen!=='true')return;
    delete list.dataset.axoGeoOpen;
    geoTab.setAttribute('aria-selected','false');
    toggleNativePanels(false);
    const box=document.querySelector('[data-ops-kind="poolgeo"]');
    if(box)box.hidden=true;
  }

  geoTab.onclick=e=>{e.preventDefault();e.stopPropagation();openGeo();};
  for(const t of tabs){
    if(t===geoTab||t.dataset.axoGeoBound)continue;
    t.dataset.axoGeoBound='1';
    t.addEventListener('click',()=>closeGeo(),true);
  }
  if(new URLSearchParams(location.search).get('tab')==='geo'&&list.dataset.axoGeoOpen!=='true'){
    openGeo();
  }
}

async function poolGeoPanel(box,poolID){
  const live=opsScope(box);
  const head=element('div','','xj-top');
  const titleBox=element('div','','xj-title');
  const heading=element('h3','Гео и доступность нод пула');
  const subtitle=element('p','Загружаем ноды пула…','xj-muted');
  titleBox.append(heading,subtitle);
  const actions=element('div','','xj-tools');
  const checkAllBtn=element('button','Проверить все ноды','xj-btn xj-primary');checkAllBtn.type='button';
  const refreshBtn=element('button','Обновить список','xj-btn');refreshBtn.type='button';
  actions.append(checkAllBtn,refreshBtn);
  head.append(titleBox,actions);

  const status=element('p','','xj-feedback');status.setAttribute('role','status');
  const listEl=element('div','','axo-pool-geo-list');
  box.append(head,status,listEl);

  const nodeControllers=new Map();
  let loading=false;

  function renderNodeRow(member,nodeInfo,egress){
    const card=element('div','','axo-pool-geo-node');
    const top=element('div','','axo-pool-geo-node-head');
    const meta=element('div','','axo-pool-geo-meta');
    const nameLink=element('a',nodeInfo?.name||member.id,'axo-pool-geo-name');
    nameLink.href='/new/nodes/'+encodeURIComponent(member.id);
    meta.append(nameLink);
    if(nodeInfo?.domain||nodeInfo?.ip){
      meta.append(element('span',[nodeInfo.domain,nodeInfo.ip].filter(Boolean).join(' · '),'xj-muted'));
    }
    const pills=element('div','','axo-pool-geo-pills');
    const stateLabel=member.drained?'Drained':(member.enabled?'В пуле':'Отключена');
    const statePill=element('span',stateLabel,'axo-geo-pill '+(member.enabled&&!member.drained?'axo-geo-pill-ok':'axo-geo-pill-muted'));
    pills.append(statePill);
    const egressPill=element('span',egress||'Напрямую','axo-geo-pill '+(egress?'axo-geo-pill-accent':'axo-geo-pill-muted'));
    pills.append(egressPill);
    meta.append(pills);

    const btn=element('button','Проверить регион','xj-btn');btn.type='button';
    top.append(meta,btn);

    const note=element('p','','xj-muted axo-pool-geo-note');note.setAttribute('role','status');
    const resWrap=element('div','','axo-region-results');
    card.append(top,note,resWrap);

    let timer=0,seq=0;
    const path='flow-tools/region/'+encodeURIComponent(member.id);

    async function runCheck(start=false){
      clearTimeout(timer);
      const mySeq=++seq;
      btn.disabled=true;
      if(start)note.textContent='Запускаем проверку региона на ноде…';
      try{
        const job=start?await opsWrite(path,'POST',{}):await opsGet(path);
        if(!live()||mySeq!==seq)return;
        resWrap.replaceChildren();
        btn.disabled=job.state==='pending'||job.state==='no_agent';
        if(job.state==='pending'){
          note.textContent='Ожидаем замер с ноды…';
          timer=setTimeout(()=>{if(live())void runCheck(false);},3500);
        }else if(job.state==='no_agent'){
          note.textContent='Агент не подключён — установите агент во вкладке «Установка» ноды.';
        }else if(job.state==='timeout'){
          note.textContent='Нода не вернула результат. Проверьте связь с агентом.';
        }else if(job.state==='done'&&Array.isArray(job.rows)){
          note.textContent='Проверено '+opsDate(job.finished_at)+'.';
          const table=element('table'),thead=table.createTHead().insertRow(),tbody=table.createTBody();
          for(const col of ['Выход','IP у Cloudflare','Google Поиск','Регион YouTube','Cloudflare','Gemini']){
            const th=element('th',col);th.scope='col';thead.append(th);
          }
          for(const row of job.rows){
            const tr=tbody.insertRow();
            const modeLabel=({direct:'Напрямую',warp:'WARP',psiphon:'Psiphon'})[row.mode]||row.mode;
            const th=element('th',modeLabel);th.scope='row';tr.append(th);
            for(const val of regionCells(row))tr.insertCell().textContent=val;
            const g=geminiStatusForRow(row);
            const gCell=tr.insertCell();
            gCell.append(element('span',g.label,'axo-geo-pill axo-geo-pill-'+g.state));
          }
          resWrap.append(table);
        }else{
          note.textContent='Проверка ещё не запускалась.';
        }
      }catch(e){
        if(live()&&mySeq===seq){btn.disabled=false;note.textContent=e.message;}
      }
    }

    btn.onclick=()=>void runCheck(true);
    nodeControllers.set(member.id,{member,runCheck,btn});
    listEl.append(card);
    void runCheck(false);
  }

  async function loadPool(){
    if(loading)return;
    loading=true;refreshBtn.disabled=true;checkAllBtn.disabled=true;
    status.textContent='';
    try{
      const [group,nodesResp]=await Promise.all([
        opsGet('node-groups/'+encodeURIComponent(poolID)),
        opsGet('nodes').catch(()=>({nodes:[]}))
      ]);
      if(!live())return;
      const nodeMap=new Map((nodesResp?.nodes||[]).map(n=>[n.id,n]));
      const members=poolMemberList(group);
      const egressMap=poolEgressModes(group);
      listEl.replaceChildren();
      nodeControllers.clear();
      subtitle.textContent=(group?.name?group.name+' · ':'')+'Нод в пуле: '+members.length+'. Выберите ноду или запустите проверку всех сразу.';
      if(!members.length){
        listEl.append(element('p','В этом пуле пока нет подключённых нод. Добавьте ноды на холсте или в настройках пула.','xj-muted'));
      }else{
        for(const m of members){
          renderNodeRow(m,nodeMap.get(m.id),egressMap.get(m.id));
        }
      }
      checkAllBtn.disabled=!members.length;
    }catch(e){
      if(live()){status.textContent=e.message;status.dataset.error='true';}
    }finally{
      loading=false;
      if(live()){refreshBtn.disabled=false;checkAllBtn.disabled=!nodeControllers.size;}
    }
  }

  checkAllBtn.onclick=async()=>{
    const targets=[...nodeControllers.values()].filter(c=>c.member.enabled&&!c.member.drained);
    const list=targets.length?targets:[...nodeControllers.values()];
    if(!list.length)return;
    checkAllBtn.disabled=true;
    status.dataset.error='false';
    status.textContent='Запускаем проверку региона на '+list.length+' нод(ах)…';
    try{
      // Stagger starts in batches of 3 to respect the server's 4-worker concurrency cap.
      for(let i=0;i<list.length;i+=3){
        if(!live())return;
        await Promise.all(list.slice(i,i+3).map(c=>c.runCheck(true)));
      }
      if(live())status.textContent='Запросы отправлены на ноды. Результаты обновляются автоматически.';
    }finally{
      if(live())checkAllBtn.disabled=false;
    }
  };
  refreshBtn.onclick=()=>void loadPool();
  void loadPool();
}
