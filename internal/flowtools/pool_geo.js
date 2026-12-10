// Adds a native-styled "Гео" tab inline inside "Холст | Настройки | Гео" on Transit Pool pages
// (/new/connection-units/<poolID>?kind=transit_pool) matching the original Axottle Tabs design
// without mutating URL search params, aria-selected, or React sibling inline styles.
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
    if(m?.node_id)map.set(m.node_id,{id:m.node_id,name:m.node_name||'',enabled:m.enabled!==false,drained:Boolean(m.drained)});
  }
  for(const b of group?.graph?.blocks||[]){
    if(!['transit_node','entry_node'].includes(b.type))continue;
    const ids=b.data?.assigned_node_ids?.length?b.data.assigned_node_ids:[b.data?.assigned_node_id].filter(Boolean);
    for(const id of ids){
      if(id&&!map.has(id))map.set(id,{id,name:'',enabled:true,drained:false});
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
    const tabs=[...list.querySelectorAll('[role="tab"]')];
    const hasCanvas=tabs.some(t=>['Холст','Canvas'].includes(t.textContent.trim()));
    const hasSettings=tabs.some(t=>['Настройки','Settings'].includes(t.textContent.trim()));
    if(hasCanvas&&hasSettings)return {list,tabs};
  }
  return null;
}

let poolGeoState={open:false,poolID:'',bound:false};

function closePoolGeo(){
  poolGeoState.open=false;
  document.querySelector('[data-axo-pool-geo-overlay]')?.remove();
  const list=document.querySelector('[data-axo-geo-open]');
  if(list)list.removeAttribute('data-axo-geo-open');
  const btn=document.querySelector('[data-axo-pool-geo-tab]');
  if(btn){
    delete btn.dataset.axoGeoSelected;
    btn.querySelector('[data-axo-geo-bar]')?.remove();
    const found=findPoolTablist();
    if(found)syncPoolGeoTabStyle(found.list,found.tabs,btn);
  }
}

function syncPoolGeoTabStyle(list,tabs,geoBtn){
  const activeTab=tabs.find(t=>t.getAttribute('aria-selected')==='true')||tabs[0];
  const inactiveTab=tabs.find(t=>t.getAttribute('aria-selected')!=='true')||activeTab;
  const source=poolGeoState.open?activeTab:inactiveTab;
  const baseClass=(source?.className||'').replace(/\baxo-pool-geo-tab\b/g,'').trim();
  const nextClass=(baseClass?baseClass+' ':'')+'axo-pool-geo-tab';
  if(geoBtn.className!==nextClass)geoBtn.className=nextClass;

  // Match optional icon presence from native tabs (e.g. Lucide SVG inside Холст / Настройки).
  const sampleSvg=tabs[0]?.querySelector?.('svg');
  const hasGeoSvg=Boolean(geoBtn.querySelector?.('svg'));
  if(sampleSvg&&!hasGeoSvg&&typeof document.createElementNS==='function'){
    const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('viewBox','0 0 24 24');
    svg.setAttribute('fill','none');
    svg.setAttribute('stroke','currentColor');
    svg.setAttribute('stroke-width','1.8');
    svg.setAttribute('stroke-linecap','round');
    svg.setAttribute('stroke-linejoin','round');
    svg.setAttribute('aria-hidden','true');
    const cls=sampleSvg.getAttribute?.('class');
    svg.setAttribute('class',cls||'h-4 w-4 shrink-0');
    for(const [tag,attrs] of [
      ['circle',{cx:'12',cy:'12',r:'10'}],
      ['path',{d:'M2 12h20'}],
      ['path',{d:'M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z'}]
    ]){
      const node=document.createElementNS('http://www.w3.org/2000/svg',tag);
      for(const [k,v] of Object.entries(attrs))node.setAttribute(k,v);
      svg.append(node);
    }
    const label=document.createElement('span');
    label.textContent='Гео';
    geoBtn.replaceChildren(svg,label);
  }

  // Mirror the native 2px bottom accent underline indicator when Гео is active.
  const existingBar=geoBtn.querySelector('[data-axo-geo-bar]');
  if(poolGeoState.open){
    geoBtn.dataset.axoGeoSelected='true';
    list.dataset.axoGeoOpen='true';
    if(!existingBar){
      const nativeBar=activeTab?.querySelector?.('span[class*="-bottom-px"], span.absolute');
      const bar=document.createElement('span');
      bar.dataset.axoGeoBar='1';
      bar.setAttribute('aria-hidden','true');
      bar.className=nativeBar?.className||'absolute left-2 right-2 -bottom-px h-[2px] bg-[var(--axo-accent)] rounded-full';
      geoBtn.append(bar);
    }
  }else{
    delete geoBtn.dataset.axoGeoSelected;
    delete list.dataset.axoGeoOpen;
    existingBar?.remove();
  }
}

function bindPoolGeoGlobalClose(){
  if(poolGeoState.bound||typeof document==='undefined')return;
  poolGeoState.bound=true;
  document.addEventListener('click',e=>{
    if(!poolGeoState.open)return;
    const tab=e.target?.closest?.('main [role="tab"]');
    if(tab&&!tab.dataset.axoPoolGeoTab)closePoolGeo();
  },true);
  document.addEventListener('keydown',e=>{
    if(poolGeoState.open&&e.key==='Escape')closePoolGeo();
  });
  if(typeof window!=='undefined'&&window.addEventListener){
    window.addEventListener('popstate',closePoolGeo);
  }
}

function mountPoolGeoTab(poolID){
  bindPoolGeoGlobalClose();
  if(!poolID||!isTransitPoolView()){
    closePoolGeo();
    poolGeoState.poolID='';
    document.querySelector('[data-axo-pool-geo-tab]')?.remove();
    return;
  }
  if(poolGeoState.poolID&&poolGeoState.poolID!==poolID){
    closePoolGeo();
  }
  poolGeoState.poolID=poolID;

  const found=findPoolTablist();
  if(!found)return;
  const {list,tabs}=found;
  const scope=[project(),poolID].join('/');

  // Mount inline inside [role="tablist"] right after "Настройки" so "Холст | Настройки | Гео"
  // renders on one single native row. We intentionally do NOT set role="tab" or aria-selected
  // so React's own tab queries and MutationObserver(aria-selected) are never disturbed.
  let geoBtn=list.querySelector('[data-axo-pool-geo-tab]');
  if(!geoBtn){
    document.querySelector('[data-axo-pool-geo-tab]')?.remove();
    geoBtn=document.createElement('button');
    geoBtn.type='button';
    geoBtn.textContent='Гео';
    geoBtn.dataset.axoPoolGeoTab='1';
    list.append(geoBtn);
  }
  geoBtn.dataset.axoPoolScope=scope;
  syncPoolGeoTabStyle(list,tabs,geoBtn);

  geoBtn.onclick=e=>{
    e.preventDefault();
    e.stopPropagation();
    if(poolGeoState.open){
      closePoolGeo();
      return;
    }
    openPoolGeo(poolID,list,tabs,geoBtn);
  };
}

function openPoolGeo(poolID,list,tabs,geoBtn){
  const main=list.closest('main')||document.querySelector('main');
  if(!main)return;
  poolGeoState.open=true;
  poolGeoState.poolID=poolID;
  syncPoolGeoTabStyle(list,tabs,geoBtn);

  document.querySelector('[data-axo-pool-geo-overlay]')?.remove();
  const overlay=document.createElement('div');
  overlay.dataset.axoPoolGeoOverlay=poolID;
  overlay.className='axo-pool-geo-overlay';

  // Position flush below the underline tab bar inside <main> without touching any React nodes.
  const mainRect=main.getBoundingClientRect();
  const bar=list.parentElement?.className?.includes?.('border-b')?list.parentElement:list;
  const barRect=bar.getBoundingClientRect();
  const offsetTop=Math.max(44,Math.round(barRect.bottom-mainRect.top+main.scrollTop+1));
  overlay.style.top=offsetTop+'px';

  const card=element('section','','xj-card axo-pool-geo');
  overlay.append(card);
  main.append(overlay);
  void poolGeoPanel(card,poolID);
}

async function poolGeoFetchJSON(path,method='GET',body=undefined){
  const headers={'X-Axottle-Project':project()};
  const opt={method,headers,cache:'no-store'};
  if(typeof AbortSignal!=='undefined'&&typeof AbortSignal.timeout==='function'){
    opt.signal=AbortSignal.timeout(12000);
  }
  if(body!==undefined){
    headers['Content-Type']='application/json';
    headers['X-Axottle-Action']='flow-tools';
    opt.body=JSON.stringify(body);
  }
  const r=await fetch('/api/v1/'+path,opt);
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(d.error||({401:'Войдите в панель заново.',403:'Недостаточно прав.',404:'Пул или нода не найдены.'})[r.status]||'Панель вернула HTTP '+r.status+'.');
  return d;
}

async function poolGeoPanel(box,poolID){
  const live=()=>box.isConnected&&poolGeoState.open&&poolGeoState.poolID===poolID;
  const head=element('div','','xj-top');
  const titleBox=element('div','','xj-title');
  const heading=element('h3','Гео и доступность нод пула');
  const subtitle=element('p','Загружаем ноды пула…','xj-muted');
  titleBox.append(heading,subtitle);
  const actions=element('div','','xj-tools');
  const checkAllBtn=element('button','Проверить все ноды','xj-btn xj-primary');checkAllBtn.type='button';checkAllBtn.disabled=true;
  const refreshBtn=element('button','Обновить список','xj-btn');refreshBtn.type='button';
  const closeBtn=element('button','Закрыть','xj-btn');closeBtn.type='button';
  closeBtn.onclick=()=>closePoolGeo();
  actions.append(checkAllBtn,refreshBtn,closeBtn);
  head.append(titleBox,actions);

  const status=element('p','','xj-feedback');status.setAttribute('role','status');
  const listEl=element('div','','axo-pool-geo-list');
  box.append(head,status,listEl);

  const nodeControllers=new Map();
  let loading=false;

  function renderNodeRow(member,nodeName,egress){
    const card=element('div','','axo-pool-geo-node');
    const top=element('div','','axo-pool-geo-node-head');
    const meta=element('div','','axo-pool-geo-meta');
    const nameLink=element('a',nodeName||member.id,'axo-pool-geo-name');
    nameLink.href='/new/nodes/'+encodeURIComponent(member.id);
    meta.append(nameLink);
    const pills=element('div','','axo-pool-geo-pills');
    const stateLabel=member.drained?'Drained':(member.enabled?'В пуле':'Отключена');
    pills.append(element('span',stateLabel,'axo-geo-pill '+(member.enabled&&!member.drained?'axo-geo-pill-ok':'axo-geo-pill-muted')));
    pills.append(element('span',egress||'Напрямую','axo-geo-pill '+(egress?'axo-geo-pill-accent':'axo-geo-pill-muted')));
    meta.append(pills);

    const btn=element('button','Проверить регион','xj-btn');btn.type='button';
    top.append(meta,btn);

    const note=element('p','Загружаем последний замер…','xj-muted axo-pool-geo-note');note.setAttribute('role','status');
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
        const job=start?await poolGeoFetchJSON(path,'POST',{}):await poolGeoFetchJSON(path,'GET');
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
          note.textContent='Проверка ещё не запускалась. Нажмите «Проверить регион».';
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
    status.textContent='';status.dataset.error='false';
    try{
      const [group,names]=await Promise.all([
        poolGeoFetchJSON('node-groups/'+encodeURIComponent(poolID),'GET'),
        poolGeoFetchJSON('flow-tools/node-directory','GET')
          .then(d=>new Map((d?.rows||[]).map(r=>[r.node_id,r.name])))
          .catch(()=>new Map())
      ]);
      if(!live())return;
      const members=poolMemberList(group);
      const egressMap=poolEgressModes(group);
      listEl.replaceChildren();
      nodeControllers.clear();
      subtitle.textContent=(group?.name?group.name+' · ':'')+'Нод в пуле: '+members.length+'. Выберите ноду или запустите проверку всех сразу.';
      if(!members.length){
        listEl.append(element('p','В этом пуле пока нет подключённых нод. Добавьте ноды на холсте или в настройках пула.','xj-muted'));
      }else{
        for(const m of members){
          renderNodeRow(m,names.get(m.id)||m.name||m.id,egressMap.get(m.id));
        }
      }
      checkAllBtn.disabled=!members.length;
    }catch(e){
      if(live()){
        subtitle.textContent='Не удалось загрузить ноды пула.';
        status.textContent=e.message;
        status.dataset.error='true';
      }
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
