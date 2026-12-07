// Status and actions use the same project, revisions and jobs as the native Engine.
const opsRoot = '/api/v1/';
const opsGet = path => query(opsRoot+path,'GET');
async function opsWrite(path,method,payload) {
  const response=await fetch(opsRoot+path,{method,headers:{'X-Axottle-Project':project(),'Content-Type':'application/json','X-Axottle-Action':'flow-tools'},body:JSON.stringify(payload)});
  const data=await response.json().catch(()=>({}));
  if(!response.ok)throw Object.assign(Error(({401:'Войдите в панель заново.',403:'Недостаточно прав для этого действия.',409:'Состояние уже изменилось. Обновите данные.',429:'Повторите позже.'})[response.status] || 'Панель вернула HTTP '+response.status+'.'),{status:response.status});
  return data;
}
const opsDate = value => value && Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString('ru-RU') : 'время неизвестно';
const opsText = (box,value) => box.append(element('p',value,diagText));
function opsButton(box,title,run) {
  const b=element('button',title,diagStyle);
  b.type='button';box.append(b);
  b.onclick=async event=>{
    event.stopPropagation();
    if(b.disabled)return;
    b.disabled=true;
    try{await run(b);}catch(e){if(box.isConnected)opsText(box,e.message);}
    finally{b.disabled=false;}
  };
  return b;
}
function opsLink(box,title,url) {
  const a=element('a',title,diagStyle);a.href=url;box.append(a);
}
function opsScope(box) {
  const workspace=project(),page=location.pathname;
  return ()=>box.isConnected&&project()===workspace&&location.pathname===page;
}
function opsActions(box) {
  const row=element('div','','flex flex-wrap items-center gap-1');box.append(row);return row;
}

const opsCauses={
  upstream_egress:'Контрольный запрос через VPN не получил ответ от внешнего сервиса.',
  dns_failed:'Не удалось разрешить доменное имя.',
  reachability_port_closed:'Проверка не установила соединение с портом ноды.',
  tls_handshake_failed:'Не удалось согласовать TLS.',
  agent_offline:'Агент перестал отправлять данные в панель.'
};
function opsObserved(state,health,now=Date.now()) {
  const applied=state?.applied, obs=state?.observed,parts=health?.components;
  if(!applied?.version_id)return 'Панель пока не зарегистрировала активную версию.';
  if(!obs?.last_checked_at)return 'Проверка активной версии ещё не получена.';
  const timestamp=Date.parse(obs.last_checked_at);
  const old=obs.freshness!=='fresh'||!Number.isFinite(timestamp)||(obs.stale_after_seconds>0&&now-timestamp>obs.stale_after_seconds*1000);
  const currentDetail=parts?.active_revision===applied.version_id && health.last_checked_at===obs.last_checked_at;
  const dial=currentDetail&&parts.attestation?.nodes?.find(n=>n.VlessDial?.ok===false && n.VlessDial?.error);
  const cause=obs.failure_cause;
  const summary=opsCauses[cause] || ({healthy:'Контрольная проверка прошла.',ok:'Контрольная проверка прошла.',degraded:'Обнаружена деградация.',failed:'Проверка завершилась ошибкой.'})[obs.status] || ('Состояние: '+(obs.status||'неизвестно')+'.');
  return (old?'Устаревший результат':'Последняя проверка всего Flow')+' · '+opsDate(obs.last_checked_at)+' · '+summary+
    (dial?' '+dial.NodeName+' · '+String(dial.VlessDial.error).slice(0,200):'');
}
function opsReview(box,flow) {
  const apply=[...document.querySelectorAll('main button')].find(b=>b.textContent.trim()==='Применить изменения');
  if(apply&&!apply.disabled)opsButton(box,'Посмотреть план',()=>apply.click());
  opsLink(box,'Здоровье маршрута','/new/health#flow-'+encodeURIComponent(flow));
}
function showIPv6Evidence(box,flow,edge,sources,chosen,names) {
  const card=element('div','',diagBox);box.append(card);
  const live=opsScope(card);
  const source=picker(card,'Проверять с',sources.map(s=>[s.id,names.get(s.id)||s.id]));
  const status=element('p','',diagText),track=element('div','','grid gap-1');
  status.setAttribute('role','status');card.append(status,track);
  let generation=0;
  async function check(){
    const seq=++generation,id=source.value,valid=()=>live()&&seq===generation;
    status.textContent='Проверяем соединение с '+(names.get(chosen.id)||chosen.id)+'…';
    track.replaceChildren();
    const flowStatus=async()=>{
      try{
        const [u,h]=await Promise.all([opsGet('connection-units/'+flow),opsGet('health/connection-units/'+flow).catch(()=>null)]);
        if(!valid())return;
        if(!u.state?.desired)throw Error('Состояние черновика не получено.');
        opsText(track,u.state.desired.has_unapplied_changes?'Есть неприменённые изменения. Трафик обслуживает предыдущая версия.':'У маршрута нет неприменённых изменений.');
        opsText(track,opsObserved(u.state,h?.status));opsReview(opsActions(track),flow);
      }catch(e){if(valid())opsText(track,e.message);}
    };
    const tcp=async()=>{
      try{
        const m=await api('/api/v1/flow-tools/links/'+encodeURIComponent(flow)+'/'+encodeURIComponent(edge),{source:id,target:chosen.id,mode:'tcp'});
        if(!valid())return;
        const dest=m.address||'',v6=/^\[[\da-f:]+\]:\d+$/i.test(dest);
        if(m.result?.error || !Number.isFinite(m.result?.tcp_ms))throw Error(errors[m.result?.error]||'Замер не завершён.');
        status.textContent='TCP по '+(v6?'IPv6':'IPv4')+' · '+dest+' · '+ms(m.result.tcp_ms)+' · '+opsDate(new Date().toISOString());
      }catch(e){if(valid())status.textContent=e.message+' В панели проверьте порты этой связи. У хостера проверьте маршрут и входящий TCP выбранного порта по IPv6.';}
    };
    await Promise.all([flowStatus(),tcp()]);
  }
  opsButton(card,'Повторить TCP-проверку',check);
  source.onchange=check;void check();
}

const opsIncidentURL='health/incidents?since=24h&limit=500';
const opsOpen = i => ['open','acknowledged','investigating'].includes(i.lifecycle_status);
const opsTitles={reapply_config:'Повторно применить конфигурацию',rollback_unit_version:'Откатить версию маршрута',restart_agent:'Перезапустить агент',restart_warp:'Перезапустить WARP'};
function opsActionPath(i){
  return 'health/actions?'+new URLSearchParams({target_type:i.resource_type,target_id:i.resource_id});
}
function opsIncidentLink(i) {
  if(i.resource_type==='node')return '/new/nodes/'+encodeURIComponent(i.resource_id);
  if(i.resource_type==='connection_unit')return '/new/connection-units/'+encodeURIComponent(i.resource_id)+'?tab=canvas';
  return '/new/health';
}
async function opsTrackAction(box,i,id) {
  const live=opsScope(box);
  const names={proposed:'предложено',confirmed:'подтверждено',pending:'в очереди',queued:'в очереди',running:'выполняется',executed:'выполнено',completed:'выполнено',succeeded:'выполнено',failed:'ошибка',dismissed:'отменено'};
  for(let n=0;n<12&&live();n++){
    const [list,events]=await Promise.all([opsGet(opsActionPath(i)),opsGet(opsIncidentURL)]);
    if(!live())return;
    const a=list.actions?.find(x=>x.id===id&&x.target_id===i.resource_id);
    const incident=events.incidents?.find(x=>x.id===i.id);
    box.replaceChildren();
    opsText(box,'Действие · '+(names[a?.status]||a?.status||'нет свежих данных')+'. Событие · '+(incident?(opsOpen(incident)?'остаётся открытым':incident.lifecycle_status):'вне текущей выборки')+'.');
    if(!a || ['failed','dismissed','executed','completed','succeeded'].includes(a.status) || n===11){
      opsButton(box,'Обновить статус',()=>opsTrackAction(box,i,id));return;
    }
    await pause(5000);
  }
}
async function opsIncidentDetails(box,i,name){
  const live=opsScope(box);
  if(i.issue_code==='health.cause.upstream_egress'){
    opsText(box,'Проверка через туннель завершилась без ответа. На холсте проверьте связь от входа к выбранному выходу. Если межсерверный TCP проходит, проверьте доступ в интернет на выходной ноде.');
  }
  const row=opsActions(box);opsLink(row,'Открыть '+name,opsIncidentLink(i));
  if(!i.resource_id || !['connection_unit','node'].includes(i.resource_type))return;
  let actions;
  try {actions=(await opsGet(opsActionPath(i))).actions||[];}
  catch(e){if(live())opsText(box,'Не удалось получить действия. '+e.message);return;}
  if(!live())return;
  const proposed=a=>a.target_type===i.resource_type && a.target_id===i.resource_id && a.available===true && a.status==='proposed';
  const available=actions.filter(proposed).sort((a,b)=>Number(a.risk_level==='high')-Number(b.risk_level==='high'));
  if(!available.length){opsText(box,'Для этого объекта панель пока не предложила автоматического исправления.');return;}
  for(const a of available){
    const label=opsTitles[a.action_type]||a.action_type;
    opsButton(row,label,async()=>{
      if(box.querySelector('[data-confirm-action]'))return;
      const confirmation=element('div','',diagBox);confirmation.dataset.confirmAction='';box.append(confirmation);
      opsText(confirmation,label+' · '+name+'. '+(a.estimated_impact||({'high':'Может измениться активная версия и прерваться подключение пользователей.',medium:'Возможно краткое прерывание подключений.'})[a.risk_level]||'Действие изменяет состояние объекта.'));
      const buttons=opsActions(confirmation);
      opsButton(buttons,'Отмена',()=>confirmation.remove());
      opsButton(buttons,'Выполнить',async()=>{
        const [list,events]=await Promise.all([opsGet(opsActionPath(i)),opsGet(opsIncidentURL)]);
        if(!live()||!confirmation.isConnected)return;
        if(!list.actions?.some(x=>proposed(x)&&x.id===a.id&&x.updated_at===a.updated_at)||!events.incidents?.some(x=>x.id===i.id&&opsOpen(x))){
          confirmation.replaceChildren();opsText(confirmation,'Событие или предложение уже изменилось. Обновите список.');return;
        }
        confirmation.replaceChildren();opsText(confirmation,'Передаём запрос панели…');
        try{
          await opsWrite('health/actions/'+encodeURIComponent(a.id)+'/confirm','POST',{});
          if(!live())return;
          confirmation.replaceChildren();opsText(confirmation,'Панель приняла действие.');
          await opsTrackAction(confirmation,i,a.id);
        }catch(e){if(live()){confirmation.replaceChildren();opsText(confirmation,e.message+' Перед повтором обновите журнал действий.');}}
      });
    });
  }
}
function opsIncidentPanel(box,onlyFlow) {
  const live=opsScope(box),header=opsActions(box),list=element('div','','grid gap-2');box.append(list);
  let generation=0;
  const title=element('strong',onlyFlow?'Проблемы выбранного объекта':'Открытые проблемы');header.append(title);
  async function reload(){
    const seq=++generation;list.replaceChildren();opsText(list,'Загружаем события…');
    try{
      const [d,s]=await Promise.all([opsGet(opsIncidentURL),opsGet('health/summary').catch(()=>null)]);
      if(!live()||seq!==generation)return;
      const open=(d.incidents||[]).filter(opsOpen),items=onlyFlow?open.filter(i=>i.resource_id===onlyFlow):open;
      list.replaceChildren();
      if(!items.length)opsText(list,'В журнале за сутки нет открытых событий'+(onlyFlow?' для выбранного объекта.':'.'));
      if(s?.summary?.open_incidents>open.length)opsLink(list,'Открыть полный журнал · '+s.summary.open_incidents,'/new/health');
      for(const i of items){
        const name=i.metadata?.resource_name||i.metadata?.unit_name||i.metadata?.node_name||i.resource_id||'объект';
        const details=element('details','',diagBox),summary=element('summary',i.message||name,diagStyle);
        details.append(summary);list.append(details);
        opsText(details,[name,i.issue_code,opsDate(i.time)].filter(Boolean).join(' · '));
        details.ontoggle=()=>{
          if(details.open&&!details.dataset.loaded){details.dataset.loaded='1';void opsIncidentDetails(details,i,name);}
        };
        if(onlyFlow)details.open=true;
      }
    }catch(e){if(live()&&seq===generation){list.replaceChildren();opsText(list,e.message);}}
  }
  opsButton(header,'Обновить',reload);
  if(location.pathname!=='/new/health')opsLink(header,'Все события','/new/health');
  void reload();
}

function opsVersion(v) {
  const match=/^v?(0|[1-9]\d{0,7})\.(0|[1-9]\d{0,7})\.(0|[1-9]\d{0,7})$/.exec(v||'');
  return match && match.slice(1).map(Number);
}
function opsMayUpdate(agent,release,jobs) {
  if(!agent?.node_id||agent.status!=='online')return 'Для установки требуется подключённый агент.';
  if(!release || release.stale!==false || !/^[a-f0-9]{64}$/i.test(release.assets?.[agent.arch]?.sha256||''))return 'Нет свежего релиза с контрольной суммой для этой архитектуры.';
  const current=opsVersion(agent.agent_version),next=opsVersion(release.version);
  if(!next||!current)return 'Нужна ручная проверка нестандартного номера версии.';
  if(!Array.isArray(jobs))return 'Нет данных об очереди обновлений.';
  if(jobs.some(j=>!['succeeded','failed','skipped','rolled_back','cancelled','canceled'].includes(j.status)))return 'Есть незавершённое задание обновления.';
  const part=next.findIndex((v,i)=>v!==current[i]);
  if(part===-1)return 'Установлена актуальная версия.';
  return next[part]>current[part]?'':'На ноде установлена более новая версия.';
}
const opsJobLabels={pending:'в очереди',in_progress:'устанавливается',succeeded:'установка завершена',failed:'ошибка',skipped:'пропущено',rolled_back:'выполнен откат',cancelled:'отменено',canceled:'отменено'};
function opsAgentPanel(box,node) {
  const path='nodes/'+encodeURIComponent(node)+'/agent',live=opsScope(box);
  const title=element('strong','Обновления агента'),summary=element('p','Получаем версию агента…',diagText);
  summary.setAttribute('role','status');box.append(title,summary);
  const jobsLine=element('p','',diagText);box.append(jobsLine);
  const actions=opsActions(box),policy=element('div','','grid gap-1');box.append(policy);
  let gen=0,timer,pendingVersion='',pendingAt=0,saving=false,last;
  async function read(){
    const [n,r,j]=await Promise.all([opsGet(path),opsGet('agent/releases/latest'),opsGet(path+'/update-jobs?limit=10')]);
    if(n.agent && n.agent.node_id!==node)throw Error('Карточка ноды изменилась.');
    return {agent:n.agent,release:r,jobs:j.jobs===null?[]:j.jobs};
  }
  async function show(refresh=false) {
    const seq=++gen;clearTimeout(timer);actions.replaceChildren();summary.textContent='Получаем версии…';
    try{
      if(refresh)await opsWrite('agent/releases/refresh','POST',{});
      const data=await read();
      if(!live()||seq!==gen)return;
      last=data;
      const {agent,release,jobs}=data,reason=opsMayUpdate(agent,release,jobs);
      summary.textContent='На ноде '+(agent?.agent_version||'—')+' · доступна '+(release?.version||'—')+' · '+(reason||'Доступно обновление.');
      const job=jobs?.[0];
      jobsLine.textContent=job?'Последнее задание · '+job.target_version+' · '+(opsJobLabels[job.status]||job.status)+' · '+opsDate(job.updated_at):'';
      if(pendingVersion){
        if(agent?.status==='online'&&agent.agent_version===pendingVersion){jobsLine.textContent='Агент вышел на связь с версией '+pendingVersion+'.';pendingVersion='';}
        else if(job?.target_version===pendingVersion&&['failed','rolled_back','skipped','cancelled','canceled'].includes(job.status))pendingVersion='';
        else if(Date.now()-pendingAt>900000){jobsLine.textContent+=' Агент пока не подтвердил установку. Проверьте очередь и связь с нодой.';pendingVersion='';}
        else jobsLine.textContent+=' Ожидаем подтверждение версии от ноды.';
      }
      opsButton(actions,'Проверить обновления',()=>show(true));
      if(!reason&&!pendingVersion)opsButton(actions,'Установить '+release.version,async()=>{
        if(saving||!live())return;
        saving=true;const wanted=last.release.version;
        try{
          const again=await read();if(!live())return;
          if(again.release.version!==wanted||opsMayUpdate(again.agent,again.release,again.jobs)){await show();return;}
          pendingVersion=wanted;pendingAt=Date.now();
          await opsWrite(path+'/update','POST',{version:wanted,force_downgrade:false});
        }catch(e){if(e.status>=400&&e.status<500)pendingVersion='';if(live())opsText(box,e.message+' Проверьте очередь перед повторной установкой.');}
        finally{saving=false;if(live())await show();}
      });
      if(pendingVersion || (job && !['failed','succeeded','rolled_back','skipped','cancelled','canceled'].includes(job.status)))
        timer=setTimeout(()=>{if(live())void show();},10000);
    }catch(e){if(live()&&seq===gen){summary.textContent=e.message;opsButton(actions,'Повторить проверку',()=>show());}}
  }
  void show();
  void opsAutoPolicy(policy,node);
}
const opsPolicyWatch=new WeakMap();
async function opsAutoPolicy(box,node) {
  const current=opsScope(box),path='flow-tools/agent-policy/'+encodeURIComponent(node);
  const old=opsPolicyWatch.get(box);clearTimeout(old?.timer);
  const request={};opsPolicyWatch.set(box,request);
  const live=()=>current()&&request===opsPolicyWatch.get(box);
  box.replaceChildren();
  try{
    const p=await opsGet(path);
    if(!live())return;
    if(typeof p.enabled!=='boolean')throw Error('Нет данных о расписании этой ноды.');
    const row=opsActions(box);
    opsButton(row,p.enabled?'Выключить автообновления':'Включить автообновления',async()=>{
      await opsWrite(path,'PUT',{agent:p.agent,expected:p.enabled,enabled:!p.enabled});
      if(live())await opsAutoPolicy(box,node);
    });
    opsButton(row,'Статус расписания',()=>opsAutoPolicy(box,node));
    const states={current:'установлена актуальная версия',disabled:'автообновления выключены',checking:'идёт проверка',busy:'агент занят',updated:'новый процесс агента прошёл проверку запуска',restored:'восстановлена предыдущая версия',failed:'ошибка установки, откройте журнал axottle-agent-schedule.service',disk_space:'освободите место на диске ноды для загрузки релиза',integrity:'контрольная сумма загрузки не совпала, скачивание будет повторено',previous_failure:'этот релиз уже не прошёл проверку запуска, предыдущий бинарник сохранён',unverified_local:'версия установленного бинарника не подтверждена, проверьте агент во вкладке «Установка»',network_error:'проверьте HTTPS с ноды до GitHub и панели'};
    const fresh=p.last_poll && Date.now()-Date.parse(p.last_poll)<35*60000;
    let message='Автообновления этой ноды '+(p.enabled?'включены.':'выключены.');
    if(p.last_poll)message+=' Последний опрос '+opsDate(p.last_poll)+' · '+(states[p.helper_state]||'получен ответ')+'.';
    if(p.enabled&&(!fresh || Date.parse(p.last_poll)<Date.parse(p.changed_at)))message+=' Ждём подтверждения от планировщика. Интервал проверки 15 минут.';
    opsText(box,message);
    if(p.enabled||!fresh)request.timer=setTimeout(()=>{if(live())void opsAutoPolicy(box,node);},60000);
    if(!fresh){
      const instructions=element('details'),label=element('summary','Подключить планировщик на ранее установленной ноде',diagStyle);instructions.append(label);box.append(instructions);
      opsText(instructions,'Выполните один раз в консоли этой ноды от root. Команда устанавливает таймер и проверяет его запуск.');
      const command='curl -fsSLo /root/axottle-agent-schedule.sh '+location.origin+'/install/axottle-agent-schedule.sh && sh /root/axottle-agent-schedule.sh';
      instructions.append(element('code',command,'break-all text-[12px]'));
      opsButton(instructions,'Скопировать команду',async b=>{await navigator.clipboard.writeText(command);b.textContent='Скопировано';});
    }
  }catch(e){if(live()){opsText(box,e.message);opsButton(box,'Проверить расписание',()=>opsAutoPolicy(box,node));}}
}
function opsMount(parent,key,init,first=false) {
  if(!parent||!project())return;
  const scope=[project(),location.pathname,key].join('/');
  let box=[...parent.children].find(e=>e.dataset?.opsKind===key.split(':')[0]);
  if(box?.dataset.opsScope===scope)return;
  box?.remove();box=element('section','',diagBox);
  box.dataset.opsKind=key.split(':')[0];box.dataset.opsScope=scope;
  if(first)parent.prepend(box);else parent.append(box);
  init(box);
}
function opsControls(){
  const url=location.pathname;
  if(!url.startsWith('/new'))return;
  const flow=url.match(flowPath)?.[1];
  if(flow)mountTransitListeners(flow);
  const bell=document.querySelector('[role=dialog] button[title="Обновить уведомления"]')?.closest('[role=dialog]');
  if(bell){
    opsMount(bell,'notifications',box=>{box.style.maxHeight='48vh';box.style.overflowY='auto';opsIncidentPanel(box);});
  }
  if(url==='/new'||url==='/new/'){
    const headline=[...document.querySelectorAll('main div')].find(d=>!d.childElementCount&&d.textContent.trim()==='Требует внимания');
    const card=headline?.parentElement?.parentElement?.parentElement;
    for(const a of card?.querySelectorAll('a[href^="/new/health"]')||[]){
      const row=a.parentElement?.closest('[class*="border-"]');
      const id=row?.textContent.match(/(?:connection_unit|node):\s*([\w-]{4,80})/)?.[1];
      if(!id||!row?.contains(a)||a.textContent.trim()!=='Открыть')continue;
      const href='/new/health#resource-'+encodeURIComponent(id);
      if(a.getAttribute('href')!==href)a.setAttribute('href',href);
      if(a.dataset.opsResource)continue;
      a.dataset.opsResource='1';
      a.addEventListener('click',e=>{
        if(e.button||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;
        e.preventDefault();e.stopPropagation();location.assign(a.href);
      },true);
    }
  }
  if(url==='/new/health'){
    const target=location.hash.match(/^#(?:flow|resource)-([\w-]+)$/)?.[1];
    const parent=document.querySelector('main h1')?.closest('main')?.firstElementChild;
    opsMount(parent,'health:'+(target||''),box=>opsIncidentPanel(box,target),true);
  }
  const node=url.match(/^\/new\/nodes\/([\w-]+)\/?$/)?.[1];
  const tab=document.querySelector('main [role=tab][aria-selected=true]');
  const container=tab?.closest('[role=tablist]')?.parentElement?.nextElementSibling;
  if(node&&tab?.textContent.trim()==='Установка'&&container){
    opsMount(container,'agent:'+node,box=>opsAgentPanel(box,node),true);
  }else document.querySelector('[data-ops-kind=agent]')?.remove();
}
let opsFrame=0;
function opsSchedule(){
  if(!opsFrame)opsFrame=requestAnimationFrame(()=>{opsFrame=0;opsControls();});
}
new MutationObserver(opsSchedule).observe(document.body,{childList:true,subtree:true,attributes:true,attributeFilter:['aria-selected']});
window.addEventListener('hashchange',opsSchedule);
opsControls();
