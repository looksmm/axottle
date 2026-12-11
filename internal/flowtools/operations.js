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
  const b=flowButton(title,'ghost');
  b.type='button';box.append(b);
  b.onclick=async event=>{
    event.stopPropagation();
    if(b.disabled)return;
    flowBusy(b,true);
    try{await run(b);}catch(e){if(box.isConnected)opsText(box,e.message);}
    finally{flowBusy(b,false);}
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
  if(applied?.transition==='reconciliation_required')return 'Применение ожидает подтверждения. Повторите применение плана '+applied.pending_plan_id+' для сверки с Remnawave.';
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
async function showPendingApply(flow,main){
  const key=project()+'/'+flow;
  if(main.dataset.applyStatusFlow===key)return;
  main.dataset.applyStatusFlow=key;
  try{
    const doc=await opsGet('connection-units/'+flow),applied=doc.state?.applied;
    if(location.pathname.match(flowPath)?.[1]!==flow||main.dataset.applyStatusFlow!==key||applied?.transition!=='reconciliation_required')return;
    const box=element('section','',diagBox);box.setAttribute('role','status');
    opsText(box,'Применение ожидает подтверждения от панели. План '+applied.pending_plan_id+'.');
    opsButton(box,'Сверить и завершить',async()=>{
      await opsWrite('connection-units/'+flow+'/apply','POST',{expected_compile_plan_id:applied.pending_plan_id,expected_compile_revision:applied.pending_revision});
      location.reload();
    });
    main.prepend(box);
  }catch{}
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
      const d=await opsGet(opsIncidentURL);
      if(!live()||seq!==generation)return;
      if(!Array.isArray(d.incidents))throw Error('Панель не вернула журнал событий.');
      const entries=onlyFlow?d.incidents.filter(i=>i.resource_id===onlyFlow):d.incidents;
      const items=entries.filter(opsOpen);
      const closed=entries.filter(i=>['resolved','auto_resolved'].includes(i.lifecycle_status)).length;
      list.replaceChildren();
      if(!items.length)opsText(list,'В журнале за сутки нет открытых событий'+(onlyFlow?' для выбранного объекта.':'.'));
      if(closed)opsText(list,'Закрыто за сутки в этой выборке: '+closed+'.');
      if(d.incidents.length>=500)opsLink(list,'Последние 500 событий · полный журнал','/new/health');
      const batchSize=50;
      let rendered=0;
      const appendBatch=()=>{
        const frag=document.createDocumentFragment();
        const end=Math.min(rendered+batchSize,items.length);
        for(;rendered<end;rendered++){
          const i=items[rendered];
          const name=i.metadata?.resource_name||i.metadata?.unit_name||i.metadata?.node_name||i.resource_id||'объект';
          const details=element('details','',diagBox),summary=element('summary',i.message||name,diagStyle);
          details.append(summary);frag.append(details);
          opsText(details,[name,i.issue_code,opsDate(i.time)].filter(Boolean).join(' · '));
          details.ontoggle=()=>{
            if(details.open&&!details.dataset.loaded){details.dataset.loaded='1';void opsIncidentDetails(details,i,name);}
          };
          if(onlyFlow)details.open=true;
        }
        list.append(frag);
        if(rendered<items.length){
          const more=opsButton(list,'Показать ещё ('+(items.length-rendered)+')',()=>{more.remove();appendBatch();});
        }
      };
      appendBatch();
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
function sourceInstallCommand(origin,node,reply,site) {
  if(!/^https:\/\/[a-zA-Z0-9.-]+(:[0-9]+)?$/.test(origin)||!/^[a-zA-Z0-9_-]{1,80}$/.test(node)||
     reply?.node_id!==node||!/^axe_[a-zA-Z0-9_-]{24,192}$/.test(reply.token||''))throw Error('Панель не подтвердила регистрацию выбранной ноды.');
  const fields=['AXE_URL='+origin,'AXE_NODE_ID='+node,'AXE_TOKEN='+reply.token];
  if(site){
    if(site.node_id!==node||!/^[a-zA-Z0-9_-]{1,80}$/.test(site.id)||!/^[a-z0-9-]{1,63}$/.test(site.template?.slug||'')||!/^[a-z0-9.-]{1,253}$/.test(site.domain||''))throw Error('Проверьте привязку сайта на этой ноде.');
    fields.push('AXE_SITES='+btoa(JSON.stringify({[site.id]:{slug:site.template.slug,domain:site.domain,allow_remove:true}})));
  }
  return '(set -eu; f=$(mktemp); trap \'rm -f -- "$f"\' EXIT; curl --proto =https -fsSLo "$f" '+origin+'/install/looksmm-agent.sh; '+fields.join(' ')+' bash "$f")';
}
function sourceInstallControl(box,node,live){
  const row=opsActions(box);
  opsButton(row,'Скопировать команду чистой установки',async b=>{
    const base='nodes/'+encodeURIComponent(node);
    const site=await opsGet(base+'/selfsteal');
    if(!live())return;
    const invitation=await opsWrite(base+'/agent/enrollment-token','POST',{});
    if(!live())return;
    const command=sourceInstallCommand(location.origin,node,invitation,site.deployment);
    try{await navigator.clipboard.writeText(command);if(live())b.textContent='Команда скопирована';}
    catch{
      const input=element('textarea','','w-full');input.readOnly=true;input.value=command;input.setAttribute('aria-label','Одноразовая команда установки');
      row.querySelector('textarea')?.remove();row.append(input);input.select();
      input.addEventListener('copy',()=>setTimeout(()=>input.remove(),0),{once:true});
    }
  });
}
function opsAgentPanel(box,node) {
  const path='flow-tools/agent-policy/'+encodeURIComponent(node),live=opsScope(box);
  const title=element('strong','Обновление агента · looksmm/axottle');
  const body=element('div','','grid gap-2');body.setAttribute('role','status');
  box.append(title);
  sourceInstallControl(box,node,live);box.append(body);
  let generation=0,timer;
  async function show(){
    const seq=++generation;
    clearTimeout(timer);
    try{
      const p=await opsGet(path);
      if(!live()||seq!==generation)return;
      const pkg=p.package,next=opsVersion(pkg?.version),installed=opsVersion(p.installed_manager);
      if(!next||!/^flow-[1-9]\d*$/.test(pkg.tag)||!/^\d{4}-\d{2}-\d{2}$/.test(pkg.release_date))throw Error('Панель не подтвердила релиз форка.');
      const openSections=[...body.querySelectorAll('details')].filter(d=>d.open).map(d=>d.firstElementChild?.textContent);
      body.replaceChildren();
      const fresh=p.last_poll&&Date.now()-Date.parse(p.last_poll)<35*60000;
      const last=p.last_poll?' · связь '+opsDate(p.last_poll):'';
      const compare=installed?next.findIndex((v,i)=>v!==installed[i]):-1;
      const newer=installed&&compare>=0&&next[compare]>installed[compare];
      opsText(body,'Пакет управления на ноде · '+(installed?p.installed_manager+last:'установка не подтверждена'));
      const date=pkg.release_date.split('-').reverse().join('.');
      opsText(body,'Релиз форка · '+pkg.version+' от '+date+(installed&&compare===-1&&fresh?' · актуален':''));
      const own=/^looksmm-[0-9a-f]{12}$/.test(p.runtime_version||'');
      opsText(body,(own?'Agent из исходников looksmm':'Базовый Axottle Agent')+' · '+(p.runtime_version||'версия неизвестна'));
      const actions=opsActions(body);
      opsButton(actions,'Проверить обновления',show);
      if(own&&p.source_available&&p.source_available!==p.runtime_version){
        if(p.source_target===p.source_available&&p.helper_state!=='restored')opsText(body,'Обновление Agent заказано. Ожидаем подтверждение версии от ноды.');
        else opsButton(actions,p.helper_state==='restored'?'Повторить обновление после отката':'Обновить Agent looksmm',async()=>{await opsWrite(path,'PUT',{agent:p.agent,source_target:p.source_available});if(live())await show();});
      }
      opsLink(actions,'Релиз на GitHub','https://github.com/looksmm/axottle/releases/tag/'+pkg.tag);
      const decision=fleetDecision(p),pending=decision.pending;
      if(pending)opsText(body,decision.label);
      else if(installed&&fresh&&newer){
        opsButton(actions,'Установить '+pkg.version,async()=>{
          await opsWrite(path,'PUT',{agent:p.agent,manager_target:pkg.version,installed_manager:p.installed_manager});
          if(live())await show();
        });
      }
      if(!installed||p.warp_hook===false||p.region_check===false){
        const labelText=installed&&p.warp_hook===false?'Установить обработчик запуска WARP':installed?'Установить проверку региона':'Установить пакет форка на эту ноду';
        const d=element('details'),label=element('summary',labelText,diagStyle);d.append(label);body.append(d);
        opsText(d,'Один раз выполните в консоли выбранной ноды от root. После установки нода сообщит версию панели.');
        if(!/^[a-f0-9]{64}$/.test(p.installer_sha256))throw Error('Нет контрольной суммы установщика.');
        const command="(set -eu; f=$(mktemp); trap 'rm -f -- \"$f\"' EXIT; curl -fsSLo \"$f\" "+location.origin+"/install/axottle-agent-schedule.sh; printf '%s  %s\\n' "+p.installer_sha256+" \"$f\" | sha256sum -c -; sh \"$f\")";
        d.append(element('code',command,'break-all text-[12px]'));
        opsButton(d,'Скопировать команду',async b=>{await navigator.clipboard.writeText(command);b.textContent='Скопировано';});
      }
      opsButton(actions,p.enabled?'Выключить автообновления':'Включить автообновления',async()=>{
        await opsWrite(path,'PUT',{agent:p.agent,expected:p.enabled,enabled:!p.enabled});
        if(live())await show();
      });
      const states={busy:'агент занят',restored:'восстановлена предыдущая версия',failed:'ошибка установки',disk_space:'недостаточно места',integrity:'не совпала контрольная сумма',previous_failure:'предыдущая установка не удалась',unverified_local:'версия бинарника не подтверждена',network_error:'ошибка связи с источником обновлений',manager_staged:'обновление установлено, ждём запуска новой версии'};
      opsText(body,'Автообновления '+(p.enabled?'включены':'выключены')+' для этой ноды.'+(p.enabled&&!installed?' Для запуска нужен пакет форка.':'')+(states[p.helper_state]?' '+states[p.helper_state]+'.':''));
      if(!own&&p.runtime_version&&p.runtime_version!==pkg.runtime){
        const target=pkg.runtime,base='nodes/'+encodeURIComponent(node)+'/agent';
        const d=element('details');d.append(element('summary','Базовый агент Axottle · совместимая версия '+target,diagStyle));body.append(d);
        const runtime=async()=>{
          const [a,r,j]=await Promise.all([opsGet(base),opsGet('agent/releases/latest'),opsGet(base+'/update-jobs?limit=10')]);
          if(a.agent?.node_id!==node||r.version!==target)return 'Для выбранной версии базового агента требуется проверка совместимости.';
          return opsMayUpdate(a.agent,r,j.jobs===null?[]:j.jobs);
        };
        opsButton(d,'Проверить базовый агент',async b=>{
          const reason=await runtime();if(!live()||!b.isConnected)return;
          if(reason){opsText(d,reason);return;}
          b.remove();opsButton(d,'Установить базовый агент '+target,async()=>{
            const changed=await runtime();if(changed)throw Error(changed);
            if(!live())return;
            await opsWrite(base+'/update','POST',{version:target,force_downgrade:false});
            if(live())await show();
          });
        });
      }
      for(const d of body.querySelectorAll('details'))d.open=openSections.includes(d.firstElementChild?.textContent);
      box.dataset.packageReady='true';
      const nextDelay=pending||p.source_target?20000:60000;
      const scheduleNext=()=>{
        clearTimeout(timer);
        if(!live())return;
        timer=setTimeout(()=>{
          if(!live())return;
          if(document.hidden){scheduleNext();return;}
          void show();
        },nextDelay);
      };
      scheduleNext();
    }catch(e){if(live()&&seq===generation){body.replaceChildren();opsText(body,e.message);opsButton(body,'Повторить проверку',show);}}
  }
  opsText(body,'Получаем версии…');void show();
}
function fleetDecision(p,now=Date.now()){
  const target=opsVersion(p.package?.version),installed=opsVersion(p.installed_manager);
  if(!target)throw Error('Не удалось определить версию релиза looksmm.');
  if(!installed)return {label:'Требуется установка пакета',install:false};
  const seen=Date.parse(p.last_poll),fresh=Number.isFinite(seen)&&seen<=now+60000&&now-seen<=35*60000;
  const part=target.findIndex((v,i)=>v!==installed[i]);
  const ordered=opsVersion(p.manager_target),difference=ordered?ordered.findIndex((v,i)=>v!==installed[i]):-1;
  if(difference>=0&&ordered[difference]>installed[difference]){
    const requested=Date.parse(p.requested_at||p.changed_at);
    const report=p.update_state||(Number.isFinite(requested)&&seen>=requested?p.helper_state:'');
    const problems={failed:'Нода сообщила об ошибке установки',network_error:'Нода не смогла связаться с источником обновления',integrity:'Ошибка проверки подлинности пакета',disk_space:'На ноде недостаточно места',busy:'Нода занята',previous_failure:'Предыдущая установка завершилась ошибкой',unverified_local:'Нода не подтвердила локальный файл',restored:'Нода восстановила предыдущую версию'};
    let label;
    if(problems[report])label=problems[report];
    else if(!fresh)label='Нет свежего отчёта от ноды';
    else if(Number.isFinite(requested)&&now-requested>35*60000)label='Подтверждение версии задерживается';
    else if(report==='manager_staged')label='Пакет записан · ждём запуска версии '+p.manager_target;
    else if(report==='checking')label='Нода проверяет обновление';
    else label='В очереди до следующего опроса ноды (обычно до 16 мин)';
    const at=Date.parse(p.update_reported_at);
    if(Number.isFinite(at)&&report)label+=' · отчёт '+new Date(at).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'});
    return {label,install:false,pending:true};
  }
  if(!fresh)return {label:'Ожидаем связь с пакетом',install:false};
  if(part<0)return {label:'Версия подтверждена нодой',install:false};
  if(target[part]<installed[part])return {label:'Установлена более новая версия',install:false};
  return {label:'Доступно обновление',install:true};
}
function fleetSelection(){
  const nodes=new Map();
  for(const button of document.querySelectorAll('main [role=checkbox][aria-checked=true]')){
    let row=button.parentElement;
    while(row && row.tagName!=='MAIN'){
      if(row.querySelectorAll('[role=checkbox]').length>1)break;
      const link=row.querySelector('a[href^="/new/nodes/"]');
      const id=link?.getAttribute('href')?.match(/^\/new\/nodes\/([\w-]+)\/?$/)?.[1];
      if(id){
        const name=(button.getAttribute('aria-label')||'').replace(/^(Выбрать ноду|Select node)\s+/i,'');
        nodes.set(id,{id,name:name||link.textContent.trim()||id});break;
      }
      row=row.parentElement;
    }
  }
  return [...nodes.values()];
}
function openFleetPackages(trigger,openNative){
  const view=flowDialog('Обновление агентов',trigger),box=view.dialog,workspace=project();
  const live=()=>box.open && project()===workspace && location.pathname.replace(/\/$/,'')==='/new/nodes';
  const content=element('div','','p-4 grid gap-2'),list=element('div','','grid gap-2'),bar=opsActions(content);
  box.append(content);content.append(list);
  const title=element('strong','Пакет диагностики · looksmm/axottle');content.prepend(title);
  const footer=opsActions(content);
  opsButton(footer,'Базовый Axottle Agent…',()=>{box.close();openNative();});
  const update=flowButton('Обновить выбранные'),refresh=flowButton('Проверить версии','ghost');bar.append(update,refresh);
  const scope=fleetSelection(),selected=new Set(scope.map(n=>n.id)),rows=new Map();
  const status=element('p','Получаем версии нод…',diagText);status.setAttribute('role','status');list.append(status);
  let running=false,timer;
  update.onclick=()=>load('install');refresh.onclick=()=>load('refresh');
  box.addEventListener('close',()=>clearTimeout(timer),{once:true});
  function schedule(){
    clearTimeout(timer);
    if(live()&&[...rows.values()].some(r=>r.pending)){
      timer=setTimeout(()=>{if(!live())return;if(document.hidden)schedule();else void load('watch');},20000);
    }
  }
  function draw(row,p,n){
    const decision=fleetDecision(p);
    row.pending=!!decision.pending;row.available=decision.install;
    row.state.textContent='Axottle '+(p.runtime_version||'—')+' · looksmm '+(p.installed_manager||'—')+' · '+decision.label;
    row.choice.hidden=!decision.install;
    row.check.checked=decision.install&&selected.has(n.id);
    return decision;
  }
  function rowFor(n){
    if(rows.has(n.id))return rows.get(n.id);
    const box=element('div','','grid gap-1');list.append(box);
    opsLink(box,n.name,'/new/nodes/'+encodeURIComponent(n.id));
    const state=element('span','Проверяем…',diagText),choice=element('label','',diagStyle),check=element('input');
    choice.hidden=true;check.type='checkbox';choice.append(check,document.createTextNode(' Выбрать '+n.name));box.append(state,choice);
    const row={state,choice,check,available:false,pending:false};rows.set(n.id,row);
    check.onchange=()=>{if(check.checked)selected.add(n.id);else selected.delete(n.id);buttons();};
    return row;
  }
  function buttons(){
    update.disabled=running||![...rows].some(([id,row])=>row.available&&selected.has(id));refresh.disabled=running;
  }
  async function load(mode){
    if(running||!live())return;
    clearTimeout(timer);running=true;buttons();
    const requested=new Set(selected),watch=mode==='watch';
    if(!watch)flowBusy(mode==='install'?update:refresh,true);
    try{
      let nodes=watch?scope.filter(n=>rows.get(n.id)?.pending):scope;
      if(!watch&&scope.length>4){
        const data=await opsGet('nodes');
        if(!Array.isArray(data.nodes))throw Error('Список нод недоступен.');
        const enrolled=new Set(data.nodes.filter(n=>n.agent_version).map(n=>n.id));
        nodes=scope.filter(n=>enrolled.has(n.id));
        for(const n of scope)if(!enrolled.has(n.id)&&rows.has(n.id)){
          const row=rows.get(n.id);row.available=row.pending=false;row.choice.hidden=true;row.state.textContent='Агент не зарегистрирован.';
        }
      }
      if(!live())return;
      let cursor=0;
      async function worker(){
        while(live()&&cursor<nodes.length){
          const n=nodes[cursor++],path='flow-tools/agent-policy/'+encodeURIComponent(n.id),row=rowFor(n);
          let sent=false;
          try{
            const p=await opsGet(path);if(!live())return;
            const decision=draw(row,p,n);
            if(mode==='install'&&requested.has(n.id)&&decision.install){
              sent=true;
              const receipt=await opsWrite(path,'PUT',{agent:p.agent,manager_target:p.package.version,installed_manager:p.installed_manager});
              if(!live())return;
              draw(row,receipt,n);
            }
          }catch(e){
            if(!live())return;
            row.state.textContent=sent?'Ответ на заказ не получен. Сверяем состояние ноды.':e.message;
            row.pending=sent||row.pending;row.available=false;row.choice.hidden=true;
          }
        }
      }
      await Promise.all([worker(),worker()]);
      if(live()){
        const all=[...rows.values()],pending=all.filter(r=>r.pending).length,available=all.filter(r=>r.available).length;
        status.textContent=pending?'В ожидании подтверждения: '+pending:available?'Доступно обновлений: '+available:nodes.length?'Проверка завершена.':'Выберите в списке ноды с зарегистрированным агентом.';
      }
    }catch(e){if(live())status.textContent=e.message;}
    finally{
      running=false;
      if(live()){if(!watch)flowBusy(mode==='install'?update:refresh,false);buttons();schedule();}
    }
  }
  void load('refresh');
}
function connectFleetUpdate(){
  if(location.pathname.replace(/\/$/,'')!=='/new/nodes'||!project())return;
  for(const button of document.querySelectorAll('button')){
    if(button.dataset.axoFleet||button.textContent.trim()!=='Обновить агентов')continue;
    button.dataset.axoFleet='true';
    let native=false;
    button.addEventListener('click',event=>{
      if(native||button.disabled)return;
      event.stopImmediatePropagation();event.preventDefault();
      openFleetPackages(button,()=>{native=true;try{button.click();}finally{native=false;}});
    },true);
  }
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
  mountNodeDirectory();
  if(!url.startsWith('/new'))return;
  connectFleetUpdate();
  mountRealityDefaults();
  const flow=url.match(flowPath)?.[1];
  if(flow){
    const main=document.querySelector('main');if(main&&!isTransitPoolView())void showPendingApply(flow,main);
    mountPoolGeoTab(flow);
    if(isTransitPoolView()){
      document.querySelector('[data-ops-kind=configurator]')?.remove();
      document.querySelector('[data-ops-kind=xrayjson]')?.remove();
    }else{
      mountConfiguratorMode(flow);mountPointJSON(flow);
    }
  }else{
    mountPoolGeoTab('');
  }
  const bell=document.querySelector('[role=dialog] button[title="Обновить уведомления"]')?.closest('[role=dialog]');
  if(bell){
    opsMount(bell,'notifications',box=>{box.style.maxHeight='48vh';box.style.overflowY='auto';opsIncidentPanel(box);});
  }
  if(url==='/new'||url==='/new/'){
    const healthLinks=document.querySelectorAll('main a[href^="/new/health"]');
    if(healthLinks.length){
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
  }
  if(url==='/new/health'){
    const target=location.hash.match(/^#(?:flow|resource)-([\w-]+)$/)?.[1];
    if(target){
      const parent=document.querySelector('main h1')?.closest('main')?.firstElementChild;
      opsMount(parent,'health:'+target,box=>opsIncidentPanel(box,target),true);
    }else{
      document.querySelector('[data-ops-kind=health]')?.remove();
    }
  }
  const node=url.match(/^\/new\/nodes\/([\w-]+)\/?$/)?.[1];
  const tab=document.querySelector('main [role=tab][aria-selected=true]');
  const container=tab?.closest('[role=tablist]')?.parentElement?.nextElementSibling;
  const tabName=tab?.textContent.trim();
  if(node&&container&&['Сервисы','Services'].includes(tabName)){mountWarpHistory(container,node);mountRegionCheck(container,node);}
  if(node&&container&&['Агент','Agent'].includes(tabName)){
    const native=[...container.querySelectorAll('div[class*="rounded-"]')].find(card=>
      card.firstElementChild?.textContent.trim().startsWith('Обновление агента')&&
      card.textContent.includes('Управление версией Axottle Agent'));
    if(native){native.dataset.forkAgentCard='';opsMount(native,'agent:'+node,box=>opsAgentPanel(box,node));}
  }else if(node&&['Установка','Install','Setup'].includes(tabName)&&container){
    opsMount(container,'agent:'+node,box=>opsAgentPanel(box,node),true);
  }else document.querySelector('[data-ops-kind=agent]')?.remove();
}
// Keep fetch interception strictly to read-deduplication, WARP async status
// polling, and SelfSteal site publication notification. Flow compile/apply
// runs natively in the Go engine with zero client-side interception.
function graphVersions(send){
  const versions=new Map();
  return async function(input,init={}){
    const url=new URL(typeof input==='string'||input instanceof URL?input:input.url,location.href);
    const method=(init.method||input.method||'GET').toUpperCase();
    if(url.origin!==location.origin||!/^\/api\/v1\/connection-units\/[\w-]+\/graph$/.test(url.pathname)||!['GET','PUT'].includes(method))return send(input,init);
    const headers=new Headers(init.headers||input.headers);
    const key=(headers.get('X-Axottle-Project')||url.searchParams.get('project_id')||'')+url.pathname;
    const field='X-Axottle-Graph-Stamp';
    const base=versions.get(key);
    if(method==='PUT'&&base&&!headers.has(field))headers.set(field,base);
    const result=await send(input,method==='PUT'?{...init,headers}:init);
    const stamp=result.headers.get(field);
    if(result.ok&&stamp&&(method==='GET'||versions.get(key)===base))versions.set(key,stamp);
    return result;
  };
}
function watchNativeRequests(){
  if(typeof window==='undefined'||typeof window.fetch!=='function')return;
  const rawFetch=window.fetch.bind(window);
  const send=graphVersions(typeof panelReads==='function'?panelReads(rawFetch):rawFetch);
  window.fetch=function(input,init={}){
    try{
      const warp=typeof nativeWarpStatus==='function'?nativeWarpStatus(input,init):null;
      if(warp)return waitWarpStatus(send,init,warp);
      const site=typeof nativeSiteInstall==='function'?nativeSiteInstall(input,init):null;
      if(site)return handleSiteInstall(site,input,init,send);
    }catch{}
    return send(input,init);
  };
}
watchNativeRequests();
let opsFrame=0;
function opsSchedule(){
  if(!opsFrame)opsFrame=requestAnimationFrame(()=>{opsFrame=0;opsControls();});
}
new MutationObserver(opsSchedule).observe(document.body,{childList:true,subtree:true,attributes:true,attributeFilter:['aria-selected']});
window.addEventListener('hashchange',opsSchedule);
document.addEventListener?.('visibilitychange',opsSchedule);
opsControls();
