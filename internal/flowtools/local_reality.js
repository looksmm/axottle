// The server derives the socket and node from the plan and verifies the signed
// agent's result again at apply time. No generic force flag is set in the UI.
let localReviewedPlan;
function watchLocalCompile(input,init,fetcher){
  const request=input instanceof Request?input:null;
  const url=new URL(request?.url||input,location.href);
  const flow=url.pathname.match(/^\/api\/v1\/connection-units\/([\w-]+)\/compile$/)?.[1];
  if(!flow||url.origin!==location.origin||(init?.method||request?.method||'GET').toUpperCase()!=='POST'||
     location.pathname.match(flowPath)?.[1]!==flow)return;
  const headers=new Headers(init?.headers??request?.headers);
  if(headers.get('X-Axottle-Action')==='flow-tools')return;
  const ticket={flow,workspace:project()};localReviewedPlan=ticket;
  return fetcher(input,init).then(async response=>{
    if(response.ok){
      try{
        const p=await response.clone().json();
        if(p.project_id===ticket.workspace&&p.bundle_id===flow&&p.id&&p.revision){
          ticket.id=p.id;ticket.revision=p.revision;
        }
      }catch{}
    }
    opsSchedule();return response;
  });
}
const localRealityMessages = {
  certificate:'Сертификат не соответствует имени или цепочке доверия.',
  tcp_failed:'Нода не смогла подключиться к локальному порту.',
  listener_missing:'На этом адресе и порту не найден работающий вход Xray.',
  tls_failed:'TLS-соединение с выбранным отпечатком не установлено.',
  tls_version:'Цель не согласовала TLS 1.3.',
  h2_unsupported:'Цель не согласовала HTTP/2.',
  record_size:'Размер TLS-записи выходит за пределы проверки.',
  unsupported:'Агент не поддерживает параметры этого плана.',
  worker_missing:'Во вкладке «Установка» этой ноды обновите пакет диагностики.',
};
async function localRealityRequest(path,body) {
  const options={cache:'no-store',headers:{'X-Axottle-Project':project(),'X-Axottle-Action':'flow-tools'}};
  if(body){options.method='POST';options.headers['Content-Type']='application/json';options.body=JSON.stringify(body);}
  const r=await fetch('/api/v1/flow-tools/local-reality/'+path,options);
  const j=await r.json().catch(()=>({}));
  if(r.status===409 && j.code==='flow.apply_partial' && j.result?.apply_version_id)return j.result;
  if(!r.ok)throw Object.assign(Error(({403:'Недостаточно прав для этой операции.',409:'План изменился или уже обрабатывается. Откройте свежий план.',410:'Нода не подтвердила проверку вовремя. Проверьте агент во вкладке «Установка».',422:'В плане есть другие условия, требующие проверки.',424:'Подключите агент в карточке этой ноды.',429:'Уже выполняется другая проверка.'})[r.status]||'Панель не подтвердила операцию.'),{status:r.status});
  return j;
}
function mountLocalReality(flow){
  const dialog=[...document.querySelectorAll('[role=dialog]')].find(d=>d.innerText.includes('План изменений'));
  if(!dialog)return;
  const details=[...dialog.querySelectorAll('details')].find(d=>d.textContent.includes('flow.reality_target_preflight_failed')&&/\[::1\]|127\.0\.0\.1/.test(d.textContent));
  const owner=details?.closest('li')||details?.parentElement;
  const old=dialog.querySelector('[data-ops-kind=localreality]');
  const review=localReviewedPlan;
  if(!owner||review?.flow!==flow||review.workspace!==project()||!review.id){old?.remove();return;}
  opsMount(owner,'localreality:'+flow+':'+review.id,box=>{
    const workspace=project(),valid=()=>localReviewedPlan===review&&box.isConnected&&dialog.isConnected&&project()===workspace&&location.pathname.match(flowPath)?.[1]===flow;
    const prefix=encodeURIComponent(flow)+'/';
    const status=element('span','',diagText);status.setAttribute('role','status');
    const btn=element('button','Проверить с ноды',diagStyle);btn.type='button';btn.disabled=true;
    box.className='flex flex-wrap items-center gap-2';box.append(btn,status);
    let shown;
    const load=async()=>{
      try{
        const p=await localRealityRequest(prefix+'plan');if(!valid())return;
        if(p.plan!==review.id||p.revision!==review.revision||!details.textContent.includes(p.target.address)){status.textContent='План обновился. Нажмите «Проверить заново».';btn.hidden=true;return;}
        shown=p;btn.textContent='Проверить с '+p.name+(p.changes?' и применить':'');btn.disabled=false;
      }catch(e){if(!valid())return;if(e.status===422){box.hidden=true;return;}status.textContent=e.message;btn.hidden=true;}
    };
    void load();
    btn.onclick=async()=>{
      if(btn.disabled||!shown||!valid())return;btn.disabled=true;let dispatched=false;
      try{
        const key={plan:shown.plan,revision:shown.revision};
        let j=await localRealityRequest(prefix+'check',key);
        if(!valid())return;status.textContent='Агент '+j.name+' проверяет '+j.target.address+'…';
        const deadline=Date.now()+100000;
        while(j.state==='pending'&&Date.now()<deadline){
          await pause(1500);if(!valid())return;
          j=await localRealityRequest(prefix+'status?job='+encodeURIComponent(j.id));if(!valid())return;
        }
        if(j.state!=='ready'){status.textContent=localRealityMessages[j.state]||'Нода не подтвердила проверку. Проверьте её агент.';return;}
        status.textContent=j.name+' · TLS 1.3 · HTTP/2 · '+j.target.fingerprint+' · '+j.largest+' Б.';
        if(!shown.changes){btn.hidden=true;return;}
        if(!valid())return;
        dispatched=true;status.textContent+=' Применяем проверенный план…';
        let res;
        try{res=await localRealityRequest(prefix+'apply',{...key,job:j.id});}
        catch(e){if(e.status===409||e.status===403||e.status===422){dispatched=false;throw e;}}
        if(!valid())return;
        // A proxy timeout does not imply failure. Match the actual active
        // version, never retry a dispatched apply in this dialog.
        for(let n=0;n<45&&valid();n++){
          const u=await opsGet('connection-units/'+flow).catch(()=>null);
          if(u?.active_version_id && u.active_version_id!==shown.active){
            const v=await opsGet('connection-units/'+flow+'/versions/'+u.active_version_id).catch(()=>null);
            if(!valid())return;
            if(v?.normalized_model?.compile_revision===shown.revision){
              const partial=res?.status==='partial'||res?.result?.status==='partial';
              status.textContent='Активна v'+v.version_number+'. Локальная цель проверена с '+j.name+'.'+(partial?' В отчёте Engine есть дополнительные предупреждения.':'');btn.hidden=true;return;
            }
          }
          await pause(1500);
        }
        if(valid())status.textContent='Ответ на применение ещё не подтверждён. Проверьте активную версию во вкладке «Версии».';
      }catch(e){if(valid())status.textContent=e.message;}
      finally{if(valid())btn.disabled=dispatched;}
    };
  });
}
