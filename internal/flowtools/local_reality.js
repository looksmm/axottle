// The server derives the socket and node from the plan and verifies the signed
// agent's result again at apply time. No generic force flag is set in the UI.
let localReviewedPlan;
// Keep only enough of the native preview to show the action. The checks
// endpoint resolves ownership and verifies the revision before queuing work.
function localPreviewIssues(plan){
  const issues=plan.issues;
  if(plan.status!=='failed'||plan.dns_preflight?.status!=='ready'||!['ready','changes_required'].includes(plan.firewall_preflight?.status)||
     plan.reality_preflight?.status!=='blocked'||!Array.isArray(issues)||!issues.length||issues.length>32)return [];
  const targets=[];
  for(const issue of issues){
    const params=issue?.params;
    const match=/^(?:127\.0\.0\.1|\[::1\]):([1-9]\d{0,4})$/.exec(params?.target);
    if(issue?.code!=='flow.reality_target_preflight_failed'||issue.severity!=='error'||issue.field!=='reality.dest'||
       !issue.block_id||params?.probe_source!=='panel'||params.status!=='tcp_failed'||!match||Number(match[1])>65535)return [];
    targets.push(params.target);
  }
  return targets;
}
function watchLocalCompile(input,init,fetcher){
  const request=input instanceof Request?input:null;
  const url=new URL(request?.url||input,location.href);
  const flow=url.pathname.match(/^\/api\/v1\/connection-units\/([\w-]+)\/compile$/)?.[1];
  if(!flow||url.origin!==location.origin||(init?.method||request?.method||'GET').toUpperCase()!=='POST'||
     location.pathname.match(flowPath)?.[1]!==flow)return;
  const headers=new Headers(init?.headers??request?.headers);
  if(headers.get('X-Axottle-Action')==='flow-tools')return;
  // The host's preview command refreshes the already-open React dialog. Feed
  // that command the server-verified view of this exact plan, just once.
  const current=localReviewedPlan;
  if(current?.flow===flow && current.workspace===project() && current.refresh && current.refresh.dialog.isConnected){
    const refresh=current.refresh;
    delete current.refresh;
    if(performance.now()<refresh.until){
      const response=refresh.response;
      delete refresh.response;
      current.proof=refresh;
      return Promise.resolve(response);
    }
  }
  const ticket={flow,workspace:project()};
  if(current?.restore?.dialog.isConnected && current.flow===flow && current.workspace===ticket.workspace)ticket.restore=current.restore;
  localReviewedPlan=ticket;
  return fetcher(input,init).then(async response=>{
    if(response.ok){
      try{
        const p=await response.clone().json();
        if(p.project_id===ticket.workspace&&p.bundle_id===flow&&p.id&&p.revision){
          ticket.id=p.id;ticket.revision=p.revision;ticket.targets=localPreviewIssues(p);ticket.firewall=p.firewall_preflight?.status;
          ticket.pendingRules=ticket.firewall==='changes_required'?transitListeners(p).filter(row=>row.rules.some(rule=>rule.status==='will_open')&&row.listen.includes(':')&&row.listen!=='::1'):[];
          ticket.reasons=(p.reality_preflight?.targets||[]).filter(t=>t.status!=='ready').map(t=>({status:t.status,target:t.target,name:t.server_name,blocks:t.block_ids||[]}));
        }
      }catch{}
    }
    opsSchedule();return response;
  });
}
const localRealityMessages = {
  certificate:'Сертификат не соответствует имени или цепочке доверия.',
  tcp_failed:'Нода не смогла подключиться к локальному порту.',
  listener_missing:'На порту ещё нет входа Xray. Обновите пакет диагностики ноды во вкладке «Установка».',
  port_occupied:'Локальный порт уже занят. Проверьте владельца порта на ноде.',
  site_address:'DNS сайта и адреса интерфейсов ноды не совпали.',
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
function previewCommand(dialog){
  return [...document.querySelectorAll('main button')].find(b=>!dialog.contains(b)&&!b.disabled&&b.textContent.trim()==='Применить изменения');
}
function confirmButton(dialog){
  return [...dialog.querySelectorAll('button')].find(b=>b.textContent.trim()==='Подтвердить и применить');
}
// The native preview command resets its advanced switches. Carry the
// operator's selection across this in-place refresh of the same dialog.
function advancedOptions(dialog){
  const section=[...dialog.querySelectorAll('details')].find(d=>d.querySelector?.('summary')?.textContent.includes('Дополнительные параметры'));
  const switches=new Map();
  for(const button of section?.querySelectorAll('[role=switch]')||[]){
    const label=button.getAttribute('aria-label')||button.closest('label')?.parentElement?.textContent.trim();
    if(label)switches.set(label,button);
  }
  return {section,switches};
}
function saveReviewOptions(dialog){
  const {section,switches}=advancedOptions(dialog);
  return {dialog,open:!!section?.open,values:[...switches].map(([key,b])=>[key,b.getAttribute('aria-checked')==='true'])};
}
function restoreReviewOptions(saved){
  const {section,switches}=advancedOptions(saved.dialog);
  if(section)section.open=saved.open;
  for(const [key,checked] of saved.values){
    const button=switches.get(key);
    if(button&&!button.disabled&&(button.getAttribute('aria-checked')==='true')!==checked)button.click();
  }
}
// A verified preview only accompanies the native request made by the operator's
// footer confirmation. The server independently checks the plan and job again.
function attachLocalProof(attempt,headers){
  const review=localReviewedPlan,proof=review?.proof;
  if(!proof||proof.dialog!==attempt.dialog||review.flow!==attempt.flow||review.workspace!==attempt.workspace)return;
  if(!proof.confirmed||proof.sent||performance.now()>=proof.until||review.id!==attempt.id||review.revision!==attempt.revision){
    return Response.json({message:'Откройте свежий план и нажмите «Исправить».'},{status:409});
  }
  proof.sent=true;
  headers.set('X-Axottle-Action','flow-tools');
  headers.set('X-Axottle-Local-Reality-Proof',proof.job);
}
async function presentLocalReview(review,dialog,job,valid){
  const path='/api/v1/flow-tools/local-reality/'+encodeURIComponent(review.flow)+'/review?job='+encodeURIComponent(job.id);
  const started=performance.now();
  const response=await fetch(path,{headers:{'X-Axottle-Project':review.workspace},cache:'no-store'});
  if(!response.ok)throw Error('Проверка устарела. Откройте текущий план ещё раз.');
  const result=await response.clone().json(),ttl=Number(response.headers.get('X-Axottle-Review-Ms'));
  if(!valid())return;
  if(result.id!==review.id||result.revision!==review.revision||result.bundle_id!==review.flow||result.project_id!==review.workspace||
     result.status!=='compiled'||result.issues?.length!==0||!Number.isFinite(ttl)||ttl<=1000)throw Error('План изменился. Откройте актуальную версию.');
  const opener=previewCommand(dialog);
  if(!opener||!confirmButton(dialog))throw Error('Не удалось обновить окно плана. Откройте его заново.');
  const proof={dialog,job:job.id,name:job.name,prepared:job.prepared,until:started+ttl-1000,response,options:saveReviewOptions(dialog)};
  review.refresh=proof;
  opener.click();
  // Only accept the compile caused by this preview refresh. Ordinary later
  // rebuilds, including opening another draft, must invalidate the proof.
  if(review.refresh===proof){delete review.refresh;throw Error('Откройте план заново и повторите проверку.');}
  const confirm=e=>{
    const button=confirmButton(dialog);
    if(!e.isTrusted||!button||button.disabled||!button.contains(e.target))return;
    if(proof.options?.values.some(([,checked])=>checked)){
      e.preventDefault();e.stopImmediatePropagation();opsSchedule();return;
    }
    proof.confirmed=true;
  };
  dialog.addEventListener('click',confirm,true);
  setTimeout(()=>{
    dialog.removeEventListener('click',confirm,true);
    if(localReviewedPlan===review && review.proof===proof && !proof.sent && dialog.isConnected){
      review.restore=saveReviewOptions(dialog);
      previewCommand(dialog)?.click();
    }
  },Math.max(0,proof.until-performance.now()));
}
function panelProbeReason(target){
  if(target.status==='tcp_failed'&&/^(?:127\.0\.0\.1|\[::1\]):/.test(target.target))
    return 'Панель проверила свой '+target.target+'. Для этой цели нужен замер с ноды. До проверки TLS соединение не дошло.';
  return ({tcp_failed:'Панель не установила TCP-соединение с целью.',tls_failed:'Не удалось согласовать TLS с выбранным отпечатком.',h2_unsupported:'Цель не согласовала HTTP/2.',tls_version:'Цель не согласовала TLS 1.3.',record_size:'Размер TLS-записи превысил допустимый.'})[target.status]||'Проверка цели завершилась со статусом '+target.status+'.';
}
function mountLocalReality(flow){
  const dialog=[...document.querySelectorAll('[role=dialog]')].find(d=>d.innerText.includes('План изменений'));
  if(!dialog)return;
  const review=localReviewedPlan;
  const proof=review?.proof;
  if(proof?.dialog===dialog && review.flow===flow && review.workspace===project()){
    const button=confirmButton(dialog);
    if(!button||button.disabled)return;
    if(proof.options){const saved=proof.options;delete proof.options;restoreReviewOptions(saved);}
    const footer=button.parentElement;
    if(footer)opsMount(footer,'localverified:'+review.id,box=>{
      box.className=diagText+' mr-auto';
      box.setAttribute('role','status');box.textContent=proof.prepared?.length?'Порт свободен, сайт проверен с ноды · '+proof.prepared.join(', ')+'. Вход будет создан при применении.':'Цель REALITY проверена с '+proof.name+'.';
    },true);
    return;
  }
  const panels=[...dialog.querySelectorAll('details')];
  for(const entry of panels){
    if(!entry.textContent.includes('flow.reality_target_preflight_failed'))continue;
    const target=review?.reasons?.find(t=>t.blocks.some(id=>entry.textContent.includes(id))&&entry.textContent.includes(t.target));
    const host=entry.closest('li')||entry.parentElement;
    if(target&&host)opsMount(host,'realityreason:'+review.id+':'+target.name,box=>{
      box.className=diagText;box.textContent=target.name+' · '+panelProbeReason(target);
      if(!review.targets?.includes(target.target)){
        const opener=previewCommand(dialog);
        if(opener)opsButton(opsActions(box),'Повторить проверку',()=>opener.click());
      }
    });
  }
  const details=panels.find(d=>d.textContent.includes('flow.reality_target_preflight_failed')&&/\[::1\]|127\.0\.0\.1/.test(d.textContent));
  if(details && review?.restore?.dialog===dialog){
    const saved=review.restore;delete review.restore;restoreReviewOptions(saved);
  }
  const owner=details?.closest('li')||details?.parentElement;
  const old=dialog.querySelector('[data-ops-kind=localreality]');
  if(!owner||review?.flow!==flow||review.workspace!==project()||!review.targets?.some(target=>details.textContent.includes(target))){old?.remove();return;}
  opsMount(owner,'localreality:'+flow+':'+review.id,box=>{
    const workspace=project(),valid=()=>localReviewedPlan===review&&box.isConnected&&dialog.isConnected&&project()===workspace&&location.pathname.match(flowPath)?.[1]===flow;
    const prefix=encodeURIComponent(flow)+'/';
    const status=element('span','',diagText);status.setAttribute('role','status');
    const btn=element('button','Исправить и проверить',diagStyle);btn.type='button';
    box.className='flex flex-wrap items-center gap-2';box.append(btn,status);
    btn.onclick=async()=>{
      if(btn.disabled||!valid())return;btn.disabled=true;
      try{
        status.textContent='Проверяем текущий план…';
        let jobs=await localRealityRequest(prefix+'checks',{plan:review.id,revision:review.revision});
        if(!valid())return;
        if(!Array.isArray(jobs)||jobs.length!==review.targets.length||jobs.some(j=>!j?.id)||
           new Set(jobs.map(j=>j.id)).size!==jobs.length)throw Error('Панель не подтвердила задания для всех нод.');
        status.textContent='Проверяем с нод: '+jobs.map(j=>j.name).join(', ')+'…';
        const deadline=Date.now()+100000;
        const group=jobs.map(j=>j.id).join(',');
        while(jobs.some(j=>j.state==='pending')&&Date.now()<deadline&&valid()){
          await pause(2500);if(!valid())return;
          jobs=await localRealityRequest(prefix+'statuses?job='+encodeURIComponent(group));
          if(!Array.isArray(jobs)||jobs.map(j=>j.id).join(',')!==group)throw Error('Панель не подтвердила состав проверки.');
        }
        if(!valid())return;
        const failed=jobs.filter(j=>!['ready','planned_ready'].includes(j.state));
        if(failed.length)throw Error(jobs.map(j=>j.name+' · '+({ready:'TLS проверен',planned_ready:'цель проверена, порт свободен'}[j.state]||localRealityMessages[j.state]||'Агент не подтвердил проверку.')).join(' / '));
        const prepared=jobs.filter(j=>j.state==='planned_ready').map(j=>j.name);
        const verified={prepared,id:jobs.map(j=>j.id).join(','),name:jobs.map(j=>j.name).join(', ')};
        status.textContent='Проверено с нод: '+verified.name+'.';
        if(review.firewall==='changes_required'){
          status.textContent+=' Для продолжения подтвердите адресные правила сетевого экрана и пересоберите план.';
          const actions=element('div','','grid gap-2');box.querySelector('[data-axo-pending-rules]')?.remove();
          actions.dataset.axoPendingRules='';box.append(actions);
          const fresh=()=>opsGet('connection-units/'+encodeURIComponent(flow)+'/compile-plan');
          for(const row of review.pendingRules){
            const card=element('div','','grid gap-1');actions.append(card);
            opsText(card,row.rules[0].source_name+' → '+row.name+' · TCP/'+row.port);
            await portFirewall(card,row,{revision:review.revision},fresh,()=>{if(!valid())throw Error('План изменился.');});
          }
          opsButton(opsActions(actions),'Пересобрать план',()=>previewCommand(dialog)?.click());
          return;
        }
        if(!jobs.every(j=>j.changes===true)){btn.hidden=true;return;}
        await presentLocalReview(review,dialog,verified,valid);
      }catch(e){if(valid())status.textContent=e.message;}
      finally{if(valid())btn.disabled=false;}
    };
  });
}
