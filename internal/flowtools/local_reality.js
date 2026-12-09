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
       !issue.block_id||params?.probe_source!=='panel'||params.status!=='tcp_failed'||!match||Number(match[1])>65535)continue;
    targets.push({block:issue.block_id,address:params.target});
  }
  return new Set(targets.map(t=>t.block)).size===targets.length?targets:[];
}
function watchLocalCompile(input,init,fetcher){
  const request=input instanceof Request?input:null;
  const url=new URL(request?.url||input,location.href);
  const match=url.pathname.match(/^\/api\/v1\/connection-units\/([\w-]+)\/(compile|compile-plan)$/);
  const flow=match?.[1],read=match?.[2]==='compile-plan';
  if(!flow||url.origin!==location.origin||(init?.method||request?.method||'GET').toUpperCase()!==(read?'GET':'POST')||
     location.pathname.match(flowPath)?.[1]!==flow)return;
  const headers=new Headers(init?.headers??request?.headers);
  if(headers.get('X-Axottle-Action')==='flow-tools')return;
  if(read){
    // A resumed native dialog can load an existing plan. A background read
    // must never replace a newer compile or its short-lived reviewed proof.
    const before=localReviewedPlan,workspace=project();
    return fetcher(input,init).then(async response=>{
      if(!response.ok||before?.flow===flow&&before.workspace===workspace&&!before.id)return response;
      try{
        const p=await response.clone().json();
        if(localReviewedPlan!==before||workspace!==project()||location.pathname.match(flowPath)?.[1]!==flow)return response;
        if(before?.flow===flow&&before.workspace===workspace&&before.id===p.id&&before.revision===p.revision)return response;
        const ticket={flow,workspace};
        if(recordLocalPreview(ticket,p)){localReviewedPlan=ticket;opsSchedule();}
      }catch{}
      return response;
    });
  }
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
  if(current?.restore?.dialog.isConnected && current.flow===flow && current.workspace===ticket.workspace){
    ticket.restore=current.restore;ticket.awaitRetry=true;
  }
  localReviewedPlan=ticket;
  return fetcher(input,init).then(async response=>{
    if(response.ok){
      try{
        const p=await response.clone().json();
        recordLocalPreview(ticket,p);
      }catch{}
    }
    opsSchedule();return response;
  });
}
function recordLocalPreview(ticket,plan){
  if(plan.project_id!==ticket.workspace||plan.bundle_id!==ticket.flow||!plan.id||!plan.revision)return false;
  ticket.id=plan.id;ticket.revision=plan.revision;
  ticket.targets=localPreviewIssues(plan);ticket.allLocal=ticket.targets.length===plan.issues?.length;
  ticket.firewall=plan.firewall_preflight?.status;
  ticket.pendingRules=ticket.firewall==='changes_required'?transitListeners(plan).filter(row=>row.rules.some(rule=>rule.status==='will_open')&&row.listen.includes(':')&&row.listen!=='::1'):[];
  ticket.reasons=(plan.reality_preflight?.targets||[]).filter(t=>t.status!=='ready').map(t=>({status:t.status,target:t.target,name:t.server_name,blocks:t.block_ids||[]}));
  return true;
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
  if(review?.flow!==flow||review.workspace!==project())return;
  const rows=[];
  for(const entry of dialog.querySelectorAll('li > details, li details')){
    const host=entry.closest('li');
    if(!host||rows.some(row=>row.host===host))continue;
    const target=review.reasons?.find(t=>t.blocks.some(id=>entry.textContent.includes(id))&&entry.textContent.includes(t.target));
    if(!target||!entry.textContent.includes('flow.reality_target_preflight_failed'))continue;
    const match=review.targets.find(t=>target.blocks.includes(t.block)&&t.address===target.target);
    if(match){rows.push({host,entry,target,match});continue;}
    host.removeAttribute('data-node-probe');
    opsMount(host,'realityreason:'+review.id+':'+target.name,box=>{
      box.className=diagText;box.textContent=target.name+' · '+panelProbeReason(target);
    });
  }
  const active=new Set(rows.map(row=>row.host));
  for(const old of dialog.querySelectorAll('li[data-node-probe]')){
    if(active.has(old))continue;
    old.removeAttribute('data-node-probe');
    for(const box of old.querySelectorAll(':scope > [data-ops-kind=nodeprobe],:scope > [data-ops-kind=localreality]'))box.remove();
  }
  if(!rows.length)return;
  if(review.restore?.dialog===dialog){const saved=review.restore;delete review.restore;restoreReviewOptions(saved);}
  const valid=()=>localReviewedPlan===review&&dialog.isConnected&&project()===review.workspace&&location.pathname.match(flowPath)?.[1]===flow;
  if(!review.run||review.run.dialog!==dialog)review.run={dialog,expired:!!review.awaitRetry};
  const run=review.run;
  const live=()=>valid()&&review.run===run;
  for(const {host,entry,target,match} of rows){
    host.dataset.nodeProbe='';entry.dataset.panelEvidence='';
    const job=run.jobs?.find(j=>j.block===match.block);
    const text=localProbeLabel(target.name,job,run);
    opsMount(host,'nodeprobe:'+review.id+':'+match.block,box=>{box.className=diagText;box.setAttribute('role','status');},true);
    const label=host.querySelector('[data-ops-kind=nodeprobe]');
    if(label&&label.textContent!==text)label.textContent=text;
  }
  const owner=rows[0].host;
  const phase=run.expired?'expired':run.error?'error':run.done?'done':'pending';
  opsMount(owner,'localreality:'+review.id+':'+phase,box=>{
    box.className='grid gap-2';
    if(run.error||run.expired||run.done&&(run.jobs.length!==review.targets.length||run.jobs.some(j=>!localPass(j)))){
      if(run.error)opsText(box,run.error);
      opsButton(opsActions(box),'Повторить проверку',()=>{if(live()){delete review.run;delete review.awaitRetry;opsSchedule();}});return;
    }
    if(!run.done)return;
    if(review.firewall==='changes_required'){
      opsText(box,'Сетевой экран требует подтверждения правил для этого плана.');
      const fresh=()=>opsGet('connection-units/'+encodeURIComponent(flow)+'/compile-plan');
      for(const row of review.pendingRules){
        const card=element('div','','grid gap-1');box.append(card);
        opsText(card,row.rules[0].source_name+' → '+row.name+' · TCP/'+row.port);
        void portFirewall(card,row,{revision:review.revision},fresh,()=>{if(!live())throw Error('План изменился.');});
      }
      opsButton(opsActions(box),'Пересобрать план',()=>previewCommand(dialog)?.click());
    }else if(review.allLocal&&!run.jobs.every(j=>j.changes))opsText(box,'Изменений для применения нет.');
  });
  if(!run.started&&!run.expired){
    run.started=true;
    void checkLocalPreview(review,run,live);
  }
}
function localPass(job){return job.state==='ready'||job.state==='planned_ready';}
function localProbeLabel(name,job,run){
  if(run.expired)return name+' · Результат проверки устарел.';
  if(!job&&run.done)return name+' · Агент не подтвердил привязку локальной цели к этой ноде.';
  if(!job||job.state==='pending')return name+(run.error?' · Нет результата проверки с ноды.':' · Проверяем локальную цель с ноды…');
  if(job.state==='ready')return name+' · Локальная цель ответила с ноды: TLS 1.3, HTTP/2.';
  if(job.state==='planned_ready')return name+' · Порт свободен, HTTPS сайта проверен с ноды. Локальный вход будет создан при применении.';
  return name+' · '+(localRealityMessages[job.state]||'Агент не подтвердил готовность цели.');
}
function checkedJobs(jobs,review,group){
  if(!Array.isArray(jobs)||(!jobs.length||jobs.length>review.targets.length)||jobs.some(j=>!j?.id)||
     new Set(jobs.map(j=>j.id)).size!==jobs.length||new Set(jobs.map(j=>j.block)).size!==jobs.length||
     jobs.some(j=>!review.targets.some(t=>t.block===j.block&&t.address===j.target?.address&&
       review.reasons.some(r=>r.blocks.includes(t.block)&&r.name===j.target.sni&&r.target===t.address)))||
     (group&&jobs.map(j=>j.id).join(',')!==group))throw Error('Панель не подтвердила соответствие нод и целей текущего плана.');
  return jobs;
}
async function checkLocalPreview(review,run,live){
  const prefix=encodeURIComponent(review.flow)+'/';
  try{
    const start=Date.now();
    const first=await localRealityRequest(prefix+'checks',{plan:review.id,revision:review.revision});
    if(!live())return;
    run.jobs=checkedJobs(first,review);
    const group=run.jobs.map(j=>j.id).join(',');
    opsSchedule();
    while(run.jobs.some(j=>j.state==='pending')){
      if(Date.now()-start>95000)throw Error('Истекло время ожидания ответа от ноды.');
      await pause(2500);if(!live())return;
      const result=await localRealityRequest(prefix+'statuses?job='+encodeURIComponent(group));
      if(!live())return;
      run.jobs=checkedJobs(result,review,group);opsSchedule();
    }
    run.done=true;
    if(review.allLocal&&run.jobs.length===review.targets.length&&run.jobs.every(localPass)&&review.firewall==='ready'&&run.jobs.every(j=>j.changes===true)){
      const prepared=run.jobs.filter(j=>j.state==='planned_ready').map(j=>j.name);
      await presentLocalReview(review,run.dialog,{prepared,id:group,name:run.jobs.map(j=>j.name).join(', ')},live);
    }
    if(!review.proof)setTimeout(()=>{if(live()){run.expired=true;opsSchedule();}},Math.max(0,90000-(Date.now()-start)));
  }catch(error){if(live())run.error=error.message;}
  finally{if(live())opsSchedule();}
}
