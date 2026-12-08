// Attach diagnostics to Engine controls. The Engine remains responsible for
// applying flows, installing sites and deciding whether a bind is safe.
const diagStyle = 'axo-focus-ring inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[12px] font-medium text-[var(--axo-text)] hover:bg-[var(--axo-surface-2)]';
const diagText = 'text-[12px] text-[var(--axo-text-muted)]';
const diagBox = 'grid min-w-0 gap-1 rounded-lg border border-[var(--axo-border)] bg-[var(--axo-surface)] p-2';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const activeChecks = new WeakMap();
function mountButton(parent, key, title, action, before) {
  let button = [...parent.children].find(e => e.dataset.axoCheck === key);
  if (!button) {
    button = element('button',title,diagStyle);
    button.type = 'button';button.dataset.axoCheck = key;
    if (before) before.before(button);else parent.append(button);
  }
  button.onclick = event => {
    event.stopPropagation();
    if (!activeChecks.has(button)) action(button);
  };
  return button;
}
function output(button, parent) {
  const box = element('div','',diagBox);
  parent.querySelector(':scope > [data-axo-report]')?.remove();
  box.dataset.axoReport = '';
  box.setAttribute('role','status');box.setAttribute('aria-live','polite');
  parent.append(box);
  const scope = {url:location.pathname,project:project(),box,button};
  activeChecks.set(button,scope);
  button.disabled = true;
  return scope;
}
function current(scope) {
  return scope.box.isConnected && scope.url === location.pathname && scope.project === project() && activeChecks.get(scope.button) === scope;
}
function done(scope) {
  if (activeChecks.get(scope.button) === scope) {
    activeChecks.delete(scope.button);scope.button.disabled = false;
  }
}
function line(scope,title) {
  const el = element('p',title+' · проверяем…',diagText);
  scope.box.append(el);
  return value => {if(current(scope))el.textContent = title+' · '+value;};
}
async function query(path, method, headers = {}, body) {
  const r = await fetch(path,{method,headers:{'X-Axottle-Project':project(),...headers},cache:'no-store',body});
  if (!r.ok) throw Error(({401:'войдите в панель заново',403:'недостаточно прав',404:'данные не найдены',429:'проверки заняты, повторите позже'})[r.status] || 'панель вернула HTTP '+r.status);
  return r.json();
}
async function probePort(node,port,scope) {
  const path = '/api/v1/node-diagnostics/nodes/'+encodeURIComponent(node)+'/listeners';
  let task = await query(path,'POST',{'Content-Type':'application/json'},JSON.stringify({port}));
  const id = task.id;
  for(let i=0;i<35;i++) {
    if (!current(scope)) return '';
    if (task.status==='succeeded') {
      const t=task.result?.targets?.find(t=>t.port===port && t.protocol==='tcp');
      if(!t?.supported || typeof t.free!=='boolean') return 'агент не определил состояние';
      if(t.free) return 'свободен';
      const owners=(t.owners||[]).map(o=>[o.process||'процесс',o.pid?'PID '+o.pid:'',o.container?'контейнер '+o.container:''].filter(Boolean).join(' '));
      const sockets=(t.sockets||[]).map(s=>{
        const addr=s.local_addr||'',last=addr.lastIndexOf(':');
        if(last>0 && addr.slice(0,last).includes(':') && !addr.startsWith('['))return '['+addr.slice(0,last)+']:'+addr.slice(last+1);
        return addr;
      }).filter(Boolean);
      return ['слушает '+(owners.join(', ')||'неизвестный процесс'),...new Set(sockets)].join(' · ');
    }
    if(!['queued','pending','leased','running','dispatched','assigned','in_progress','sent','processing','claimed'].includes(task.status)) return 'задача агента: '+(task.status||'неизвестно');
    await pause(1200);
    if(!current(scope))return '';
    task=await query(path+'/'+encodeURIComponent(id),'GET');
  }
  return 'агент не ответил вовремя';
}
const accessLabels={
  parent_accessible:'родительский каталог доступен',
  missing:'файл или каталог отсутствует', denied:'нет прав доступа',
  no_worker:'рабочий процесс Nginx на хосте не найден',
  unchecked:'не удалось проверить права процесса',
  not_enrolled:'пропущено · на ноде не подключена расширенная проверка прав',
  unexpected_layout:'путь отличается от структуры опубликованной версии'
};
const siteLabels={
  verified:'отдаёт опубликованный index.html · SHA-256 совпал',
  different_content:'отдаёт другую страницу · SHA-256 отличается',
  unverified_content:'сайт ответил, контрольная сумма не подтверждена',
  unavailable_target:'проверьте привязку домена и IP ноды',
  http_error:'сайт вернул ошибку или перенаправление',tls_error:'проверка TLS не пройдена',
  panel_no_route:'на сервере панели нет маршрута к этому адресу',
  connection_error:'не удалось подключиться',read_error:'соединение прервалось при чтении',
  page_too_large:'страница превышает лимит проверки'
};
const publicationLabels = {
  publishing:'Проверяем адреса, порт и конфигурацию Nginx…',
  verified:'HTTPS работает. Содержимое совпало с установленным шаблоном.',
  busy:'Проверки заняты. Повторите позже.',
  unavailable_target:'Проверьте привязку домена к ноде.',
  certificate_pending:'Дождитесь выпуска действительного сертификата для этого домена.',
  verification_limited:'Сайт подтверждён по одному адресу. Для второго семейства адресов у панели нет маршрута.',
  verification_pending:'Запустите штатную проверку файлов установленного шаблона.',
  dns_mismatch:'DNS и интерфейсы ноды расходятся.',
  dns_empty:'Резолвер панели не нашёл записей A или AAAA.',
  dns_unavailable:'Резолвер панели не ответил на запрос A или AAAA. Повторите проверку.',
  dns_too_many:'У домена больше восьми адресов. Проверьте, что выбран домен этой ноды.',
  inventory_empty:'В сетевом инвентаре ноды нет активных публичных адресов. Обновите данные на вкладке «Сеть».',
  inventory_unavailable:'Панель не смогла прочитать сетевой инвентарь ноды. Проверьте доступность агента.',
  flow_owns_node:'Нода назначена в Flow. Проверьте публичный вход в этом Flow и его привязку к локальному сайту.',
  flow_unknown:'Панель не смогла проверить привязку ноды к Flow.',
  listener_unknown:'Агент не подтвердил состояние TCP 443.',
  port_in_use:'Порт 443 занят. Откройте диагностику сайта, чтобы увидеть владельца и проверить маршрут до Nginx.',
  config_unrecognized:'У сайта нестандартная конфигурация Nginx. Проверьте её в редакторе.',
  config_invalid:'Nginx отклонил конфигурацию. Откройте задачу проверки в журнале агента.',
  deployment_changed:'Пока шла проверка, установка изменилась. Проверьте текущий шаблон.',
  apply_unconfirmed:'Агент не подтвердил применение. Проверьте журнал задачи и доступность HTTPS.',
  external_check_failed:'Проверка HTTPS с панели не прошла. Сверьте DNS, сетевой экран и сертификат.'
};
function siteDNSDetails(check){
  if(!check?.dns?.length)return '';
  const local=check.local||[];
  return check.dns.map(ip=>{
    const v6=ip.includes(':'), record=v6?'AAAA':'A';
    if(local.includes(ip))return record+' '+ip+' совпадает';
    if(check.state!=='dns_mismatch')return record+' '+ip;
    const candidates=local.filter(value=>value.includes(':')===v6);
    const reason=check.gateways?.includes(ip)?' совпадает со шлюзом':' отсутствует на ноде';
    let instruction='На ноде нет активного адреса этого семейства.';
    if(candidates.length===1)instruction='Адрес ноды для '+record+' — '+candidates[0]+'.';
    if(candidates.length>1)instruction='Адреса ноды для '+record+' — '+candidates.join(', ')+'.';
    return record+' '+ip+reason+'. '+instruction;
  }).join(' · ');
}
function publicSiteStatus(container,node,repair=false) {
  let panel=container.querySelector(':scope > [data-axo-public-site]');
  if(!repair && panel && panel.dataset.axoPublicSite===node)return;
  panel?.remove();
  panel=element('div','',diagBox);panel.dataset.axoPublicSite=node;
  const message=element('p','Проверяем публичный HTTPS…',diagText);
  message.setAttribute('role','status');
  panel.append(message);container.append(panel);
  const scope=project(), prefix='/api/v1/node-diagnostics/nodes/'+encodeURIComponent(node);
  const headers={'X-Axottle-Check':'site'};
  const visible=()=>panel.isConnected && project()===scope;
  async function show(result) {
    if(!visible())return;
    if(result.state==='publishing'){
      message.textContent=publicationLabels.publishing;
      for(let i=0;i<95 && result.state==='publishing';i++){
        await pause(2000);if(!visible())return;
        result=await query(prefix+'/site-publication','GET',headers);
      }
    }
    if(!visible())return;
    const checks=(result.checks||[]).map(c=>c.address+' · '+(c.http_status?'HTTP '+c.http_status+' · ':'')+(siteLabels[c.state]||c.state));
    message.textContent=[publicationLabels[result.state]||'Проверку можно повторить.',siteDNSDetails(result.addresses),...checks].filter(Boolean).join(' · ');
    actions(result.state);
  }
  function actions(state){
    const nativeCard=container.closest('[data-axo-report]')?.parentElement||container;
    const advice=[...nativeCard.querySelectorAll('p')].find(el=>el.textContent.startsWith('Внешний HTTPS-доступ ещё не подтверждён')||el.textContent.startsWith('Для внешнего HTTPS подключите эту ноду к Flow'));
    if(advice)advice.hidden=state==='verified'||state==='verification_limited'||state.startsWith('dns_')||state.startsWith('inventory_');
    panel.querySelector(':scope > button')?.remove();
    if(state==='verified')return;
    const b=mountButton(panel,'publish-site','Проверить и восстановить HTTPS',async()=>{
      b.disabled=true;
      try{await show(await query(prefix+'/site-publication','POST',headers));}
      catch(e){if(visible()){message.textContent=e.message;b.disabled=false;}}
    });
  }
  (async()=>{
    try{
      if(repair){await show(await query(prefix+'/site-publication','POST',headers));return;}
      const latest=await query(prefix+'/site-publication','GET',headers);
      if(!visible())return;
      if(latest.state==='publishing'||(latest.addresses && latest.addresses.state!=='matched')){await show(latest);return;}
      const r=await query(prefix+'/site-check','POST',headers);
      if(!visible())return;
      message.textContent='HTTPS с панели · '+[r.domain,r.http_status && ('HTTP '+r.http_status),siteLabels[r.state]||r.state].filter(Boolean).join(' · ');
      const dns=siteDNSDetails(latest.addresses);if(dns)message.textContent+=' · '+dns;
      if(latest.state!=='idle' && latest.state!=='verified' && r.state!=='verified')message.textContent+=' · '+(publicationLabels[latest.state]||'');
      if(r.state==='verified' && latest.checks?.length>1){
        const others=latest.checks.filter(c=>c.address!==r.address);
        if(others.length)message.textContent+=' · '+others.map(c=>c.address+' · '+(siteLabels[c.state]||c.state)).join(' · ');
      }
      actions(r.state);
    }catch(e){if(visible()){message.textContent=e.message;actions('error');}}
  })();
}
function localSitePort(container) {
  const match=container?.textContent.match(/127\.0\.0\.1:(\d{1,5})\b/);
  const port=Number(match?.[1]);
  return port>0 && port<=65535 ? port : undefined;
}
async function siteResults(scope,node,https,backendPort) {
  const prefix='/api/v1/node-diagnostics/nodes/'+encodeURIComponent(node);
  const jobs = [];
  function measure(label,fn) {
    const update=line(scope,label);
    jobs.push(fn().then(update).catch(e=>update(e.message)));
  }
  if(https) measure('HTTPS с панели',async()=>{
    const r=await query(prefix+'/site-check','POST',{'X-Axottle-Check':'site'});
    const message = [r.domain,r.address,r.http_status && ('HTTP '+r.http_status),r.protocol,siteLabels[r.state]||r.state].filter(Boolean).join(' · ');
    return message;
  });
  measure('Права Nginx',async()=>{
    const r=await query('/api/v1/flow-tools/site-access/'+encodeURIComponent(node),'POST',{'X-Axottle-Action':'flow-tools'});
    const message=r.state==='readable'?'доступны для чтения файлы: '+r.count:(accessLabels[r.state]||'нет результата');
    return [message,r.uid?'UID '+r.uid:'',r.path].filter(Boolean).join(' · ');
  });
  for(const port of new Set([80,443,backendPort].filter(Boolean)))measure('TCP '+port,()=>probePort(node,port,scope));
  await Promise.all(jobs);
}
function reportError(scope,error) {
  if(current(scope))scope.box.append(element('p',error.message,diagText));
}
async function checkRow(button,cell,domain) {
  const scope=output(button,cell);
  try{
    const {deployments}=await api('/api/v1/decoy/deployments');
    const matches=deployments.filter(d=>d.domain===domain);
    if(matches.length!==1)throw Error('Не удалось однозначно определить установку этого домена.');
    if(current(scope)){
      await siteResults(scope,matches[0].node_id,true,localSitePort(cell));
      if(current(scope))publicSiteStatus(scope.box,matches[0].node_id);
    }
  }catch(e){reportError(scope,e);}finally{done(scope);}
}
const existingRows=new WeakMap();
const visibleBindings=new IntersectionObserver(entries=>{
  for(const entry of entries){
    if(!entry.isIntersecting)continue;
    const native=entry.target;
    visibleBindings.unobserve(native);
    const item=existingRows.get(native);if(!item)continue;
    const {node,cell,workspace}=item;
    (async()=>{
      try{
        const {binding}=await api('/api/v1/nodes/'+encodeURIComponent(node)+'/selfsteal/existing');
        if(!native.isConnected||existingRows.get(native)!==item||project()!==workspace||binding?.service!=='nginx.service')return;
        const button=mountButton(native.parentElement,'existing-site','Восстановить HTTPS',()=>publicSiteStatus(cell,node,true),native);
        button.title='Проверить и восстановить HTTPS существующего сайта';
        button.disabled=native.disabled;
        native.hidden=true;
      }catch{ /* The native action remains available when the binding cannot be read. */ }
    })();
  }
});
function existingSiteAction(row,cell){
  const native=row.querySelector('button[title="Пересобрать"]');
  const link=row.querySelector('a[href^="/new/nodes/"]');
  const node=link?.pathname.match(/^\/new\/nodes\/([\w-]+)\/?$/)?.[1];
  if(!native||!node)return;
  const workspace=project(),prev=existingRows.get(native);
  if(prev?.node===node&&prev.workspace===workspace)return;
  native.hidden=false;
  native.parentElement.querySelector('[data-axo-check="existing-site"]')?.remove();
  existingRows.set(native,{node,cell,workspace});visibleBindings.observe(native);
}
function rows() {
  const result=[];
  for(const native of document.querySelectorAll('main button[title="Проверить"]')){
    const row=native.parentElement?.parentElement;
    const domain=row?.firstElementChild?.textContent.trim();
    const cell=row?.children[3];
    if(!cell || !domain?.includes('.'))continue;
    const button=mountButton(cell,'site','Диагностика',b=>checkRow(b,cell,domain));
    existingSiteAction(row,cell);
    result.push({row,domain,button});
  }
  return result;
}
function nodeSelector(dialog) {
  return [...dialog.querySelectorAll('button[aria-haspopup=listbox]')].find(e=>e.parentElement.previousElementSibling?.textContent.includes('ноду'));
}
async function selectedNode(dialog) {
  const name=nodeSelector(dialog)?.textContent.trim();
  if(!name||name==='Выберите ноду')throw Error('Выберите ноду.');
  const {nodes}=await api('/api/v1/nodes');
  const matches=nodes.filter(n=>n.name===name);
  if(matches.length!==1)throw Error('У выбранной ноды неоднозначное имя.');
  return matches[0];
}
function installPreflight(dialog) {
  const select=nodeSelector(dialog);
  if(!select)return;
  const host=select.parentElement.parentElement;
  const name=select.textContent.trim();
  let button=host.querySelector(':scope > [data-axo-check=install]');
  if(button?.dataset.forName!==name){
    host.querySelector(':scope > [data-axo-report]')?.remove();
    button?.remove();
  }
  if(name==='Выберите ноду')return;
  button=mountButton(host,'install','Проверить ноду перед установкой',async b=>{
    const scope=output(b,host);
    try{const n=await selectedNode(dialog);if(current(scope))await siteResults(scope,n.id,false);}
    catch(e){reportError(scope,e);}finally{done(scope);}
  });
  button.dataset.forName=name;
}
const followups=new Map();
async function followDeployment(node,domain,started,kind,old,workspace) {
  const key=workspace+'/'+node;const token={};followups.set(key,token);
  try{
    for(let i=0;i<45;i++){
      await pause(2000);
      if(project()!==workspace||location.pathname!='/new/selfsteal'||followups.get(key)!==token)return;
      const {deployment:d}=await api('/api/v1/nodes/'+encodeURIComponent(node)+'/selfsteal');
      if(!d?.id||d.node_id!==node)continue;
      const stamp=kind==='verify'?d.last_checked_at:d.last_deployed_at;
      if(!stamp || (old?stamp===old:Date.parse(stamp)<started-1000))continue;
      if(kind==='verify' && d.metadata?.last_task_kind!=='decoy.verify')continue;
      const row=rows().find(x=>x.domain===(d.domain||domain));
      if(row&&!row.button.disabled){row.button.click();return;}
    }
  } catch { /* The same read-only action stays available in the deployment row. */ }
  finally {if(followups.get(key)===token)followups.delete(key);}
}
document.addEventListener('click',async event=>{
  if(location.pathname!=='/new/selfsteal')return;
  const b=event.target.closest?.('button');
  if(!b||b.disabled||b.dataset.axoCheck)return;
  const dialog=b.closest('[role=dialog]');
  const row=rows().find(r=>r.row.contains(b));
  const verify=row && b.title==='Проверить';
  const reinstall=row && b.textContent.trim()==='Установить';
  const install=dialog && b.textContent.trim()==='Установить SelfSteal на эту ноду';
  if(!verify&&!install&&!reinstall)return;
  const started=Date.now(), workspace=project();
  try{
    let node;
    if(install){node=(await selectedNode(dialog)).id;}
    else {
      const {deployments}=await api('/api/v1/decoy/deployments');
      const match=deployments.filter(d=>d.domain===row.domain);
      if(match.length!==1)return;node=match[0].node_id;
    }
    const {deployment:d}=await api('/api/v1/nodes/'+encodeURIComponent(node)+'/selfsteal');
    const baseline=verify?d?.last_checked_at:d?.last_deployed_at;
    await followDeployment(node,row?.domain,started,verify?'verify':'install',
      Date.parse(baseline)<started-1000?baseline:null,workspace);
  }catch{ /* Engine handles and reports the native action. */ }
},true);
async function flowPorts(flow) {
  const [g,{nodes}] = await Promise.all([api('/api/v1/connection-units/'+encodeURIComponent(flow)+'/graph'),api('/api/v1/nodes')]);
  const names=new Map(nodes.map(n=>[n.id,n.name])),groups=new Map(),targets=new Map();
  function add(data,outer,allowed) {
    const port=data.advanced?.port || outer.advanced?.port;
    if(!Number.isInteger(port)||port<1||port>65535)return;
    const listen=data.advanced?.listen||outer.advanced?.listen||'';
    for(const node of data.assigned_node_ids||[]){
      if(!names.has(node)||(allowed&&!allowed.has(node)))continue;
      const k=node+'/'+port;
      if(!targets.has(k))targets.set(k,{node,port,name:names.get(node),binds:new Set()});
      if(listen)targets.get(k).binds.add(listen);
    }
  }
  for(const b of g.blocks||[]){
    const data=b.data||{};
    if(!data.node_group_id){add(data,data);continue;}
    const id=data.node_group_id;
    if(!groups.has(id))groups.set(id,await api('/api/v1/node-groups/'+encodeURIComponent(id)));
    const group=groups.get(id),allowed=new Set((group.members||[]).filter(m=>m.enabled).map(m=>m.node_id));
    for(const part of group.graph?.blocks||[])add(part.data||{},data,allowed);
  }
  return [...targets.values()];
}
async function showPorts(button,flow) {
  const modal=element('dialog','','rounded-xl border border-[var(--axo-border)] bg-[var(--axo-surface)] p-4 text-[var(--axo-text)]');
  modal.style.cssText='max-width:min(36rem,94vw);max-height:80vh;margin:auto';
  const heading=element('div','','flex items-center justify-between gap-4');
  const title=element('strong','Порты сохранённого маршрута');const close=element('button','Закрыть',diagStyle);
  heading.append(title,close);modal.append(heading);modal.setAttribute('aria-label',title.textContent);
  document.body.append(modal);modal.showModal();close.onclick=()=>modal.close();
  const scope=output(button,modal);modal.addEventListener('close',()=>{done(scope);modal.remove();},{once:true});
  try {
    const targets=await flowPorts(flow);
    if(!current(scope))return;
    if(!targets.length){scope.box.append(element('p','В сохранённом маршруте нет назначенных нод с явным портом.',diagText));return;}
    const queue=targets.map(t=>({t,update:line(scope,[t.name,'TCP '+t.port,...t.binds].join(' · '))}));
    async function next() {
      while(queue.length && current(scope)){
        const {t,update}=queue.shift();
        try{update(await probePort(t.node,t.port,scope));}catch(e){update(e.message);}
      }
    }
    await Promise.all([next(),next()]);
  } catch(e){reportError(scope,e);}
}
function diagnosticControls() {
  if(location.pathname==='/new/selfsteal'){
    rows();
    for(const dialog of document.querySelectorAll('[role=dialog]'))installPreflight(dialog);
  }
  const node=location.pathname.match(/^\/new\/nodes\/([\w-]+)\/?$/)?.[1];
  if(node){
    const hint=document.querySelector('main button[title="Скрыть подсказку SelfSteal"]')?.parentElement;
    if(hint)publicSiteStatus(hint,node);
    if(!hint && new URLSearchParams(location.search).get('tab')==='domains'){
      const header=document.evaluate("//main//*[text()='Существующий SelfSteal']",document,null,XPathResult.FIRST_ORDERED_NODE_TYPE,null).singleNodeValue;
      if(header?.parentElement)publicSiteStatus(header.parentElement,node);
    }
    const actions=hint?.querySelector('a[href="/new/connection-units"]')?.parentElement;
    if(actions)mountButton(actions,'node-site','Диагностика сайта',async b=>{
      const scope=output(b,hint);
      try{await siteResults(scope,node,true,localSitePort(hint));}catch(e){reportError(scope,e);}finally{done(scope);}
    });
  }
  const flow=location.pathname.match(flowPath)?.[1];
  if(flow){
    const apply=[...document.querySelectorAll('main button')].find(b=>b.textContent.trim()==='Применить изменения');
    if(apply){
      const button=mountButton(apply.parentElement,'ports','Проверить порты',b=>showPorts(b,flow),apply);
      transitNotice(button,flow);
    }
  }
}
let diagFrame=0;
function scheduleDiagnostics(){
  if(!location.pathname.startsWith('/new/'))return;
  if(!diagFrame)diagFrame=requestAnimationFrame(()=>{diagFrame=0;diagnosticControls();});
}
new MutationObserver(scheduleDiagnostics).observe(document.body,{childList:true,subtree:true,characterData:true});
diagnosticControls();
