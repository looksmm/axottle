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
  installing:'Устанавливаем сайт…',
  checking_files:'Проверяем файлы шаблона…',
  waiting_dns:'Ждём обновления DNS. Панель повторит проверку автоматически.',
  install_failed:'Агенту не удалось установить сайт. Причина указана в журнале задач ноды.',
  verification_failed:'Агент не подтвердил файлы установленного шаблона. Проверьте журнал задач ноды.',
  install_unconfirmed:'Панель не получила подтверждение установки. Проверьте журнал задач ноды.',
  status_unavailable:'Не удалось получить состояние установки от панели.',
  publishing:'Проверяем адреса, порт и конфигурацию Nginx…',
  verified:'HTTPS работает. Содержимое совпало с установленным шаблоном.',
  busy:'Проверки заняты. Повторите позже.',
  unavailable_target:'Проверьте привязку домена к ноде.',
  certificate_pending:'Дождитесь выпуска действительного сертификата для этого домена.',
  verification_limited:'Сайт подтверждён по одному адресу. Для второго семейства адресов у панели нет маршрута.',
  dns_mismatch:'DNS и интерфейсы ноды расходятся.',
  dns_empty:'Резолвер панели не нашёл записей A или AAAA.',
  dns_unavailable:'Резолвер панели не ответил на запрос A или AAAA. Повторите проверку.',
  dns_too_many:'У домена больше восьми адресов. Проверьте, что выбран домен этой ноды.',
  inventory_empty:'В сетевом инвентаре ноды нет активных публичных адресов. Обновите данные на вкладке «Сеть».',
  inventory_unavailable:'Панель не смогла прочитать сетевой инвентарь ноды. Проверьте доступность агента.',
  flow_owns_node:'Нода назначена в Flow. Проверьте публичный вход в этом Flow и его привязку к локальному сайту.',
  flow_unknown:'Панель не смогла проверить привязку ноды к Flow.',
  listener_unknown:'Агент не подтвердил состояние TCP 443.',
  port_in_use:'Порт 443 занят. Проверьте, какой сервис принимает HTTPS на этой ноде.',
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
const sitePendingStates=new Set(['installing','checking_files','waiting_dns','publishing']);
const siteCommands=new Map();
const siteViews=new WeakMap();

// Observe the native Install action, including installation from the template picker.
function nativeSiteInstall(input,init){
  if(init?.method?.toUpperCase()!=='POST' || !(location.pathname==='/new/selfsteal'||/^\/new\/nodes\/[\w-]+\/?$/.test(location.pathname)))return null;
  const url=new URL(input instanceof Request?input.url:input,location.href);
  if(url.origin!==location.origin||url.search)return null;
  const match=url.pathname.match(/^\/api\/v1\/nodes\/([\w-]+)\/selfsteal(\/deploy)?$/);
  const byDeployment=url.pathname.match(/^\/api\/v1\/decoy\/deployments\/([\w-]+)\/(install|deploy)$/);
  if(!match&&!byDeployment)return null;
  const body=JSON.parse(init.body||'{}');
  if(!body||Array.isArray(body)||typeof body!=='object')return null;
  const keys=Object.keys(body);
  if(match&&!match[2]){
    if(keys.length!==1||typeof body.template_id!=='string'||!/^[-\w]{1,128}$/.test(body.template_id))return null;
  }else if(keys.length)return null;
  return {node:match?.[1],path:url.pathname,template:body.template_id};
}

async function submitSiteInstall(action,input,init,send,workspace,notify){
  const headers=new Headers(init.headers??(input instanceof Request?input.headers:undefined));
  headers.set('X-Axottle-Project',workspace);
  const base='/api/v1/nodes/'+action.node+'/selfsteal';
  const read=async path=>{
    const response=await send(path,{headers,cache:'no-store',signal:init.signal});
    return response.ok ? response.json() : null;
  };
  let existing;
  if(action.node){
    try{
      const data=await read(base+'/existing');
      if(data?.binding?.service==='nginx.service'&&data.binding.valid){
        const {deployment:d}=await read(base)||{};
        const managed='/etc/nginx/conf.d/axottle-decoy-domain-'+(d?.domain||'').replaceAll('.','-')+'.conf';
        if(d?.enabled&&d.node_id===action.node&&d.metadata?.active_version&&d.template_id&&
          (!action.template||action.template===d.template_id)&&
          ['/etc/nginx/nginx.conf',managed].includes(data.binding.path))existing=d.template_id;
      }
    }catch{ /* Native Install remains authoritative when discovery is unavailable. */ }
  }
  let response;
  if(existing){
    headers.set('X-Axottle-Check','site');headers.set('X-Axottle-Installed-Template',existing);
    response=await send('/api/v1/node-diagnostics/nodes/'+action.node+'/site-publication',{
      method:'POST',headers,cache:'no-store',signal:init.signal
    });
  }else{
    response=await send(input,init);
  }
  const node=action.node||response.headers.get('X-Axottle-Site-Node');
  if(response.ok&&node)notify(node,workspace);
  return response;
}
function handleSiteInstall(action,input,init,send){
  const workspace=new Headers(init.headers??(input instanceof Request?input.headers:undefined)).get('X-Axottle-Project')||project();
  const key=workspace+'/'+action.path+'/'+(action.template||'');
  if(!siteCommands.has(key)){
    const command=submitSiteInstall(action,input,init,send,workspace,(node,workspace)=>{
      document.dispatchEvent(new CustomEvent('axottle-site-install',{detail:{node,workspace}}));
    }).finally(()=>siteCommands.delete(key));
    siteCommands.set(key,command);
  }
  return siteCommands.get(key).then(r=>r.clone());
}

function siteMessage(result){
  if(result.state==='idle')return '';
  if(result.state==='verified_origin')return 'HTTPS работает · '+result.checks[0].address+' · HTTP 200.';
  const label=publicationLabels[result.state]||'Панель не подтвердила состояние сайта.';
  const dns=result.addresses?.state!=='matched'?siteDNSDetails(result.addresses):'';
  const owners=(result.owners||[]).map(o=>[o.process||'процесс',o.pid?'(PID '+o.pid+')':''].filter(Boolean).join(' ')).join(', ');
  const failed=(result.checks||[]).filter(c=>c.state!=='verified' && result.state!=='verification_limited')
    .map(c=>[c.address,c.http_status?'HTTP '+c.http_status:'',siteLabels[c.state]||c.state].filter(Boolean).join(' · '));
  return [label,owners,dns,...failed].filter(Boolean).join(' ');
}
const visibleSites=new IntersectionObserver(entries=>{
  for(const entry of entries){
    if(!entry.isIntersecting)continue;
    visibleSites.unobserve(entry.target);
    const view=siteViews.get(entry.target);
    if(view)void refreshSite(view);
  }
});
function showSite(view,result){
  const pending=sitePendingStates.has(result.state);
  const text=siteMessage(result);
  view.line.hidden=!text;
  if(view.line.textContent!==text)view.line.textContent=text;
  if(view.install)view.install.inert=pending;
  // The upstream library describes the local stage even after HTTPS is verified.
  if(view.install){
    for(const element of view.box.children){
      if(element===view.line)continue;
      if(text&&!element.hidden){element.hidden=true;element.dataset.axoLocalStage='';}
      if(!text&&element.hasAttribute('data-axo-local-stage')){element.hidden=false;delete element.dataset.axoLocalStage;}
    }
  }else{
    const advice=[...view.box.children].find(el=>el.tagName==='P' && el.textContent.startsWith('Внешний HTTPS-доступ ещё не подтверждён'));
    if(advice)advice.hidden=!!text;
  }
}
async function refreshSite(view,accepted=false){
  const seq=++view.seq;
  const live=()=>view.box.isConnected && siteViews.get(view.box)===view && seq===view.seq && project()===view.workspace;
  if(!live())return;
  if(accepted)showSite(view,{state:'installing'});
  const path='/api/v1/node-diagnostics/nodes/'+encodeURIComponent(view.node);
  let failures=0;
  for(let i=0;i<350&&live();i++){
    try{
      let result=await query(path+'/site-publication','GET',{'X-Axottle-Check':'site','X-Axottle-View':'install'});
      if(!live())return;
      if(result.state==='idle'){
        // Legacy installations and Core restarts may have no cached receipt.
        if(accepted)result={state:'install_unconfirmed'};
        else{
          const check=await query(path+'/site-check','POST',{'X-Axottle-Check':'site'});
          if(!live())return;
          if(check.state==='verified')result={state:'verified_origin',checks:[check]};
        }
      }
      showSite(view,result);failures=0;
      if(!sitePendingStates.has(result.state))return;
    }catch{
      if(!live())return;
      if(++failures>=3){showSite(view,{state:'status_unavailable'});return;}
    }
    await pause(2000);
  }
  if(live())showSite(view,{state:'install_unconfirmed'});
}
function siteStatus(box,node,install){
  const workspace=project();
  let view=siteViews.get(box);
  if(view?.node===node&&view.workspace===workspace&&view.install===install&&view.line.parentElement===box)return;
  if(view){view.seq++;view.line.remove();if(view.install)view.install.inert=false;}
  const line=element('p','',diagText);line.hidden=true;line.dataset.axoSiteStatus='';
  line.setAttribute('role','status');box.append(line);
  view={box,node,workspace,install,line,seq:0};siteViews.set(box,view);
  visibleSites.observe(box);
}
const unresolvedRows=new WeakMap();
let deploymentList;
function resolveSiteRow(row,cell,install){
  const domain=row.firstElementChild?.textContent.trim(),workspace=project();
  if(!workspace||!domain||unresolvedRows.get(row)===workspace+'/'+domain)return;
  unresolvedRows.set(row,workspace+'/'+domain);
  if(deploymentList?.workspace!==workspace||Date.now()-deploymentList.time>3000){
    deploymentList={workspace,time:Date.now(),data:api('/api/v1/decoy/deployments')};
  }
  deploymentList.data.then(({deployments})=>{
    if(!row.isConnected||project()!==workspace||row.firstElementChild?.textContent.trim()!==domain||install.parentElement?.parentElement!==row)return;
    const matches=deployments.filter(d=>d.domain===domain);
    if(matches.length===1 && /^[\w-]+$/.test(matches[0].node_id||''))siteStatus(cell,matches[0].node_id,install);
    else unresolvedRows.delete(row);
  }).catch(()=>{unresolvedRows.delete(row);});
}
function siteRows(){
  for(const install of document.querySelectorAll('main button[title="Пересобрать"]')){
    const row=install.parentElement?.parentElement, cell=row?.children[3];
    const link=row?.querySelector('a[href^="/new/nodes/"]');
    const node=link?.pathname.match(/^\/new\/nodes\/([\w-]+)\/?$/)?.[1];
    if(!cell)continue;
    const verify=row.querySelector('button[title="Проверить"]');
    if(verify)verify.hidden=true;
    if(node)siteStatus(cell,node,install);else resolveSiteRow(row,cell,install);
  }
}
document.addEventListener('axottle-site-install',event=>{
  const {node,workspace}=event.detail;
  deploymentList=undefined;
  diagnosticControls();
  for(const line of document.querySelectorAll('[data-axo-site-status]')){
    const view=siteViews.get(line.parentElement);
    if(view?.node===node&&view.workspace===workspace)void refreshSite(view,true);
  }
});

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
   }catch(e){if(current(scope))scope.box.append(element('p',e.message,diagText));}
}
function diagnosticControls() {
  if(location.pathname==='/new/selfsteal')siteRows();
  const node=location.pathname.match(/^\/new\/nodes\/([\w-]+)\/?$/)?.[1];
  if(node){
    const hint=document.querySelector('main button[title="Скрыть подсказку SelfSteal"]')?.parentElement;
    if(hint)siteStatus(hint,node);
    else if(new URLSearchParams(location.search).get('tab')==='domains'){
      const header=document.evaluate("//main//*[text()='Существующий SelfSteal']",document,null,XPathResult.FIRST_ORDERED_NODE_TYPE,null).singleNodeValue;
      if(header?.parentElement)siteStatus(header.parentElement,node);
    }
  }
  const flow=location.pathname.match(flowPath)?.[1];
  if(flow){
    const apply=[...document.querySelectorAll('main button')].find(b=>b.textContent.trim()==='Применить изменения');
    if(apply){
      const button=mountButton(apply.parentElement,'ports','Проверить порты',b=>showPorts(b,flow),apply);
      if(flowLinksEnabled)transitControls(button,flow);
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
