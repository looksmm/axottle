// Attach diagnostics to Engine controls. The Engine remains responsible for
// applying flows, installing sites and deciding whether a bind is safe.
const diagStyle = 'axo-focus-ring inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[12px] font-medium text-[var(--axo-text)] hover:bg-[var(--axo-surface-2)]';
const diagText = 'text-[12px] text-[var(--axo-text-muted)]';
const diagBox = 'grid min-w-0 gap-1 rounded-lg border border-[var(--axo-border)] bg-[var(--axo-surface)] p-2';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const activeChecks = new WeakMap();
function mountButton(parent, key, title, action, before, size='sm') {
  let button = [...parent.children].find(e => e.dataset.axoCheck === key);
  if (!button) {
    button = flowButton(title,'outline',size);button.setAttribute('aria-haspopup','dialog');
    button.type = 'button';button.dataset.axoCheck = key;
    if (before) before.before(button);else parent.append(button);
  }
  button.onclick = event => {
    event.stopPropagation();
    if (!activeChecks.has(button)) action(button);
  };
  return button;
}
function current(scope) {
  return scope.box.isConnected && scope.url === location.pathname && scope.project === project() && activeChecks.get(scope.button) === scope;
}
async function query(path, method, headers = {}, body, signal) {
  const r = await fetch(path,{method,headers:{'X-Axottle-Project':project(),...headers},cache:'no-store',body,signal});
  if (!r.ok) throw Error(({401:'войдите в панель заново',403:'недостаточно прав',404:'данные не найдены',429:'проверки заняты, повторите позже'})[r.status] || 'панель вернула HTTP '+r.status);
  return r.json();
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
  if(result.state==='verification_limited'){
    const checks=result.checks||[];
    const families=state=>[...new Set(checks.filter(c=>c.state===state&&c.address)
      .map(c=>c.address.includes(':')?'IPv6':'IPv4'))];
    const verified=families('verified'),unreachable=families('panel_no_route');
    if(verified.length && unreachable.length)return 'Сайт установлен. HTTPS по '+verified.join(' и ')+' проверен. У панели нет маршрута для проверки '+unreachable.join(' и ')+'.';
  }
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
    view.box.toggleAttribute('data-axo-site-published',['verified','verified_origin','verification_limited'].includes(result.state));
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
  box.removeAttribute('data-axo-site-published');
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
  if(flow && !isTransitPoolView()){
    const apply=[...document.querySelectorAll('main button')].find(b=>
      !b.closest('dialog,[role=dialog]')&&[b.textContent,b.getAttribute('aria-label'),b.title].some(label=>
        /^(Применить изменения|Apply changes)$/i.test(label?.trim())));
    if(apply && flowLinksEnabled){
      transitControls(apply,flow);
    }
  }
}
let diagFrame=0;
function scheduleDiagnostics(){
  const p=location.pathname;
  if(p!=='/new/selfsteal'&&!/^\/new\/nodes\/[\w-]+\/?$/.test(p)&&!flowPath.test(p))return;
  if(!diagFrame)diagFrame=requestAnimationFrame(()=>{diagFrame=0;diagnosticControls();});
}
new MutationObserver(scheduleDiagnostics).observe(document.body,{childList:true,subtree:true});
diagnosticControls();
