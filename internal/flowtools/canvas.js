// The Engine owns the canvas and its edge actions. Extend only the mounted menu.
const flowPath = /^\/new\/connection-units\/([\w-]+)\/?$/;
const project = () => sessionStorage.getItem('axo.workspace') || '';
const element = (tag, text, classes = '') => {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = classes;
  return el;
};
const errors = {
  source_not_enrolled: 'Для исходной ноды ещё не настроен замер.',
  source_unreachable: 'Не удалось связаться с исходной нодой.',
  target_not_enrolled: 'Адрес выхода изменился или ещё не разрешён на исходной ноде.',
  tcp_unreachable: 'TCP-соединение не установлено.',
  tls_unreachable: 'Истекло время ожидания TLS.',
  certificate: 'Сертификат не прошёл проверку.',
  tls: 'Не удалось согласовать TLS.'
};
async function api(path, body) {
  const options = {headers: {'X-Axottle-Project': project()}, cache: 'no-store'};
  if (body !== undefined) {
    options.method = 'POST';
    Object.assign(options.headers, {'Content-Type': 'application/json', 'X-Axottle-Action': 'flow-tools'});
    options.body = JSON.stringify(body);
  }
  const resp = await fetch(path, options);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw Error(errors[data.error] || ({
    401:'Войдите в панель заново.',403:'Недостаточно прав.',404:'Связь изменилась. Откройте её заново.',
    422:'Выберите две разные ноды этого соединения.',429:'Уже выполняются другие замеры.'
  })[resp.status] || 'Не удалось получить ответ панели.');
  return data;
}
function picker(box, label, rows) {
  if(rows.length===1){
    const value=element('div',label+' · '+rows[0][1],'text-[12px] text-[var(--axo-text-muted)]');
    value.value=rows[0][0];box.append(value);return value;
  }
  const wrap = element('label',label,'grid gap-1 text-[12px] text-[var(--axo-text-muted)]');
  const select = element('select','','rounded-lg px-2 py-1.5 text-[12px] text-[var(--axo-text)]');
  select.style.background = 'var(--axo-surface)';
  select.style.border = '1px solid var(--axo-border)';
  for (const [id,name] of rows) select.add(new Option(name,id));
  wrap.append(select);box.append(wrap);return select;
}
const ms = value => new Intl.NumberFormat('ru', {maximumFractionDigits:2}).format(value)+' мс';
async function openProbe(menu, button, flow, edge) {
  const existing = menu.querySelector('[data-flow-tools-form]');
  if (existing) {existing.remove();button.setAttribute('aria-expanded','false');return;}
  const box = element('div','','grid gap-2 px-2.5 py-2 text-[12px] text-[var(--axo-text)]');
  box.dataset.flowToolsForm = '';
  for (const event of ['pointerdown','click','keydown']) box.addEventListener(event,e=>{if(e.key!=='Escape')e.stopPropagation();});
  const status=element('div','Загрузка нод…','text-[12px] text-[var(--axo-text-muted)]');
  status.setAttribute('role','status');box.append(status);button.after(box);button.setAttribute('aria-expanded','true');
  const path='/api/v1/flow-tools/links/'+encodeURIComponent(flow)+'/'+encodeURIComponent(edge);
  try {
    const {sources,targets}=await api(path);
    if (!box.isConnected) return;
    if (!sources.length || !targets.length) {status.textContent='У этой связи нет двух нод с настроенным портом.';return;}
    status.remove();
    const pairs = list => list.map(n=>[n.id,n.name]);
    const source=picker(box,'Откуда',pairs(sources));
    const target=picker(box,'Куда',pairs(targets));
    const mode=picker(box,'Проверка',[['tcp','TCP · соединение'],['tls','TLS · рукопожатие']]);
    const run=element('button','Измерить',button.className);
    run.type='button';box.append(run,status);status.textContent='';
    run.onclick=async()=>{
      run.disabled=true;source.disabled=target.disabled=mode.disabled=true;status.textContent='Выполняется замер…';
      try {
        const {result,address}=await api(path,{source:source.value,target:target.value,mode:mode.value});
        const lines=[];
        if (typeof result.tcp_ms==='number') lines.push('TCP '+ms(result.tcp_ms));
        if (typeof result.tls_ms==='number') lines.push('TLS '+ms(result.tls_ms));
        if (result.error) lines.push(errors[result.error]||'Замер не выполнен.');
        status.textContent=lines.join(' · ');status.title=address;
      } catch(e) {status.textContent=e.message;} finally {run.disabled=source.disabled=target.disabled=mode.disabled=false;}
    };
  } catch(e) {status.textContent=e.message;}
}
let lastEdge;
function track(e){
  const g=e.target.closest?.('.react-flow__edge[data-id]');
  if(g) lastEdge={id:g.dataset.id,canvas:g.closest('.react-flow'),url:location.pathname};
}
document.addEventListener('pointerover',track,true);
document.addEventListener('focusin',track,true);
function addEdgeAction(menu){
  const flow=location.pathname.match(flowPath)?.[1];
  if(!flowLinksEnabled || !flow || !lastEdge || lastEdge.url!==location.pathname || !lastEdge.canvas?.contains(menu)) return;
  if(menu.querySelector('[data-flow-tools-action]'))return;
  const native=[...menu.children].filter(e=>e.tagName==='BUTTON');
  if(!native.length)return;
  const edge=lastEdge.id;
  const action=element('button','Проверить пинг',native[0].className);
  action.style.color='var(--axo-text)';action.type='button';action.dataset.flowToolsAction=edge;action.setAttribute('aria-expanded','false');
  action.onclick=e=>{e.stopPropagation();openProbe(menu,action,flow,edge);};native.at(-1).before(action);
}
function visit(root){
  if(!(root instanceof Element))return;
  if(root.matches('.axo-edge-menu'))addEdgeAction(root);
  root.querySelectorAll('.axo-edge-menu').forEach(addEdgeAction);
  if(location.pathname.startsWith('/new/settings')) queueUpdates();
}
const observer=new MutationObserver(records=>{for(const r of records)for(const n of r.addedNodes)visit(n)});


let updatesQueued;
function queueUpdates(){
  if(updatesQueued)return;
  updatesQueued=true;
  queueMicrotask(()=>{updatesQueued=false;mountUpdates();});
}
function mountUpdates(){
  const native=[...document.querySelectorAll('main button')].find(e=>/^(Проверить обновления|Check (for )?updates)$/i.test(e.textContent.trim()));
  if(!native)return;
  const header=native.parentElement?.parentElement;
  if(!header||header.parentElement.querySelector('[data-fork-update]'))return;
  const row=element('div','','flex items-center justify-between gap-4 mb-4');
  row.dataset.forkUpdate='';
  const desc=element('span','','text-[13px] text-[var(--axo-text-muted)]');
  desc.setAttribute('role','status');
  const btn=element('button','Обновить',native.className);btn.type='button';btn.hidden=true;
  row.append(desc,btn);header.after(row);
  const channel='/api/v1/flow-tools/update';
  async function refresh(){
    const s=await api(channel);
    if(!row.isConnected)return s;
    desc.textContent='looksmm/axottle · сборка '+s.installed+({
      available:' → '+s.latest,updating:' · обновляется',failed:' · обновление не удалось',offline:' · GitHub недоступен',rolled_back:' · выполнен откат'
    }[s.status]||'');
    btn.hidden=s.status!=='available';return s;
  }
  refresh().catch(()=>{row.hidden=true;});
  btn.onclick=async()=>{
    btn.disabled=true;
    try{
      const before=await refresh();await api(channel,{});
      desc.textContent='Устанавливается сборка '+before.latest+'…';
      for(let i=0;i<60&&row.isConnected;i++){
        await new Promise(resolve=>setTimeout(resolve,2000));
        let s;try{s=await refresh();}catch{continue;}
        if(String(s.installed)===String(before.latest)){location.reload();return;}
        if(['failed','rolled_back'].includes(s.status))return;
      }
    }catch(e){desc.textContent=e.message;}finally{btn.disabled=false;}
  };
}

observer.observe(document.body,{childList:true,subtree:true});visit(document.body);
