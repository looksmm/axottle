// The JSON document is the editor model. Visual edits touch only the selected
// rule or pool; extension fields, DNS and transport settings survive round trips.
function xjRoute(doc) { return doc.routing ??= {}; }
function xjDirect(doc) {
  const exits=doc.outbounds??=[];
  let tag=exits.find(o=>o.protocol==='freedom' && o.tag)?.tag;
  if(!tag){tag='direct';while(exits.some(o=>o.tag===tag))tag+='-local';exits.push({tag,protocol:'freedom'});}
  return tag;
}
function xjInsert(doc,rules) {
  const list=xjRoute(doc).rules??=[];
  // Insert before a catch-all. Keep existing specific blocks and their priority.
  const catchAll=list.findIndex(r=>['tcp,udp','udp,tcp'].includes(r.network)&&
    Object.keys(r).every(k=>['type','network','outboundTag','balancerTag','ruleTag'].includes(k)));
  list.splice(catchAll<0?list.length:catchAll,0,...rules);
}
function xjRussian(doc) {
  const tag=xjDirect(doc),rules=xjRoute(doc).rules??=[];
  for(const [key,items] of [['domain',['domain:ru','domain:su','domain:xn--p1ai']],['ip',['geoip:ru']]]){
    const missing=items.filter(v=>!rules.some(r=>r.outboundTag===tag&&Array.isArray(r[key])&&r[key].includes(v)&&Object.keys(r).every(k=>['type','outboundTag','ruleTag',key].includes(k))));
    if(missing.length)xjInsert(doc,[{type:'field',[key]:missing,outboundTag:tag}]);
  }
}
function xjTargets(doc) {
  const out=[['direct','DIRECT · с устройства']];
  const direct=(doc.outbounds||[]).find(o=>o.protocol==='freedom'&&o.tag)?.tag;
  if(!doc.remnawave?.injectHosts?.length||doc.remnawave.addVirtualHostAsOutbound)out.push(['out:proxy','Каскад точки · proxy']);
  for(const o of doc.outbounds||[])if(o.tag&&o.tag!==direct&&!out.some(x=>x[0]==='out:'+o.tag))out.push(['out:'+o.tag,o.tag]);
  for(const b of doc.routing?.balancers||[])if(b.tag)out.push(['pool:'+b.tag,'Пул · '+b.tag]);
  return out;
}
function xjPool(doc,name,selectors,hostIDs){
  const tag=name.trim();
  if(!tag||!selectors.length&&!hostIDs.length)throw Error('Введите название пула и выберите хотя бы один выход.');
  if((doc.routing?.balancers||[]).some(b=>b.tag===tag))throw Error('Пул с таким именем уже есть.');
  if(hostIDs.length){
    const rw=doc.remnawave??={},groups=rw.injectHosts??=[];
    if(!groups.length && rw.addVirtualHostAsOutbound===undefined)rw.addVirtualHostAsOutbound=true;
    let prefix='pool-'+tag+'-';
    const used=[...(doc.outbounds||[]).map(o=>o.tag),...groups.map(g=>g.tagPrefix)].filter(Boolean);
    // Xray selectors match by prefix. A unique namespace avoids pulling in another pool.
    if(used.some(s=>s.startsWith(prefix)||prefix.startsWith(s)))throw Error('Префикс выходов этого пула пересекается с существующим. Измените имя.');
    groups.push({selector:{type:'uuids',values:hostIDs},selectFrom:'NOT_HIDDEN',tagPrefix:prefix});
    selectors=[...selectors,prefix];
  }
  (xjRoute(doc).balancers??=[]).push({tag,selector:selectors,strategy:{type:'random'}});
}
function xjTransit(doc,group,own){
  if(!group?.points?.length)throw Error('У пула нет опубликованных входов.');
  const self=group.points.includes(own),others=group.points.filter(id=>id!==own);
  if(self&&doc.remnawave?.injectHosts?.length&&!doc.remnawave.addVirtualHostAsOutbound)throw Error('Этот шаблон исключает текущую точку из выходов. Для её использования включите remnawave.addVirtualHostAsOutbound в JSON.');
  if(!others.length)return {outboundTag:'proxy'};
  const tag='flow-'+group.id,prefix='pool-'+tag+'-';
  const old=doc.routing?.balancers?.find(b=>b.tag===tag);
  if(self&&[...(doc.remnawave?.injectHosts||[]).map(g=>g.tagPrefix||'proxy'),...(doc.outbounds||[]).map(o=>o.tag)].some(t=>t&&t!=='proxy'&&t.startsWith('proxy')) ||
      self&&doc.remnawave?.injectHosts?.some(g=>(g.tagPrefix||'proxy')==='proxy'))
    throw Error('Селектор proxy уже включает другие выходы. Укажите точные теги в JSON.');
  if(old){
    const injection=doc.remnawave?.injectHosts?.find(x=>x.tagPrefix===prefix&&x.selectFrom==='NOT_HIDDEN'&&x.selector?.type==='uuids');
    if(!injection||!old.selector?.includes(prefix))throw Error('Этот тег пула уже используется в JSON.');
    injection.selector.values=others;old.selector=self?['proxy',prefix]:[prefix];
  }else xjPool(doc,tag,self?['proxy']:[],others);
  return {balancerTag:tag};
}
const xjButton=(parent,label,handler,kind='')=>{
  const b=element('button',label,'axo-focus-ring xj-btn '+kind);b.type='button';b.addEventListener('click',handler);parent.append(b);return b;
};
const xjSelect=(parent,label,entries)=>{
  const el=element('select','','xj-input axo-focus-ring');el.setAttribute('aria-label',label);
  for(const [value,title] of entries)el.add(new Option(title,value));parent.append(el);return el;
};
function xjField(parent,title) { const wrap=element('label','','xj-field');wrap.append(element('span',title));parent.append(wrap);return wrap; }
async function xjApi(path,body) {
  const opt={headers:{'X-Axottle-Project':project()},cache:'no-store'};
  if(body){opt.method='PUT';opt.headers['Content-Type']='application/json';opt.headers['X-Axottle-Action']='flow-tools';opt.body=JSON.stringify(body);}
  const slash=String(path).indexOf('/');
  const url=slash<0?'/api/v1/connection-units/'+encodeURIComponent(path)+'/xray-json':'/api/v1/connection-units/'+encodeURIComponent(path.slice(0,slash))+'/xray-json/'+path.slice(slash+1);
  const r=await fetch(url,opt),d=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(d.error||({403:'Недостаточно прав для управления шаблонами.',401:'Войдите в панель заново.'})[r.status]||'Панель вернула HTTP '+r.status+'.');
  return d;
}
function mountPointJSON(flow) {
  const tabs=[...document.querySelectorAll('main [role=tab][aria-selected=true]')];
  const settings=tabs.find(t=>['Настройки','Settings'].includes(t.textContent.trim()));
  const nested=tabs.find(t=>t!==settings&&['Конфигурация','Configuration','Выдача подписки','Subscription delivery'].includes(t.textContent.trim()));
  if(!settings||!nested){document.querySelector('[data-ops-kind=xrayjson]')?.remove();return;}
  const tablist=nested.closest('[role=tablist]');
  if(!tablist)return;
  opsMount(tablist.parentElement,'xrayjson:'+flow,box=>{tablist.after(box);box.className='xj-card';void pointEditor(box,flow);});
}
async function pointEditor(box,flow){
  const live=opsScope(box),top=element('div','','xj-top'),heading=element('div','','xj-title'),title=element('h3','Xray JSON');
  const summary=element('p','Читаем шаблон точки…','xj-muted');
  heading.append(title,summary);top.append(heading);box.append(top);
  const controls=element('div','','xj-tools'),panel=element('div','','xj-panel'),feedback=element('p','','xj-feedback');
  feedback.setAttribute('role','status');top.append(controls);box.append(panel,feedback);
  let gen=0,point='',ed=null,doc=null,raw='',open=false,mode='rules',dirty=false,busy=false,hosts=null,groups=[],points=[],editing=-1,choicesRequest;
  const base=()=>flow+'/'+encodeURIComponent(point);
  const say=(s,bad=false)=>{feedback.textContent=s;feedback.dataset.error=String(bad);};
  const guarded=fn=>async()=>{if(busy)return;try{await fn();}catch(e){if(live())say(e.message,true);}};
  const okayToLeave=()=>!dirty||window.confirm('Сбросить несохранённые изменения Xray JSON?');
  const current=n=>live()&&gen===n;
  const name=id=>(id&&id===ed?.owned)?'Свой шаблон':ed?.templates?.find(t=>t.uuid===id)?.name;
  function setDirty(){dirty=true;say('Есть несохранённые изменения.');}
  function parseRaw(){
    if(mode!=='json')return;
    const value=JSON.parse(raw);
    if(!value||Array.isArray(value)||typeof value!=='object')throw Error('Ожидается объект JSON.');
    doc=value;
  }
  function draftChange(fn){
    try{const next=structuredClone(doc);fn(next);doc=next;raw=JSON.stringify(doc,null,2);setDirty();draw();}
    catch(e){say(e.message,true);}
  }
  async function load(id,source='',detailed=open){
    const n=++gen;busy=true;panel.inert=true;controls.inert=true;
    try{
      const data=await xjApi(flow+'/'+encodeURIComponent(id)+(source?'?template='+encodeURIComponent(source):(detailed?'':'?summary=1')));
      if(!current(n))return;
      if(id!==point){hosts=null;groups=[];choicesRequest=null;}
      point=id;ed=data;doc=data.document||null;raw=doc?JSON.stringify(doc,null,2):'';dirty=false;editing=-1;
      say(ed.issue||'');draw();
    }finally{if(current(n)){busy=false;panel.inert=false;controls.inert=false;}}
  }
  async function getChoices(){
    if(hosts)return;
    const id=point;
    if(!choicesRequest)choicesRequest=xjApi(base()+'?choices=hosts').then(d=>{
      if(live()&&point===id){hosts=d.hosts.filter(h=>h.id!==id);groups=d.groups||[];}
    }).finally(()=>{if(point===id)choicesRequest=null;});
    await choicesRequest;
  }
  async function save(intent){
    parseRaw();const n=gen;
    const body={mode:intent,revision:ed.revision,template:ed.source};if(intent==='edit')body.document=doc;
    busy=true;panel.inert=true;controls.inert=true;say('Сохраняем в Remnawave…');
    try{
      await xjApi(base(),body);if(!current(n))return;
      await load(point);
      if(live())say(intent==='release'?'Привязка снята. Точка наследует шаблон подписки.':'Сохранено. Remnawave подтвердил привязку к точке.');
    }finally{if(live()){busy=false;panel.inert=false;controls.inert=false;}}
  }
  function draw(){
    controls.replaceChildren();panel.replaceChildren();panel.hidden=!open;
    summary.textContent=(points.length===1?points[0].name+' · ':'')+(ed.actual?(name(ed.actual)||'Назначенный шаблон'):'По умолчанию')+(ed.pinned===ed.actual&&ed.pinned?' · закреплён':'');
    if(points.length>1){
      const ps=xjSelect(controls,'Точка',points.map(p=>[p.id,p.name]));ps.value=point;ps.onchange=guarded(async()=>{if(!okayToLeave()){ps.value=point;return;}try{await load(ps.value);}catch(e){ps.value=point;throw e;}});
    }
    const toggle=xjButton(controls,open?'Свернуть':'Настроить',guarded(async()=>{if(!open&&!doc)await load(point,'',true);if(live()){open=!open;draw();}}));toggle.setAttribute('aria-expanded',String(open));
    if(!open)return;
    const chooser=element('div','','xj-row');
    const select=xjSelect(xjField(chooser,'Шаблон точки'),'Шаблон точки',ed.templates.map(t=>[t.uuid,name(t.uuid)]));select.value=ed.source;
    select.onchange=guarded(async()=>{if(!okayToLeave()){select.value=ed.source;return;}try{await load(point,select.value);}catch(e){select.value=ed.source;throw e;}});
    xjButton(chooser,'Обновить',guarded(async()=>{if(okayToLeave())await load(point);}));
    if(ed.pinned&&ed.pinned!==ed.actual&&ed.pinned!=='inherit')chooser.append(element('p','Закреплён шаблон '+(name(ed.pinned)||'удалён из Remnawave')+'.','xj-muted'));
    panel.append(chooser);
    const tabs=element('div','','xj-tabs');panel.append(tabs);
    for(const [id,label] of [['rules','Правила'],['pools','Пулы'],['json','JSON']]){
      const b=xjButton(tabs,label,guarded(()=>{parseRaw();raw=JSON.stringify(doc,null,2);mode=id;draw();}),'xj-tab');
      b.setAttribute('aria-pressed',String(id===mode));
    }
    if(mode==='json'){
      const input=element('textarea','','xj-input xj-code axo-focus-ring');input.value=raw;input.spellcheck=false;input.setAttribute('aria-label','Полный Xray JSON');
      input.oninput=()=>{raw=input.value;setDirty();refreshSave();};panel.append(input);
    }else if(mode==='rules'){drawRules();}else{drawPools();}
    const foot=element('div','','xj-foot'),note=element('span','','xj-muted');panel.append(foot);foot.append(note);
    if(ed.pinned||ed.actual)xjButton(foot,'По умолчанию',guarded(async()=>{if(okayToLeave()&&window.confirm('Снять привязку у этой точки и включить шаблон подписки по умолчанию?'))await save('release');}));
    const commit=xjButton(foot,'',guarded(()=>save(dirty?'edit':'bind')),'xj-primary');
    function refreshSave(){commit.textContent=dirty?'Сохранить для точки':'Привязать шаблон';commit.disabled=!dirty && ed.pinned===ed.source && ed.actual===ed.source;
      note.textContent=dirty?'Изменения сохранятся в копии для этой точки.':'Шаблон применяется при обновлении подписки.';}
    refreshSave();
  }
  function drawRules(){
    const rules=doc.routing?.rules||[], list=element('div','','xj-list');panel.append(list);
    rules.forEach((rule,i)=>{
      const row=element('div','','xj-rule');
      const key=['domain','ip','protocol','network','port','inboundTag','ruleTag'].find(k=>rule[k]!=null);
      const full=key?[rule[key]].flat().join(', '):'Условие в JSON';
      const simple=['domain','ip'].includes(key)&&Array.isArray(rule[key])&&Object.keys(rule).every(k=>['type','ruleTag','outboundTag','balancerTag',key].includes(k));
      const text=simple?xjButton(row,full,()=>{editing=i;draw();},'xj-match xj-edit'):element('span',full,'xj-match');
      text.title=simple?'Редактировать правило · '+full:full;if(!simple)row.append(text);
      row.append(element('span',rule.balancerTag?'Пул · '+rule.balancerTag:(rule.outboundTag||'—'),'xj-target'));
      for(const [icon,label,to] of [['↑','Поднять правило',i-1],['↓','Опустить правило',i+1],['×','Удалить правило',-1]]){
        const b=xjButton(row,icon,()=>draftChange(d=>{editing=-1;const a=d.routing.rules;a.splice(i,1);if(icon!=='×')a.splice(to,0,rule);}), 'xj-icon');
        b.setAttribute('aria-label',label+' '+(i+1));b.title=label;b.disabled=icon!=='×'&&(to<0||to>=rules.length);
      }
      list.append(row);
    });
    if(!rules.length)list.append(element('p','Правил пока нет.','xj-muted'));
    const form=element('div','','xj-rule-form');panel.append(form);
    const kind=xjSelect(xjField(form,'Условие'),'Условие',[['domain','Домены'],['ip','IP / CIDR']]);
    const val=element('input','','xj-input axo-focus-ring');val.placeholder='domain:example.org';xjField(form,'Значения через запятую').append(val);
    kind.onchange=()=>val.placeholder=kind.value==='domain'?'domain:example.org':'192.0.2.0/24';
    const target=xjSelect(xjField(form,'Куда направлять'),'Куда направлять',xjTargets(doc));
    const attachGroups=()=>{if(target.isConnected)for(const g of groups)target.add(new Option('Транзитный пул · '+g.name,'transit:'+g.id));};
    if(hosts)attachGroups();else void getChoices().then(attachGroups).catch(()=>{if(target.isConnected)say('Не удалось загрузить список транзитных пулов. Нажмите «Обновить».',true);});
    const old=rules[editing];
    if(old){kind.value=old.ip?'ip':'domain';val.value=old[kind.value].join(', ');
      const freedom=(doc.outbounds||[]).find(o=>o.protocol==='freedom'&&o.tag)?.tag;
      const key=old.balancerTag?'pool:'+old.balancerTag:old.outboundTag===freedom?'direct':'out:'+old.outboundTag;
      if(![...target.options].some(o=>o.value===key))target.add(new Option(old.outboundTag||old.balancerTag,key));target.value=key;}
    xjButton(form,old?'Изменить':'Добавить',()=>draftChange(d=>{const v=val.value.split(/[,\n]+/).map(x=>x.trim()).filter(Boolean);if(!v.length)throw Error('Введите домен или IP.');
      const t=target.value;const field=t.startsWith('pool:')?'balancerTag':'outboundTag';const tag=t==='direct'?xjDirect(d):t.slice(t.indexOf(':')+1);
      const rule={type:'field',[kind.value]:v,...(t.startsWith('transit:')?xjTransit(d,groups.find(g=>g.id===tag),point):{[field]:tag})};
      if(old){if(old.ruleTag)rule.ruleTag=old.ruleTag;d.routing.rules[editing]=rule;editing=-1;}else xjInsert(d,[rule]);}));
    if(old)xjButton(form,'Отмена',()=>{editing=-1;draw();},'xj-link');
    xjButton(panel,'Российские домены и IP → DIRECT',()=>draftChange(xjRussian),'xj-link');
  }
  function drawPools(){
    const pools=doc.routing?.balancers||[];
    const list=element('div','','xj-list');panel.append(list);
    for(const b of pools){const row=element('div','','xj-rule');row.append(element('strong',b.tag),element('span',(b.selector||[]).join(', '),'xj-match'),element('span',b.strategy?.type||'random','xj-target'));list.append(row);}
    panel.append(element('p','Пул клиента выбирает выход из шаблона или доступную точку подписки. Серверный каскад настраивается на холсте.','xj-muted'));
    const form=element('div','','xj-pool-form');panel.append(form);
    const input=element('input','','xj-input axo-focus-ring');input.placeholder='video';xjField(form,'Название пула').append(input);
    const choices=element('div','','xj-choices'),hostBox=element('div','','xj-choices');form.append(choices,hostBox);
    const pick=(parent,text,id)=>{const label=element('label','','xj-option'),check=document.createElement('input');check.type='checkbox';check.value=id;label.append(check,document.createTextNode(text));parent.append(label);};
    const selectors=new Set((doc.outbounds||[]).filter(o=>o.tag && !['freedom','blackhole','loopback'].includes(o.protocol)).map(o=>o.tag));
    if(xjTargets(doc).some(t=>t[0]==='out:proxy'))selectors.add('proxy');
    for(const g of doc.remnawave?.injectHosts||[])if(g.tagPrefix)selectors.add(g.tagPrefix);
    for(const tag of selectors)pick(choices,'Выход · '+tag,tag);
    const showHosts=()=>{hostBox.replaceChildren();if(!hosts.length){hostBox.append(element('span','Других открытых точек нет.','xj-muted'));return;}
      const search=element('input','','xj-input axo-focus-ring');search.type='search';search.placeholder='Найти точку';search.setAttribute('aria-label','Найти точку подписки');hostBox.append(search);
      for(const h of hosts)pick(hostBox,h.name,h.id);
      search.oninput=()=>{const q=search.value.trim().toLowerCase();for(const el of hostBox.querySelectorAll('label'))el.hidden=!el.textContent.toLowerCase().includes(q);};};
    if(hosts)showHosts();else xjButton(hostBox,'Выбрать точки подписки',guarded(async()=>{const n=gen;await getChoices();if(current(n)&&hostBox.isConnected)showHosts();}));
    const selected=box=>[...box.querySelectorAll('input:checked')].map(i=>i.value);
    xjButton(form,'Добавить пул',()=>draftChange(d=>xjPool(d,input.value,selected(choices),selected(hostBox))));
  }
  async function start(){
    try{
      const d=await xjApi(flow);if(!live())return;
      if(!Array.isArray(d?.points)||d.points.some(p=>!p||typeof p.id!=='string'||!p.id))throw Error('Панель вернула некорректный список точек.');
      points=d.points;controls.replaceChildren();panel.replaceChildren();say('');
      if(!points.length){summary.textContent='После публикации Flow здесь появятся его точки подписки.';return;}
      await load(points[0].id);
    }catch(e){if(live()){summary.textContent=e.message;controls.replaceChildren();xjButton(controls,'Обновить',start);}}
  }
  await start();
}
