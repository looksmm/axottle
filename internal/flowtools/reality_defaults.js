// The Engine's Flow and pool editors share these controlled inputs. Keep the
// default in the native draft so preview, Save and subsequent edits agree.
const realityEditors=new WeakMap();
const factorySite='www.microsoft.com';
function realityDomain(raw){
  const host=typeof raw==='string'?raw.trim().toLowerCase().replace(/\.$/,''):'';
  return host.length<=253&&/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(host)?host:'';
}
function assignedSite(names,nodes,sites){
  const domains=new Set();
  for(const name of names){
    const matches=nodes.filter(n=>n.name===name);
    if(matches.length!==1)return '';
    const node=matches[0],primary=realityDomain(node.domain);
    const deployed=new Set(sites.filter(d=>d.node_id===node.id&&d.enabled===true).map(d=>realityDomain(d.domain)).filter(Boolean));
    const host=deployed.size===1?[...deployed][0]:!deployed.size||deployed.has(primary)?primary:'';
    if(!host)return '';
    domains.add(host);
  }
  return domains.size===1?[...domains][0]:'';
}
function siteFields(dialog){
  return {
    dest:dialog.querySelector('input[data-axo-site-field=dest],input[placeholder="www.microsoft.com:443"]'),
    sni:dialog.querySelector('input[data-axo-site-field=sni],input[placeholder="www.microsoft.com, login.microsoft.com"]')
  };
}
const siteHelpText=new WeakMap();
function updateSiteHelp(input,host){
  const help=input.parentElement;
  if(!help)return;
  const walker=document.createTreeWalker(help,NodeFilter.SHOW_TEXT);
  for(let node=walker.nextNode();node;node=walker.nextNode()){
    const original=siteHelpText.get(node)??node.data;
    if(!original.includes(factorySite))continue;
    siteHelpText.set(node,original);
    const text=original.replaceAll('www.microsoft.com, login.microsoft.com',host||'домен сайта ноды')
      .replaceAll(factorySite,host||'домен сайта ноды');
    if(node.data!==text)node.data=text;
  }
}
function setSiteFields(dialog,state){
  const fields=siteFields(dialog);
  if(!fields.dest||!fields.sni)return;
  // Keep the draft intact while the selected node is being resolved.
  if(!state.inventory&&!state.loadFailed)return;
  const host=state.inventory&&state.names?assignedSite(state.names,state.inventory.nodes,state.inventory.sites):'';
  const previousHost=state.inventory&&state.initialNames?.length?assignedSite(state.initialNames,state.inventory.nodes,state.inventory.sites):'';
  for(const [kind,input] of Object.entries(fields)){
    input.dataset.axoSiteField=kind;
    const dest=kind==='dest',suffix=dest?':443':'';
    input.placeholder=host?host+suffix:state.loadFailed?'Введите домен сайта ноды':dest?'Домен сайта ноды:443':'Домен сайта ноды';
    updateSiteHelp(input,host);
    if(input.readOnly||input.disabled||state.edited.has(kind))continue;
    const value=input.value.trim();
    const priorDefault=previousHost&&value===previousHost+suffix;
    if(value&&value!==factorySite+suffix&&value!==state.auto[kind]&&!priorDefault&&value!==host+suffix)continue;
    const next=host?host+suffix:'';
    state.auto[kind]=next;
    if(input.value===next)continue;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,next);
    input.dispatchEvent(new Event('input',{bubbles:true}));
  }
}
function rememberSiteSelection(dialog,state){
  const cards=[...dialog.querySelectorAll('button.text-left')].filter(b=>b.querySelector('div.truncate')&&b.classList.contains('border'));
  if(cards.length){
    const names=cards.filter(b=>b.classList.contains('border-accent/40')).map(b=>b.querySelector('div.truncate').textContent.trim());
    state.initialNames??=names;
    state.names=names;
  }
}
// The native tab label has its own span. Validation counters are separate
// children and must not become part of the name of the tab.
function siteActionName(button){
  return (button?.querySelector(':scope > span:first-child')?.textContent||button?.textContent||'').trim();
}
function siteSecurityTab(dialog){
  return [...dialog.querySelectorAll('button')].find(b=>['Защита','Security','Protection'].includes(siteActionName(b)));
}
function siteDraftAction(button){
  return ['Готово','Done','Finish','Сохранить','Save','Что будет применено','Preview',
    'Проверка конфигурации','Validation'].includes(siteActionName(button));
}
function observeRealityEditor(dialog){
  if(!siteSecurityTab(dialog))return;
  const workspace=project();
  if(!workspace)return;
  let state=realityEditors.get(dialog);
  if(!state||state.workspace!==workspace){
    state={workspace,names:null,auto:{},edited:new Set()};
    realityEditors.set(dialog,state);
    state.load=Promise.all([opsGet('nodes'),opsGet('decoy/deployments').catch(()=>({deployments:[]}))]).then(([n,d])=>{
      if(!Array.isArray(n.nodes))throw Error('Missing node inventory');
      state.inventory={nodes:n.nodes,sites:Array.isArray(d.deployments)?d.deployments:[]};
    }).catch(()=>{state.loadFailed=true;}).finally(()=>{if(dialog.isConnected&&state.workspace===project())opsSchedule();});
    dialog.addEventListener('input',event=>{
      if(realityEditors.get(dialog)!==state)return;
      const field=event.target.dataset.axoSiteField;
      if(event.isTrusted&&field)state.edited.add(field);
    });
    // Both Finish (new block) and Save (existing block) snapshot the React
    // draft immediately. The preview and validation tabs use the same draft.
    dialog.addEventListener('click',async event=>{
      if(realityEditors.get(dialog)!==state||state.forwarding)return;
      rememberSiteSelection(dialog,state);
      const action=event.target.closest('button');
      if(!action||!siteDraftAction(action)||action.disabled||!state.names?.length)return;
      const security=siteSecurityTab(dialog);
      if(!security)return; // A pool reference has no per-server security tab.
      event.stopImmediatePropagation();event.preventDefault();
      if(state.saving)return;
      state.saving=true;
      const selected=JSON.stringify(state.names);
      const live=()=>dialog.isConnected&&realityEditors.get(dialog)===state&&project()===workspace;
      try{
        await state.load;
        if(!live()||!action.isConnected)return;
        rememberSiteSelection(dialog,state);
        if(JSON.stringify(state.names)!==selected)return;
        if(!siteFields(dialog).dest){
          security.click();
          await new Promise(requestAnimationFrame);
        }
        if(!live())return;
        setSiteFields(dialog,state);
        // Let React commit both inputs before invoking the native action.
        await new Promise(requestAnimationFrame);
        if(!live()||!action.isConnected||action.disabled)return;
        if(['Готово','Done','Finish','Сохранить','Save'].includes(siteActionName(action))){
          const missing=Object.values(siteFields(dialog)).find(input=>input&&!input.readOnly&&!input.disabled&&!input.value.trim());
          if(missing){missing.focus();return;}
        }
        state.forwarding=true;action.click();
      }finally{state.forwarding=false;state.saving=false;}
    },true);
  }
  rememberSiteSelection(dialog,state);
  if(siteFields(dialog).dest)setSiteFields(dialog,state);
}
function mountRealityDefaults(){
  if(!document.querySelector('[role=dialog]'))return;
  for(const dialog of document.querySelectorAll('[role=dialog]')){
    if(dialog.querySelector('h2,h3')&&dialog.querySelector('button'))observeRealityEditor(dialog);
  }
}
