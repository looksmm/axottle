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
  const host=state.inventory&&state.names?assignedSite(state.names,state.inventory.nodes,state.inventory.sites):'';
  for(const [kind,input] of Object.entries(fields)){
    input.dataset.axoSiteField=kind;
    const dest=kind==='dest',suffix=dest?':443':'';
    input.placeholder=host?host+suffix:state.loadFailed?'Введите домен сайта ноды':dest?'Домен сайта ноды:443':'Домен сайта ноды';
    updateSiteHelp(input,host);
    if(input.readOnly||input.disabled||state.edited.has(kind))continue;
    const value=input.value.trim();
    if(value&&value!==factorySite+suffix&&value!==state.auto[kind]&&value!==host+suffix)continue;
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
    state.names=names;
  }
}
function observeRealityEditor(dialog){
  const protect=[...dialog.querySelectorAll('button')].find(b=>['Защита','Security','Protection'].includes(b.textContent.trim()));
  if(!protect)return;
  const workspace=project();
  if(!workspace)return;
  let state=realityEditors.get(dialog);
  if(!state||state.workspace!==workspace){
    state={workspace,names:null,auto:{},edited:new Set()};
    realityEditors.set(dialog,state);
    state.load=Promise.all([opsGet('nodes'),opsGet('decoy/deployments')]).then(([n,d])=>{
      if(!Array.isArray(n.nodes)||!Array.isArray(d.deployments))return;
      state.inventory={nodes:n.nodes.map(({id,name,domain})=>({id,name,domain})),
        sites:d.deployments.map(({node_id,domain,enabled})=>({node_id,domain,enabled}))};
    }).catch(()=>{state.loadFailed=true;}).finally(()=>{if(dialog.isConnected&&state.workspace===project())opsSchedule();});
    dialog.addEventListener('input',event=>{
      if(realityEditors.get(dialog)!==state)return;
      const field=event.target.dataset.axoSiteField;
      if(event.isTrusted&&field)state.edited.add(field);
    });
    // The operator may save directly from the server or transport tab. Give
    // the same native form a chance to initialize its defaults before saving.
    dialog.addEventListener('click',async event=>{
      if(realityEditors.get(dialog)!==state||state.forwarding)return;
      rememberSiteSelection(dialog,state);
      const save=event.target.closest('button');
      if(!save||!['Сохранить','Save'].includes(save.textContent.trim())||!state.names||save.disabled)return;
      if(!state.saving&&siteFields(dialog).dest&&state.inventory){setSiteFields(dialog,state);return;}
      event.stopImmediatePropagation();event.preventDefault();
      if(state.saving)return;
      state.saving=true;
      try{
        await state.load;
        if(!dialog.isConnected||project()!==workspace)return;
        if(!siteFields(dialog).dest){protect.click();await new Promise(requestAnimationFrame);}
        setSiteFields(dialog,state);
        await new Promise(requestAnimationFrame);
        if(dialog.isConnected&&project()===workspace&&save.isConnected&&!save.disabled){
          state.forwarding=true;save.click();
        }
      }finally{state.forwarding=false;state.saving=false;}
    },true);
  }
  rememberSiteSelection(dialog,state);
  if(siteFields(dialog).dest)setSiteFields(dialog,state);
}
function mountRealityDefaults(){
  for(const dialog of document.querySelectorAll('[role=dialog]')){
    if(dialog.querySelector('h2,h3')&&dialog.querySelector('button'))observeRealityEditor(dialog);
  }
}
