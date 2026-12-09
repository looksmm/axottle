// The node list enriches every row with configuration and security reports.
// Its loading view can already link to the current project's node names.
let directoryRead;
function mountNodeDirectory() {
  const listPage=/^\/new\/nodes\/?$/.test(location.pathname);
  if(!directoryRead && !listPage)return;
  const main=document.querySelector('main'), loader=main?.firstElementChild;
  const workspace=project();
  if (directoryRead && (!directoryRead.loader.isConnected || directoryRead.workspace!==workspace ||
      !listPage)) {
    directoryRead.controller.abort();
    directoryRead.nav?.remove();
    directoryRead=null;
  }
  if (directoryRead || document.hidden || !workspace || !listPage ||
      !loader || main.children.length!==1 || loader.childElementCount) return;
  const label=loader.textContent.trim();
  if (!/^(Загрузка|Loading)(?:\.{3}|…)?$/i.test(label)) return;
  const controller=new AbortController(), run={loader,workspace,controller};
  directoryRead=run;
  const live=()=>directoryRead===run && loader.isConnected && loader.textContent.trim()===label &&
    workspace===project() && /^\/new\/nodes\/?$/.test(location.pathname);
  void (async()=>{
    try {
      // Give fast native loads a chance to finish without a second request.
      await new Promise(resolve=>setTimeout(resolve,300));
      if(!live())return;
      const response=await fetch('/api/v1/flow-tools/node-directory',{headers:{'X-Axottle-Project':workspace},
        cache:'no-store',signal:AbortSignal.any([controller.signal,AbortSignal.timeout(15000)])});
      if(!response.ok)return;
      const {rows}=await response.json();
      if(!live() || !Array.isArray(rows) || !rows.length || rows.length>1000)return;
      const english=/Loading/i.test(label);
      const nav=element('nav','','axo-node-directory');
      nav.setAttribute('aria-label',english?'Nodes':'Ноды');
      const heading=element('h1',english?'Nodes':'Ноды');
      const status=element('p',english?'Loading node details…':'Загружаем подробности о нодах…');
      status.setAttribute('role','status');nav.append(heading,status);
      const list=element('ul','','');const seen=new Set();
      for(const row of rows){
        if(!row || typeof row.name!=='string' || !row.name.trim() ||
           !/^[a-zA-Z0-9_-]{1,80}$/.test(row.node_id) || seen.has(row.node_id))continue;
        seen.add(row.node_id);
        const item=element('li','',''), link=element('a',row.name,'axo-focus-ring');
        link.href='/new/nodes/'+encodeURIComponent(row.node_id);
        item.append(link);list.append(item);
      }
      if(!list.childElementCount)return;
      nav.append(list);
      nav.addEventListener('click',event=>{
        const link=event.target.closest('a');
        if(!link||event.button!==0||event.ctrlKey||event.metaKey||event.altKey||event.shiftKey||
           event.defaultPrevented||typeof window.next?.router?.push!=='function')return;
        event.preventDefault();
        try { window.next.router.push(link.pathname); } catch { location.assign(link.href); }
        document.dispatchEvent(new Event('axottle-directory-open'));
      });
      run.nav=nav;loader.append(nav);
    }catch{ /* The full native list supplies the authoritative error or result. */ }
  })();
}
