// The native WARP status screen expects {ok,result,error}. Queue its read-only
// check once, then follow that exact task beyond the Engine's short sync wait.
function nativeWarpStatus(input,init){
  if(typeof init?.body!=='string'||init.method?.toUpperCase()!=='POST'||!location.pathname.startsWith('/new/nodes/'))return null;
  const url=new URL(input instanceof Request?input.url:input,location.href);
  const match=url.pathname.match(/^\/api\/v1\/nodes\/([\w-]+)\/agent\/tasks\/sync$/);
  if(!match||url.origin!==location.origin||url.search||location.pathname.replace(/\/$/,'')!=='/new/nodes/'+match[1])return null;
  const body=JSON.parse(init.body);
  if(body.kind!=='warp.status'||Object.keys(body).some(k=>!['kind','payload'].includes(k))||
    !body.payload||typeof body.payload!=='object'||Array.isArray(body.payload)||Object.keys(body.payload).length)return null;
  return {node:match[1],path:url.pathname.slice(0,-5)};
}
function warpReply(ok,result,error){
  return new Response(JSON.stringify({ok,result,error}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
}
function warpCause(message){
  const port=message.match(/local WARP proxy port (\d+) is unavailable/i);
  if(port)return 'Локальный порт '+port[1]+' занят. Проверьте владельца порта на этой ноде.';
  if(/existing WARP mode or proxy port differs|selected WARP interface or proxy port differs/i.test(message))
    return 'Режим или порт WARP отличается от настроек ноды. Сверьте выбранный прокси с действующей регистрацией.';
  if(/requested Psiphon service is not active/i.test(message))return 'Запрошен Psiphon. Запустите службу Psiphon или выберите установку только WARP.';
  if(/requested local Psiphon proxy did not pass HTTPS/i.test(message))return 'Проверка HTTPS через локальный прокси Psiphon завершилась ошибкой.';
  if(/initial WARP registration requires local CLI consent/i.test(message))return 'Первичная регистрация WARP требует принятия условий Cloudflare на этой ноде.';
  if(/installation is disabled for this node registration/i.test(message))return 'В локальной политике агента отключена установка WARP.';
  if(/could not authenticate the Cloudflare APT index|could not download the signed-index/i.test(message))
    return 'Проверьте доступ ноды к подписанному репозиторию Cloudflare для этой версии Linux.';
  if(/WARP (proxy )?did not pass (an )?HTTPS/i.test(message))return 'WARP не подтвердил HTTPS через выбранный выход.';
  if(/did not pass Cloudflare trace verification/i.test(message))
    return 'Не прошла HTTPS-проверка Cloudflare через интерфейс WARP.';
  if(/psiphon did not pass a live SOCKS request/i.test(message))return 'Psiphon не подтвердил HTTPS через локальный SOCKS-прокси.';
  if(/endpoint is occupied/i.test(message))return 'Локальный порт Psiphon уже занят.';
  if(/Failed to communicate with the WARP API|api\.cloudflareclient\.com/i.test(message))
    return 'Нода не смогла связаться с WARP API (api.cloudflareclient.com). На серверах в РФ этот адрес заблокирован РКН — на RU-мостах WARP не нужен, устанавливайте его только на зарубежных выходных нодах.';
  if(/warp-cli.*not found/i.test(message))return 'Агент не нашёл warp-cli для режима Cloudflare Proxy.';
  if(/could not (get|obtain) lock|unable to acquire.*lock/i.test(message))return 'Менеджер пакетов ноды занят.';
  if(/no space left on device/i.test(message))return 'На диске ноды закончилось место.';
  return '';
}
async function waitWarpStatus(send,init,where,wait=pause,now=Date.now){
  const created=await send(where.path,init);
  if(!created.ok)return created;
  let task=await created.json(),id=task?.id;
  const valid=()=>task?.id===id&&task.node_id===where.node&&task.kind==='warp.status';
  if(typeof id!=='string'||!/^tk_[\w-]{1,100}$/.test(id)||!valid())return warpReply(false,null,'Агент не подтвердил номер проверки WARP.');
  const until=now()+55000;
  while(now()<until){
    if(task.status==='succeeded'&&task.result&&typeof task.result.installed==='boolean')return warpReply(true,task.result,'');
    if(!['queued','pending','running','leased','dispatched','assigned','in_progress','sent','processing','claimed'].includes(task.status))
      return warpReply(false,task.result||null,warpCause(task.error_message||'')||'Проверка WARP завершилась без подтверждения. Задача '+id+'.');
    await wait(1600);
    const response=await send(where.path+'/'+encodeURIComponent(id),{method:'GET',headers:init.headers,credentials:init.credentials,signal:init.signal,cache:'no-store'});
    if([502,503,504].includes(response.status))continue;
    if(!response.ok)return response;
    task=await response.json();
    if(!valid())return warpReply(false,null,'Ответ агента относится к другой задаче.');
  }
  return warpReply(false,null,'Агент пока не завершил проверку WARP. Задача '+id+'.');
}
function warpInstallSummary(tasks,node){
  const own=tasks.filter(t=>t.node_id===node).sort((a,b)=>Date.parse(b.created_at)-Date.parse(a.created_at));
  const install=own.find(t=>t.kind==='warp.install');
  if(!install||install.status==='succeeded')return null;
  const done=Date.parse(install.finished_at||install.updated_at);
  const current=own.find(t=>t.kind==='warp.status'&&!t.payload?.inspect_only&&t.status==='succeeded'&&Date.parse(t.finished_at)>=done);
  const result=current?.result;
  if(result?.status==='connected'){
    const selected=install.payload||{},checked=current.payload||{};
    const backendMatches=!selected.backend||selected.backend==='auto'||selected.backend===result.backend;
    const endpointMatches=result.backend==='native_wireguard'
      ? (selected.interface||'warp')===(result.interface||checked.interface||'warp')
      : (selected.port||40000)===(checked.proxy_port||result.port||40000);
    const psiphonMatches=!selected.with_psiphon||(result.psiphon?.connected===true&&
      (selected.psiphon_port||1080)===(result.psiphon.port||checked.psiphon_port||1080)&&
      (selected.psiphon_host||'127.0.0.1')===(result.psiphon.host||checked.psiphon_host||'127.0.0.1'));
    if(backendMatches&&endpointMatches&&psiphonMatches)return null;
  }
  if(!['failed','timed_out','expired','cancelled','canceled'].includes(install.status))
    return {pending:true,text:'Агент выполняет установку WARP.'};
  const reason=warpCause(install.error_message||'')||'Агент сообщил об ошибке. Подробности есть в журнале задач ноды.';
  const parts=['Последняя установка · '+opsDate(install.finished_at||install.updated_at)+'.',reason];
  if(result?.installed===true&&result.backend==='native_wireguard'){
    parts.push('WireGuard установлен.');
    if(result.status==='connected')parts.push('HTTPS через WARP подтверждён.');
    else if(/latest handshake:/i.test(result.output||''))parts.push('Обмен ключами с Cloudflare состоялся.');
  }
  if(install.payload?.with_psiphon&&result?.psiphon?.installed===false)parts.push('Psiphon пока не установлен.');
  return {pending:false,text:parts.join(' '),trace:/did not pass Cloudflare trace verification/i.test(install.error_message||'')};
}
function mountWarpHistory(container,node){
  const title=[...container.querySelectorAll('div')].find(e=>!e.childElementCount&&e.textContent.trim()==='WARP');
  const card=title?.closest('div[class*="rounded-"]');
  if(!card||!card.textContent.includes('Cloudflare WARP'))return;
  opsMount(card,'warp:'+node,box=>{
    const live=opsScope(box);let generation=0,timer;
    box.hidden=true;box.setAttribute('role','status');
    async function read(){
      clearTimeout(timer);
      const seq=++generation;
      try{
        const data=await opsGet('nodes/'+encodeURIComponent(node)+'/agent/tasks?limit=80');
        if(!live()||seq!==generation)return;
        const summary=warpInstallSummary(data.tasks||[],node);
        box.replaceChildren();box.hidden=!summary;
        if(!summary)return;
        opsText(box,summary.text);
        if(summary.trace){
          opsText(box,'На управляемом интерфейсе в режиме Table=off проверьте пакет узла. Пакет looksmm 2026.12.8 исправляет строгую проверку обратного пути для этого интерфейса.');
          const tab=[...document.querySelectorAll('main [role=tab]')].find(t=>t.textContent.trim()==='Установка');
          if(tab)opsButton(opsActions(box),'Открыть установку агента',()=>tab.click());
        }
        if(summary.pending)timer=setTimeout(()=>{if(live())void read();},8000);
      }catch{if(live()&&seq===generation){box.replaceChildren();box.hidden=true;}}
    }
    box.addEventListener('axottle-warp-reviewed',()=>{if(live())void read();});
    card.addEventListener('click',e=>{
      if(live()&&!box.contains(e.target)&&e.target.closest('button')){
        clearTimeout(timer);timer=setTimeout(()=>{if(live())void read();},2500);
      }
    });
    void read();
  });
}
