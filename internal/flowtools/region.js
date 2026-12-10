let googleRegionNames;
function regionLabel(code) {
  if (!code || code==='XX' || code==='ZZ') return '';
  try { return new Intl.DisplayNames(['ru'], {type:'region',fallback:'none'}).of(code)||''; }
  catch { return ''; }
}
function googleRegionCode(name) {
  if(!name)return '';
  const key=s=>s.normalize('NFKD').replace(/\p{M}/gu,'').toLowerCase().replace(/&/g,'and').replace(/[^a-z0-9]/g,'');
  if(!googleRegionNames){
    const labels=new Map(Object.entries({russianfederation:'RU',unitedstatesofamerica:'US',thenetherlands:'NL',czechrepublic:'CZ',turkey:'TR',turkiye:'TR'}));
    for(const style of ['long','short']){
      const format=new Intl.DisplayNames(['en'],{type:'region',style,fallback:'none'});
      for(let a=65;a<=90;a++)for(let b=65;b<=90;b++){
        const code=String.fromCharCode(a,b);
        if(code==='ZZ'||code==='XX'||code==='SU')continue;
        const label=format.of(code);
        if(label&&!labels.has(key(label)))labels.set(key(label),code);
      }
    }
    googleRegionNames=labels;
  }
  return googleRegionNames.get(key(name))||'';
}
function regionIssue(issue){
  const messages={timeout:'Тайм-аут',dns:'Ошибка DNS',tls:'Ошибка TLS',connection:'Ошибка соединения',too_large:'Слишком большой ответ',consent:'Запрос согласия',challenge:'Проверка браузера',redirect:'Перенаправление',unrecognized:'Страна не указана',warp_unconfirmed:'WARP не подтверждён'};
  if(/^http_[45]\d{2}$/.test(issue))return 'HTTP '+issue.slice(5);
  return messages[issue]||'Нет данных';
}
function regionCells(row){
  const google=regionLabel(googleRegionCode(row.google)),yt=regionLabel(row.youtube),cf=regionLabel(row.cloudflare);
  return [row.ip||'—',google||regionIssue(row.google_issue||(row.google?'unrecognized':'')),
    yt||regionIssue(row.youtube_issue), (cf||regionIssue(row.trace_issue))+(row.warp==='on'||row.warp==='plus'?' · WARP':'')];
}
function mountRegionCheck(container, node) {
  opsMount(container, 'region:'+node, box => {
    const live=opsScope(box), path='flow-tools/region/'+encodeURIComponent(node);
    box.classList.add('axo-region');
    const header=element('div','','xj-head'), title=element('div','','xj-title');
    title.append(element('h3','Регион выхода'),element('p','Каждый сервис отвечает на отдельный запрос. Публичный IP сообщает Cloudflare.'));
    const check=element('button','Проверить регион','xj-btn');
    check.type='button';header.append(title,check);
    const feedback=element('p','','xj-muted');
    feedback.setAttribute('role','status');
    const result=element('div','','axo-region-results');
    box.append(header,feedback,result);
    let timer, sequence=0;
    async function read(start=false) {
      clearTimeout(timer);
      const seq=++sequence;
      check.disabled=true;
      try {
        const job=start ? await opsWrite(path,'POST',{}) : await opsGet(path);
        if (!live() || seq!==sequence) return;
        result.replaceChildren();
        check.disabled=job.state==='pending'||job.state==='no_agent';
        if (job.state==='pending') {
          feedback.textContent='Ожидаем замер с ноды…';
          timer=setTimeout(()=>{if(live())void read();},3500);
        } else if (job.state==='no_agent') {
          feedback.textContent='Для проверки подключите агент во вкладке «Установка».';
        } else if (job.state==='timeout') {
          feedback.textContent='Нода не вернула результат. Проверьте связь с агентом и установку полного пакета диагностики во вкладке «Установка».';
        } else if (job.state==='done' && Array.isArray(job.rows)) {
          feedback.textContent='Проверено '+opsDate(job.finished_at)+'.';
          const table=element('table'), head=table.createTHead().insertRow(), body=table.createTBody();
          table.setAttribute('aria-label','Регион по способу подключения');
          for (const name of ['Выход','IP у Cloudflare','Google Поиск','Регион YouTube','Cloudflare']) {
            const th=element('th',name);th.scope='col';
            const hints={'Google Поиск':'Страна в нижней части страницы Google без входа в аккаунт.','Регион YouTube':'Регион, который YouTube указал для этой страницы.','Cloudflare':'Страна из поля loc в ответе Cloudflare Trace.'};
            if(hints[name])th.title=hints[name];
            head.append(th);
          }
          for (const row of job.rows) {
            const tr=body.insertRow(), name=element('th',({direct:'Напрямую',warp:'WARP',psiphon:'Psiphon'})[row.mode]);
            name.scope='row';tr.append(name);
            for(const value of regionCells(row))tr.insertCell().textContent=value;
          }
          result.append(table);
        } else feedback.textContent='';
      } catch(e) {
        if(live() && seq===sequence){check.disabled=false;feedback.textContent=e.message;}
      }
    }
    check.onclick=()=>void read(true);
    void read();
  });
}
