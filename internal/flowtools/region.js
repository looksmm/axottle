function regionLabel(code) {
  if (!code) return '—';
  try { return new Intl.DisplayNames(['ru'], {type: 'region'}).of(code) || code; }
  catch { return code; }
}
function mountRegionCheck(container, node) {
  opsMount(container, 'region:'+node, box => {
    const live=opsScope(box), path='flow-tools/region/'+encodeURIComponent(node);
    box.classList.add('axo-region');
    const header=element('div','','xj-head'), title=element('div','','xj-title');
    title.append(element('h3','Регион выхода'),element('p','Как сервисы определяют страну по IP этой ноды.'));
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
          feedback.textContent='Проверено '+opsDate(job.finished_at)+'. Прочерк означает, что сервис не подтвердил результат.';
          const table=element('table'), head=table.createTHead().insertRow(), body=table.createTBody();
          table.setAttribute('aria-label','Регион по способу подключения');
          for (const name of ['Выход','Публичный IP','Google Поиск','YouTube','Cloudflare']) {
            const th=element('th',name);th.scope='col';head.append(th);
          }
          for (const row of job.rows) {
            const tr=body.insertRow(), name=element('th',({direct:'Напрямую',warp:'WARP',psiphon:'Psiphon'})[row.mode]);
            name.scope='row';tr.append(name);
            const cf=regionLabel(row.cloudflare)+(row.warp==='on'||row.warp==='plus'?' · WARP':'');
            for (const value of [row.ip||'—',row.google||'—',regionLabel(row.youtube),cf]) tr.insertCell().textContent=value;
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
