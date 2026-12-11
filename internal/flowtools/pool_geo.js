// Transit Pool «Гео» tab — backed natively by GET /api/v1/node-groups/{id}/geo
// and POST /api/v1/node-groups/{id}/geo/check, using Axottle's native tab/card tokens.

const geminiBlockedCountries = new Set(['RU', 'BY', 'CN', 'HK', 'MO', 'IR', 'KP', 'SY', 'CU', 'SD', 'AF']);

function geminiStatusForRow(row) {
  if (row?.gemini && row.gemini.label) return row.gemini;
  const gCode = googleRegionCode(row.google);
  const ytCode = (row.youtube || '').toUpperCase();
  const cfCode = (row.cloudflare || '').toUpperCase();
  if (row.mode === 'warp' && row.warp !== 'on' && row.warp !== 'plus') {
    return {state: 'muted', label: 'WARP не активен'};
  }
  if (!row.ip && !gCode && !ytCode && !cfCode) {
    if (row.mode === 'psiphon') return {state: 'muted', label: 'Psiphon не активен'};
    return {state: 'muted', label: 'Нет данных'};
  }
  if (gCode) {
    if (geminiBlockedCountries.has(gCode)) return {state: 'crit', label: 'Заблокирован (' + gCode + ')'};
    return {state: 'ok', label: 'Доступен (' + gCode + ')'};
  }
  if (ytCode) {
    if (geminiBlockedCountries.has(ytCode)) return {state: 'crit', label: 'Вероятно блок (' + ytCode + ')'};
    return {state: 'warn', label: 'По YouTube (' + ytCode + ')'};
  }
  if (cfCode) {
    if (geminiBlockedCountries.has(cfCode)) return {state: 'crit', label: 'Риск блока (' + cfCode + ')'};
    return {state: 'warn', label: 'Только CF (' + cfCode + ')'};
  }
  return {state: 'muted', label: 'Нет данных'};
}

function isTransitPoolView() {
  const params = new URLSearchParams(location.search);
  return params.get('kind') === 'transit_pool';
}

function findPoolTopBar() {
  const main = document.querySelector('main');
  if (!main) return null;
  const candidates = [...main.querySelectorAll('button, [role=tab]')].filter(el => {
    const t = el.textContent.trim();
    return /^(Холст|Canvas|Настройки|Settings)$/i.test(t) && !el.closest('[role=dialog],dialog');
  });
  for (const el of candidates) {
    const bar = el.parentElement;
    if (!bar) continue;
    const kids = [...bar.children];
    const canvasBtn = kids.find(c => /^(Холст|Canvas)$/i.test(c.textContent.trim()));
    const settingsBtn = kids.find(c => /^(Настройки|Settings)$/i.test(c.textContent.trim()));
    if (canvasBtn && settingsBtn) {
      return {bar, canvasBtn, settingsBtn};
    }
  }
  return null;
}

const poolGeoState = {poolID: '', active: false, hiddenNodes: [], savedClasses: null};

function findPoolGeoHost(bar) {
  const main = document.querySelector('main');
  if (!main || !bar) return null;
  let cur = bar;
  while (cur && cur.parentElement && cur.parentElement !== main) {
    const parent = cur.parentElement;
    if ([...parent.children].length >= 2 && cur.nextElementSibling) {
      return {container: parent, headerRow: cur};
    }
    cur = parent;
  }
  return {container: main, headerRow: bar};
}

function setGeoTabVisualState(tabBtn, topBar, active) {
  if (!tabBtn || !topBar) return;
  const {canvasBtn, settingsBtn} = topBar;
  const native=[canvasBtn,settingsBtn];
  const attrs=['aria-selected','aria-pressed','tabindex','data-state'];
  if(active){
    if(poolGeoState.savedClasses)return;
    const selected=native.find(btn=>btn.getAttribute('aria-selected')==='true'||btn.getAttribute('aria-pressed')==='true'||btn.dataset.state==='active')||canvasBtn;
    const inactive=native.find(btn=>btn!==selected);
    poolGeoState.savedClasses=native.map(btn=>({btn,cls:btn.className,attrs:attrs.map(name=>btn.getAttribute(name))}));
    tabBtn.className=selected.className;
    for(const btn of native){
      btn.className=inactive.className;btn.setAttribute('aria-selected','false');btn.tabIndex=-1;
      if(btn.hasAttribute('aria-pressed'))btn.setAttribute('aria-pressed','false');
      if(btn.hasAttribute('data-state'))btn.dataset.state='inactive';
    }
    topBar.bar.dataset.axoGeoActive='true';
  } else if(poolGeoState.savedClasses){
    tabBtn.className=canvasBtn.className;
    for(const {btn,cls,attrs:values} of poolGeoState.savedClasses){
      btn.className=cls;
      attrs.forEach((name,index)=>values[index]===null?btn.removeAttribute(name):btn.setAttribute(name,values[index]));
    }
    delete topBar.bar.dataset.axoGeoActive;
    poolGeoState.savedClasses=null;
  }
  tabBtn.setAttribute('aria-selected',String(active));tabBtn.tabIndex=active?0:-1;
}

function closePoolGeo(topBar) {
  poolGeoState.active = false;
  document.querySelector('[data-axo-pool-geo-panel]')?.remove();
  for (const el of poolGeoState.hiddenNodes) {
    if (el && el.isConnected) el.hidden = false;
  }
  poolGeoState.hiddenNodes = [];
  const btn = document.querySelector('[data-axo-pool-geo-tab]');
  if (btn && topBar) setGeoTabVisualState(btn, topBar, false);
}

function mountPoolGeoTab(poolID) {
  if (!poolID || !isTransitPoolView()) {
    closePoolGeo(findPoolTopBar());
    document.querySelector('[data-axo-pool-geo-tab]')?.remove();
    poolGeoState.poolID = '';
    return;
  }
  const topBar = findPoolTopBar();
  if (!topBar) return;
  const {bar, canvasBtn, settingsBtn} = topBar;

  if (poolGeoState.poolID !== poolID) {
    closePoolGeo(topBar);
    poolGeoState.poolID = poolID;
  }

  let tabBtn = bar.querySelector('[data-axo-pool-geo-tab]');
  if (!tabBtn) {
    tabBtn = document.createElement('button');
    tabBtn.type = 'button';
    tabBtn.dataset.axoPoolGeoTab = poolID;
    const inactiveSample = settingsBtn.getAttribute('aria-selected') === 'true' ? canvasBtn : settingsBtn;
    tabBtn.className = inactiveSample.className;
    if (canvasBtn.getAttribute('role') === 'tab') tabBtn.setAttribute('role', 'tab');
    tabBtn.setAttribute('aria-selected', 'false');
    tabBtn.textContent = 'Гео';
    tabBtn.id='axo-pool-geo-tab';
    tabBtn.tabIndex=-1;
    tabBtn.setAttribute('aria-controls','axo-pool-geo-panel');
    if(!bar.dataset.axoGeoKeys){
      bar.dataset.axoGeoKeys='1';
      bar.addEventListener('keydown',event=>{
        const tabs=[...bar.children].filter(el=>el.matches('button,[role=tab]'));
        const i=tabs.indexOf(event.target.closest('button,[role=tab]'));
        if(i<0||!bar.querySelector('[data-axo-pool-geo-tab]'))return;
        const next={ArrowLeft:(i+tabs.length-1)%tabs.length,ArrowRight:(i+1)%tabs.length,Home:0,End:tabs.length-1}[event.key];
        if(next===undefined)return;
        event.preventDefault();event.stopPropagation();tabs[next].click();tabs[next].focus();
      },true);
    }
    bar.append(tabBtn);

    const onNativeTab = () => {
      if (poolGeoState.active) closePoolGeo(findPoolTopBar());
    };
    if (!canvasBtn.dataset.axoPoolGeoBound) {
      canvasBtn.dataset.axoPoolGeoBound = '1';
      canvasBtn.addEventListener('click', onNativeTab, true);
    }
    if (!settingsBtn.dataset.axoPoolGeoBound) {
      settingsBtn.dataset.axoPoolGeoBound = '1';
      settingsBtn.addEventListener('click', onNativeTab, true);
    }
  }
  tabBtn.dataset.axoPoolGeoTab = poolID;
  tabBtn.onclick = e => {
    e.preventDefault();
    e.stopPropagation();
    if (poolGeoState.active) return;
    openPoolGeo(poolID, findPoolTopBar());
  };
}

async function poolGeoApi(path, method = 'GET', body) {
  const headers = {'X-Axottle-Project': project()};
  const opt = {method, headers, cache: 'no-store'};
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch('/api/v1/' + path, opt);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    throw Error(d.error || ({
      401: 'Войдите в панель заново.',
      403: 'Недостаточно прав для просмотра гео пула.',
      404: 'Пул не найден.',
      429: 'Слишком много проверок, повторите чуть позже.'
    })[r.status] || 'Панель вернула HTTP ' + r.status + '.');
  }
  return d;
}

function openPoolGeo(poolID, topBar) {
  if (!topBar) return;
  const hostInfo = findPoolGeoHost(topBar.bar);
  if (!hostInfo) return;
  closePoolGeo(topBar);
  poolGeoState.active = true;

  const tabBtn = topBar.bar.querySelector('[data-axo-pool-geo-tab]');
  setGeoTabVisualState(tabBtn, topBar, true);

  const {container, headerRow} = hostInfo;
  const toHide = [];
  for (const child of container.children) {
    if (child === headerRow || child.contains(topBar.bar) || child.dataset?.axoPoolGeoPanel) continue;
    if (!child.hidden) {
      child.hidden = true;
      toHide.push(child);
    }
  }
  poolGeoState.hiddenNodes = toHide;

  const box = element('section', '', 'axo-ext-card axo-pool-geo-panel');
  box.dataset.axoPoolGeoPanel = poolID;
  box.id='axo-pool-geo-panel';box.setAttribute('role','tabpanel');box.setAttribute('aria-labelledby',tabBtn.id);
  const reference=toHide[0];
  if(reference){
    const style=getComputedStyle(reference);
    box.style.marginInline=style.marginInline;box.style.marginBlockStart=style.marginBlockStart;
    const title=reference.querySelector('h2,h3'),copy=reference.querySelector('p');
    if(title){const t=getComputedStyle(title);box.style.setProperty('--geo-heading-size',t.fontSize);box.style.setProperty('--geo-heading-weight',t.fontWeight);}
    if(copy)box.style.setProperty('--geo-copy-size',getComputedStyle(copy).fontSize);
  }
  if (headerRow.parentElement === container) headerRow.after(box);
  else container.append(box);

  const workspace = project();
  const live = () => box.isConnected && poolGeoState.active && poolGeoState.poolID === poolID && project() === workspace;

  const head = element('div', '', 'xj-head');
  const titleBox = element('div', '', 'xj-title');
  const heading = element('h3', 'Гео и доступность Gemini в пуле');
  const subtitle = element('p', 'Загружаем ноды пула…', 'xj-muted');
  titleBox.append(heading, subtitle);

  const actions = element('div', '', 'xj-tools');
  const checkAllBtn = element('button', 'Проверить все ноды', 'xj-btn xj-primary axo-focus-ring');
  checkAllBtn.type = 'button';
  checkAllBtn.disabled = true;
  const refreshBtn = element('button', 'Обновить', 'xj-btn axo-focus-ring');
  refreshBtn.type = 'button';
  actions.append(checkAllBtn, refreshBtn);
  head.append(titleBox, actions);

  const summaryBar = element('div', '', 'axo-pool-geo-summary');
  const status = element('p', '', 'xj-feedback');
  status.setAttribute('role', 'status');
  const listEl = element('div', '', 'axo-pool-geo-list');
  box.append(head, summaryBar, status, listEl);

  let pollTimer = 0;
  let loading = false;

  function renderData(data) {
    summaryBar.replaceChildren();
    listEl.replaceChildren();
    const members = Array.isArray(data.members) ? data.members : [];
    const sum = data.summary || {};

    subtitle.textContent = (data.pool_name ? data.pool_name + ' · ' : '') +
      'Нод в пуле: ' + members.length + '. Проверка выполняется на нодах и сохраняется в движке панели.';

    summaryBar.append(
      element('span', 'Активных: ' + (sum.active_members || 0) + ' / ' + members.length, 'axo-geo-pill axo-geo-pill-muted'),
      element('span', 'Проверено: ' + (sum.checked_members || 0), 'axo-geo-pill axo-geo-pill-accent'),
      element('span', 'Gemini доступен: ' + (sum.gemini_ok_members || 0), 'axo-geo-pill ' + ((sum.gemini_ok_members || 0) > 0 ? 'axo-geo-pill-ok' : 'axo-geo-pill-muted'))
    );
    if ((sum.pending_members || 0) > 0) {
      summaryBar.append(element('span', 'В процессе: ' + sum.pending_members, 'axo-geo-pill axo-geo-pill-warn'));
    }

    if (!members.length) {
      listEl.append(element('p', 'В этом пуле пока нет подключённых нод. Добавьте ноды на холсте пула.', 'xj-muted'));
      checkAllBtn.disabled = true;
      return;
    }

    checkAllBtn.disabled = loading;

    for (const m of members) {
      const card = element('div', '', 'axo-pool-geo-node');
      const top = element('div', '', 'axo-pool-geo-node-head');
      const meta = element('div', '', 'axo-pool-geo-meta');

      const link = element('a', '', 'axo-pool-geo-name');
      link.href = '/new/nodes/' + encodeURIComponent(m.node_id);
      if (m.country_code) {
        const img = document.createElement('img');
        img.src = '/assets/flags/' + m.country_code.toLowerCase() + '.svg';
        img.alt = m.country_code;
        img.className = 'axo-flag-sm';
        link.append(img);
      }
      link.append(document.createTextNode(m.name || m.node_id));
      meta.append(link);

      const pills = element('div', '', 'axo-pool-geo-pills');
      const stateLabel = m.drained ? 'Drained' : (m.enabled ? 'В пуле' : 'Отключена');
      pills.append(element('span', stateLabel, 'axo-geo-pill ' + (m.enabled && !m.drained ? 'axo-geo-pill-ok' : 'axo-geo-pill-muted')));
      const egress = m.egress_mode || 'Напрямую';
      pills.append(element('span', egress, 'axo-geo-pill ' + (egress === 'Напрямую' ? 'axo-geo-pill-muted' : 'axo-geo-pill-accent')));
      if (m.agent_status && m.agent_status !== 'online') {
        pills.append(element('span', 'Агент: ' + m.agent_status, 'axo-geo-pill axo-geo-pill-crit'));
      }
      meta.append(pills);

      const job = m.region_check || {state: 'idle'};
      const btn = element('button', job.state === 'pending' ? 'Проверяется…' : 'Проверить регион', 'xj-btn axo-focus-ring');
      btn.type = 'button';
      btn.disabled = loading || job.state === 'pending' || job.state === 'no_agent';
      btn.onclick = () => void triggerCheck(m.node_id);
      top.append(meta, btn);

      const note = element('p', '', 'xj-muted');
      note.setAttribute('role', 'status');
      const hasRows = Array.isArray(job.rows) && job.rows.length > 0;
      if (job.state === 'pending') {
        note.textContent = hasRows ? 'Обновляем замер с ноды… (ниже показан предыдущий результат)' : 'Ожидаем замер с ноды…';
      } else if (job.state === 'no_agent') {
        note.textContent = 'Агент не подключён — установите агент во вкладке «Установка» ноды.';
      } else if (job.state === 'timeout') {
        note.textContent = 'Нода не вернула результат. Проверьте связь с агентом и таймер axottle-region.timer.';
      } else if (job.state === 'done' && hasRows) {
        note.textContent = 'Проверено ' + opsDate(job.finished_at) + '.';
      } else {
        note.textContent = 'Проверка ещё не запускалась. Нажмите «Проверить регион».';
      }

      card.append(top, note);
      if (hasRows) {
        const wrap = element('div', '', 'axo-region-results');
        wrap.append(renderRegionTable(job.rows, true));
        card.append(wrap);
      }
      listEl.append(card);
    }

    clearTimeout(pollTimer);
    if ((sum.pending_members || 0) > 0 && live()) {
      pollTimer = setTimeout(() => { if (live()) void loadPool(true); }, 3200);
    }
  }

  async function loadPool(silent = false) {
    if (loading) return;
    loading = true;
    if (!silent) {
      refreshBtn.disabled = true;
      checkAllBtn.disabled = true;
      status.textContent = '';
      status.dataset.error = 'false';
    }
    try {
      const data = await poolGeoApi('node-groups/' + encodeURIComponent(poolID) + '/geo', 'GET');
      if (!live()) return;
      renderData(data);
    } catch (e) {
      if (live()) {
        subtitle.textContent = 'Не удалось загрузить ноды пула.';
        status.textContent = e.message;
        status.dataset.error = 'true';
      }
    } finally {
      loading = false;
      if (live()) {
        refreshBtn.disabled = false;
        checkAllBtn.disabled = !listEl.querySelector('.axo-pool-geo-node');
      }
    }
  }

  async function triggerCheck(nodeID = '') {
    if (loading) return;
    loading = true;
    refreshBtn.disabled = true;
    checkAllBtn.disabled = true;
    status.dataset.error = 'false';
    status.textContent = nodeID ? 'Отправляем запрос проверки на ноду…' : 'Запускаем проверку региона на нодах пула…';
    try {
      const data = await poolGeoApi('node-groups/' + encodeURIComponent(poolID) + '/geo/check', 'POST', nodeID ? {node_id: nodeID} : {});
      if (!live()) return;
      status.textContent = data.started
        ? 'Запросы отправлены (' + data.started + '). Результаты обновляются автоматически.'
        : 'Запросы уже выполняются или у нод нет подключённого агента.';
      renderData(data);
    } catch (e) {
      if (live()) {
        status.textContent = e.message;
        status.dataset.error = 'true';
      }
    } finally {
      loading = false;
      if (live()) {
        refreshBtn.disabled = false;
        checkAllBtn.disabled = !listEl.querySelector('.axo-pool-geo-node');
      }
    }
  }

  checkAllBtn.onclick = () => void triggerCheck('');
  refreshBtn.onclick = () => void loadPool(false);
  void loadPool(false);
}
