// Per-Flow Remnawave configurator mode selector — backed natively by
// GET/PUT /api/v1/connection-units/{id}/configurator and styled with native --axo-* tokens.
const cfgDefaults = [
  {
    id: 'inject_hosts',
    title: 'injectHosts · Прямые выходы + RU-мосты',
    recommended: true,
    description: 'Открытый мульти-серверный конфиг: прямые EU-выходы (в протоколе входа Flow, например XHTTP+REALITY) + RU-мосты в резерве, клиентский балансер, DoH DNS и прямой РФ-трафик.'
  },
  {
    id: 'inject_hosts_relays',
    title: 'injectHosts · Только RU-мосты',
    description: 'Открытый мульти-серверный конфиг каскадов через РФ: каждый EU- и AI-выход получает свой vlessRouteId через входные RU-ноды (без прямых EU-подключений), клиент сам выбирает лучший каскад и направляет нейросети в AI-пул.'
  },
  {
    id: 'server_balancer',
    title: 'Серверный балансер (RU-5 / burstObservatory)',
    description: 'Лёгкий клиентский конфиг с 1 точкой входа (proxy); всю балансировку по vlessRoute и burstObservatory выполняет Xray на входной ноде.'
  }
];

async function cfgApi(flow, body) {
  const opt = {headers: {'X-Axottle-Project': project()}, cache: 'no-store'};
  if (body) {
    opt.method = 'PUT';
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch('/api/v1/connection-units/' + encodeURIComponent(flow) + '/configurator', opt);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    throw Error(d.error || ({
      403: 'Недостаточно прав для смены конфигуратора.',
      401: 'Войдите в панель заново.'
    })[r.status] || 'Панель вернула HTTP ' + r.status + '.');
  }
  return d;
}

function mountConfiguratorMode(flow) {
  const tabs = [...document.querySelectorAll('main [role=tab][aria-selected=true]')];
  const settings = tabs.find(t => ['Настройки', 'Settings'].includes(t.textContent.trim()));
  if (!settings) {
    document.querySelector('[data-ops-kind=configurator]')?.remove();
    return;
  }
  const nested = tabs.find(t => t !== settings && t.closest('[role=tablist]'));
  const tablist = nested?.closest('[role=tablist]');
  const host = tablist?.parentElement || document.querySelector('main [role=tabpanel]:not([hidden])');
  if (!host) return;
  opsMount(host, 'configurator:' + flow, box => {
    if (tablist) tablist.after(box);
    box.className = 'axo-ext-card';
    void configuratorEditor(box, flow);
  }, !tablist);
}

function cfgPresetSummary(preset) {
  const b=preset.balancer_settings||{}, st=b.strategy||{}, settings=st.settings||{}, ping=b.pingConfig||{};
  return [
    cfgDefaults.find(m=>m.id===preset.mode)?.title||preset.mode,
    preset.fingerprint||'отпечаток блоков',st.type||'стратегия пула',
    settings.expected!=null && 'выходов '+settings.expected,
    settings.maxRTT && 'RTT до '+settings.maxRTT,
    settings.tolerance!=null && 'допуск '+Math.round(settings.tolerance*100)+'%',
    ping.destination && (ping.httpMethod||'HEAD')+' '+ping.destination,
    ping.sampling && 'замеров '+ping.sampling,
    ping.interval && 'интервал '+ping.interval,
    ping.timeout && 'таймаут '+ping.timeout,
    ping.connectivity && 'проверка сети '+ping.connectivity
  ].filter(Boolean).join(' · ');
}

function cfgPresetEditor(root,save) {
  const rec=element('div','','axo-cfg-preset-row');
  const heading=element('div','','xj-field');
  const recommend=flowButton('Использовать рекомендации','primary');
  recommend.dataset.preset='recommend';
  recommend.addEventListener('click',()=>save({preset:{action:'recommend'}}));
  const suggested=element('p','','xj-muted');
  heading.append(element('strong','Рекомендованные настройки'),suggested);
  rec.append(heading,recommend);
  const current=element('p','','xj-muted');
  const prompt=element('p','Шаблон запоминает сохранённые настройки сборки этого Flow. Сначала сохраните изменения на вкладках. Выбор рекомендаций или шаблона перезагрузит редактор. Для публикации пересоберите и примените план.','xj-muted');
  const createRow=element('div','','axo-cfg-preset-row');
  const createLabel=element('label','','xj-field'), name=element('input','','xj-input');
  name.placeholder='Название шаблона';
  name.maxLength=64;
  name.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();if(!create.disabled)create.click();}});
  const create=flowButton('Сохранить как шаблон');
  create.dataset.preset='create';
  create.addEventListener('click',()=>save({preset:{action:'create',name:name.value.trim()}}));
  createLabel.append(element('span','Новый шаблон проекта'),name);
  createRow.append(createLabel,create);
  const row=element('div','','axo-cfg-preset-row');
  const label=element('label','','xj-field'),select=element('select','','xj-select');
  label.append(element('span','Шаблоны проекта'),select);
  const preview=element('p','','xj-muted');
  let list=[],busy=false;
  const actions=[];
  row.append(label);
  for(const [action,title] of [['apply','Использовать'],['update','Обновить'],['delete','Удалить']]){
    const button=flowButton(title);
    button.dataset.preset=action;
    actions.push(button);
    button.addEventListener('click',()=>{
      if(!select.value || busy)return;
      if(action==='delete' && !window.confirm('Удалить шаблон «'+select.value+'» из проекта? Настройки Flow сохранятся.'))return;
      if(action==='update' && !window.confirm('Заменить шаблон «'+select.value+'» сохранёнными настройками этого Flow?'))return;
      save({preset:{action,name:select.value}});
    });
    row.append(button);
  }
  function refresh(){
    const preset=list.find(p=>p.name===select.value);
    preview.textContent=preset?cfgPresetSummary(preset):'';
    recommend.disabled=name.disabled=busy;
    create.disabled=busy||!name.value.trim();
    select.disabled=busy||!list.length;
    row.hidden=!list.length;
    for(const action of actions)action.disabled=busy||!preset;
  }
  name.addEventListener('input',refresh);
  select.addEventListener('change',refresh);
  root.append(rec,current,prompt,createRow,row,preview);
  return {
    lock(value){busy=value;refresh();},
    render(d,request){
      const selected=request?.action==='create'?request.name:select.value;
      if(request?.action==='create')name.value='';
      list=d.presets||[];
      suggested.textContent=cfgPresetSummary(d.recommended);
      current.textContent='Сохранено в Flow · '+cfgPresetSummary(d);
      select.replaceChildren();
      for(const p of list){
        const option=element('option',p.name);
        option.value=p.name;
        select.append(option);
      }
      select.value=list.find(p=>p.name===selected)?.name||list[0]?.name||'';
      refresh();
    }
  };
}

async function configuratorEditor(box, flow) {
  const live = opsScope(box);
  const top = element('div', '', 'xj-top');
  const heading = element('div', '', 'xj-title');
  const title = element('h3', 'Конфигуратор Remnawave');
  const summary = element('p', 'Читаем режим сборки…', 'xj-muted');
  heading.append(title, summary);
  const badge = element('span', '', 'axo-geo-pill axo-geo-pill-accent');
  top.append(heading, badge);
  const grid = element('div', '', 'axo-cfg-grid');
  const feedback = element('p', '', 'xj-feedback');
  feedback.setAttribute('role', 'status');
  const field = element('label', '', 'xj-field axo-cfg-fingerprint');
  const fp = element('select', '', 'xj-select');
  field.append(element('span', 'Единый fingerprint для Flow'), fp);
  const hint = element('p', 'Выбранный TLS-профиль применяется к публичному хосту, скрытым хостам и транзитным подключениям этого Flow. Настройки блоков сохраняются.', 'xj-muted');
  field.hidden = true;
  hint.hidden = true;
  const presets=element('section','','axo-cfg-presets');
  presets.hidden=true;
  let presetUI;
  box.append(top, grid, field, hint, presets, feedback);

  let currentMode = 'inject_hosts', fingerprint = '', modes = cfgDefaults, busy = false;
  const labels = {chrome: 'Chrome', firefox: 'Firefox', safari: 'Safari', ios: 'iOS', edge: 'Edge', android: 'Android'};
  fp.addEventListener('change', () => {
    if (!busy && fp.value !== fingerprint) void save({fingerprint: fp.value});
  });
  const say = (msg, bad = false) => {
    feedback.textContent = msg;
    feedback.dataset.error = String(bad);
  };

  function draw() {
    fp.value = fingerprint;
    fp.disabled = busy;
    presetUI?.lock(busy);
    grid.replaceChildren();
    const active = modes.find(m => m.id === currentMode) || modes[0];
    badge.textContent = active ? active.title : currentMode;
    summary.textContent = 'Определяет, как движок собирает клиентский Xray JSON и серверные профили при применении Flow.';
    for (const opt of modes) {
      const card = element('button', '', 'axo-cfg-opt axo-focus-ring');
      card.type = 'button';
      card.disabled = busy;
      card.setAttribute('aria-pressed', String(opt.id === currentMode));
      card.dataset.mode = opt.id;
      const head = element('span', '', 'axo-cfg-opt-head');
      head.append(element('strong', opt.title));
      if (opt.recommended) head.append(element('span', 'Рекомендуется', 'axo-geo-pill axo-geo-pill-ok'));
      card.append(head, element('span', opt.description, 'axo-cfg-desc'));
      card.addEventListener('click', () => {
        if (opt.id !== currentMode) void save({mode: opt.id});
      });
      grid.append(card);
    }
  }

  async function save(change) {
    if (busy) return;
    busy = true;
    draw();
    say('Сохраняем настройки…');
    try {
      const d = await cfgApi(flow, change);
      if (!live()) return;
      if (('fingerprint' in change && d.fingerprint !== change.fingerprint) ||
          ('mode' in change && d.mode !== change.mode)) {
        throw Error('Панель не подтвердила изменение. Обновите страницу.');
      }
      currentMode = d.mode;
      fingerprint = d.fingerprint || '';
      if (Array.isArray(d.modes) && d.modes.length) modes = d.modes;
      if(d.recommended)presetUI?.render(d,change.preset);
      const action=change.preset?.action;
      if(action==='apply'||action==='recommend'){
        // The native React form owns its own copy of balancer_settings.
        // Re-read it before the next manual save can undo this selection.
        say('Настройки сохранены. Обновляем редактор…');
        window.location.reload();
        return;
      }
      say(({create:'Шаблон сохранён в проекте.',update:'Шаблон обновлён.',delete:'Шаблон удалён.'})[action]||'Настройки сохранены. Пересоберите план и нажмите «Применить изменения».');
    } catch (e) {
      if (live()) say(e.message, true);
    } finally {
      if (live()) { busy = false; draw(); }
    }
  }

  try {
    const d = await cfgApi(flow);
    if (!live()) return;
    currentMode = d.mode || 'inject_hosts';
    if(d.recommended && Array.isArray(d.presets)){
      presetUI=cfgPresetEditor(presets,save);
      presetUI.render(d);
      presets.hidden=false;
    }
    if (Array.isArray(d.fingerprints) && d.fingerprints.length) {
      fingerprint = d.fingerprint || '';
      for (const id of ['', ...d.fingerprints]) {
        const option = element('option', id ? (labels[id] || id) : 'По настройкам блоков');
        option.value = id;
        fp.append(option);
      }
      field.hidden = false;
      hint.hidden = false;
    }
    if (Array.isArray(d.modes) && d.modes.length) modes = d.modes;
    draw();
  } catch (e) {
    if (live()) {
      summary.textContent = 'Не удалось загрузить настройки конфигуратора.';
      say(e.message, true);
    }
  }
}
