// IPv6 Cascades dialog — backed natively by GET/PUT /api/v1/connection-units/{id}/ipv6-cascades.
// All graph, pool, and node_ips mutations run atomically inside the Go engine.

async function ipv6Api(flow, method = 'GET', body, edge = '') {
  const qs = method === 'GET' && edge ? '?edge=' + encodeURIComponent(edge) : '';
  const headers = {'X-Axottle-Project': project()};
  const opt = {method, headers, cache: 'no-store'};
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch('/api/v1/connection-units/' + encodeURIComponent(flow) + '/ipv6-cascades' + qs, opt);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    throw Error(d.error || ({
      401: 'Войдите в панель заново.',
      403: 'Недостаточно прав для изменения IPv6 каскадов.',
      404: 'Маршрут не найден.'
    })[r.status] || 'Панель вернула HTTP ' + r.status + '.');
  }
  return d;
}

function transitControls(before, flow) {
  const button=mountButton(before.parentElement, 'ipv6', 'IPv6 каскадов', b => openTransitEditor(b, flow), before,'md');
  if(button.firstElementChild)return;
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
  for(const [key,value] of Object.entries({viewBox:'0 0 24 24',width:'16',height:'16',fill:'none',stroke:'currentColor','stroke-width':'2','stroke-linejoin':'round','aria-hidden':'true'}))svg.setAttribute(key,value);
  svg.style.flexShrink='0';
  const network=document.createElementNS(svg.namespaceURI,'path');
  network.setAttribute('d','M9 2h6v6H9z M2 16h6v6H2z M16 16h6v6h-6z M12 8v4 M5 16v-4h14v4');
  svg.append(network);button.prepend(svg);
}

function openTransitEditor(trigger, flow, edge = '') {
  const {dialog} = flowDialog('IPv6 каскадов', trigger);
  const status = element('p', 'Загружаем связи и IPv6-адреса нод…', 'axo-transit-status');
  status.setAttribute('role', 'status');
  const summaryBar = element('div', '', 'axo-transit-summary');
  const list = element('div', '', 'axo-transit-list');
  const actions = element('div', '', 'axo-transit-actions');
  dialog.append(status, summaryBar, list, actions);

  const scope = {url: location.pathname, project: project(), box: dialog, button: trigger};
  activeChecks.set(trigger, scope);
  const live = () => dialog.open && dialog.isConnected && location.pathname === scope.url && project() === scope.project;
  dialog.addEventListener('close', () => { activeChecks.delete(trigger); }, {once: true});

  const choices = new Map();
  let state = null;
  let busy = false;

  const setStatus = (msg, kind = '') => {
    status.textContent = msg;
    if (kind) status.dataset.state = kind;
    else delete status.dataset.state;
  };

  function render() {
    summaryBar.replaceChildren();
    list.replaceChildren();
    actions.replaceChildren();
    if (!state) return;

    const bridges = Array.isArray(state.bridges) ? state.bridges : [];
    const sum = state.summary || {};

    summaryBar.append(
      element('span', 'Связей: ' + (sum.total || bridges.length), 'axo-geo-pill axo-geo-pill-muted'),
      element('span', 'По IPv6: ' + (sum.ipv6_enabled || 0), 'axo-geo-pill ' + ((sum.ipv6_enabled || 0) > 0 ? 'axo-geo-pill-ok' : 'axo-geo-pill-muted')),
      element('span', 'По IPv4: ' + (sum.ipv4_only || 0), 'axo-geo-pill axo-geo-pill-muted')
    );

    if (!bridges.length) {
      list.append(element('p', 'В этом Flow пока нет каскадных связей (вход → транзит).', 'xj-muted'));
    }

    for (const br of bridges) {
      const row = element('div', '', 'axo-transit-row');
      const top = element('div', '', 'axo-transit-row-top');
      const meta = element('div', '', 'axo-transit-row-meta');

      const srcNames = (br.sources || []).map(s => s.name).join(', ') || 'Вход';
      const titleEl = element('span', '', 'axo-transit-row-title');
      if (br.country_code) {
        const img = document.createElement('img');
        img.src = '/assets/flags/' + br.country_code.toLowerCase() + '.svg';
        img.alt = br.country_code;
        img.className = 'axo-flag-sm';
        titleEl.append(img);
      }
      titleEl.append(document.createTextNode(srcNames + ' → ' + (br.node_name || br.node_id)));
      meta.append(titleEl);

      if (br.group_name) {
        meta.append(element('span', 'Пул: ' + br.group_name, 'axo-geo-pill axo-geo-pill-accent'));
      }
      if (br.port) {
        meta.append(element('span', 'TCP ' + br.port, 'axo-geo-pill axo-geo-pill-muted'));
      }
      meta.append(element('span', br.ipv6_enabled ? 'IPv6 включён' : 'IPv4', 'axo-geo-pill ' + (br.ipv6_enabled ? 'axo-geo-pill-ok' : 'axo-geo-pill-muted')));

      const toggleBtn = element('button', br.ipv6_enabled ? 'Вернуть IPv4' : 'Включить IPv6', 'xj-btn ' + (br.ipv6_enabled ? '' : 'xj-primary ') + 'axo-focus-ring');
      toggleBtn.type = 'button';
      toggleBtn.disabled = busy || (br.ipv6_enabled ? !br.can_disable : !br.can_enable);
      toggleBtn.onclick = () => void applyMode(br.ipv6_enabled ? 'disable' : 'enable', [br.key]);
      top.append(meta, toggleBtn);
      row.append(top);

      const controls = element('div', '', 'axo-transit-row-controls');
      const currentAddr = br.current_address || br.current_listen || 'по умолчанию';
      controls.append(element('span', 'Текущий адрес: ' + currentAddr, 'axo-transit-row-sub'));

      if (Array.isArray(br.available_ipv6) && br.available_ipv6.length > 1) {
        const sel = element('select', '', 'xj-select');
        sel.style.maxWidth = '280px';
        sel.disabled = busy;
        sel.setAttribute('aria-label', 'IPv6 адрес для ' + br.node_name);
        for (const ip of br.available_ipv6) {
          sel.add(new Option(ip, ip));
        }
        sel.value = choices.get(br.key) || br.selected_ipv6 || br.available_ipv6[0];
        sel.onchange = () => { choices.set(br.key, sel.value); };
        controls.append(sel);
      } else if (br.selected_ipv6 && !br.ipv6_enabled) {
        controls.append(element('span', 'Доступный IPv6: ' + br.selected_ipv6, 'axo-transit-row-sub'));
      }
      row.append(controls);

      if (br.issue) {
        const err = element('p', br.issue, 'xj-feedback');
        err.dataset.error = 'true';
        row.append(err);
      }
      list.append(row);
    }

    const canEnableAny = bridges.some(b => b.can_enable && !b.ipv6_enabled);
    const canDisableAny = bridges.some(b => b.can_disable && b.ipv6_enabled);

    const enableAll = element('button', 'Включить IPv6 для всех', 'xj-btn xj-primary axo-focus-ring');
    enableAll.type = 'button';
    enableAll.disabled = busy || !canEnableAny;
    enableAll.onclick = () => void applyMode('enable', []);

    const disableAll = element('button', 'Вернуть IPv4 для всех', 'xj-btn axo-focus-ring');
    disableAll.type = 'button';
    disableAll.disabled = busy || !canDisableAny;
    disableAll.onclick = () => void applyMode('disable', []);

    const refresh = element('button', 'Обновить', 'xj-btn axo-focus-ring');
    refresh.type = 'button';
    refresh.disabled = busy;
    refresh.onclick = () => void reload();

    actions.append(enableAll, disableAll, refresh);
  }

  async function reload() {
    busy = true;
    setStatus('Загружаем связи и IPv6-адреса нод…', 'busy');
    render();
    try {
      const data = await ipv6Api(flow, 'GET', undefined, edge);
      if (!live()) return;
      state = data;
      const b = data.bridges || [];
      setStatus(b.length
        ? 'Изменения сохраняются в черновик Flow и транзитные пулы. После переключения нажмите «Применить изменения».'
        : 'Нет каскадных связей для переключения.');
    } catch (e) {
      if (live()) setStatus(e.message, 'error');
    } finally {
      busy = false;
      if (live()) render();
    }
  }

  async function applyMode(mode, keys) {
    if (busy) return;
    busy = true;
    setStatus(mode === 'enable' ? 'Переводим выбранные каскады на IPv6…' : 'Возвращаем выбранные каскады на IPv4…', 'busy');
    render();
    try {
      const choiceMap = {};
      for (const [k, v] of choices.entries()) choiceMap[k] = v;
      const data = await ipv6Api(flow, 'PUT', {mode, edge_id: edge, keys, choices: choiceMap});
      if (!live()) return;
      state = data;
      const n = Number(data.updated || 0);
      if (n > 0) {
        setStatus('Обновлено связей: ' + n + '. Нажмите «Применить изменения», чтобы выкатить конфигурацию на ноды.');
      } else if (Array.isArray(data.errors) && data.errors.length) {
        setStatus(data.errors.join(' '), 'error');
      } else {
        setStatus('Изменений не потребовалось — выбранные связи уже в этом режиме.');
      }
    } catch (e) {
      if (live()) setStatus(e.message, 'error');
    } finally {
      busy = false;
      if (live()) render();
    }
  }

  void reload();
}
