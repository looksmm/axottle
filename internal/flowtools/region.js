// Node Egress Region card — backed natively by GET/POST /api/v1/nodes/{id}/egress-region
// and styled with Axottle's native .axo-card / --axo-* design tokens.
let googleRegionNames;
function regionLabel(code) {
  if (!code || code === 'XX' || code === 'ZZ') return '';
  try { return new Intl.DisplayNames(['ru'], {type: 'region', fallback: 'none'}).of(code) || ''; }
  catch { return ''; }
}
function googleRegionCode(name) {
  if (!name) return '';
  const key = s => s.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/&/g, 'and').replace(/[^a-z0-9]/g, '');
  if (!googleRegionNames) {
    const labels = new Map(Object.entries({
      russianfederation: 'RU', unitedstatesofamerica: 'US', thenetherlands: 'NL',
      czechrepublic: 'CZ', turkey: 'TR', turkiye: 'TR'
    }));
    for (const style of ['long', 'short']) {
      const format = new Intl.DisplayNames(['en'], {type: 'region', style, fallback: 'none'});
      for (let a = 65; a <= 90; a++) for (let b = 65; b <= 90; b++) {
        const code = String.fromCharCode(a, b);
        if (code === 'ZZ' || code === 'XX' || code === 'SU') continue;
        const label = format.of(code);
        if (label && !labels.has(key(label))) labels.set(key(label), code);
      }
    }
    googleRegionNames = labels;
  }
  return googleRegionNames.get(key(name)) || '';
}
function regionIssue(issue) {
  const messages = {
    timeout: 'Тайм-аут', dns: 'Ошибка DNS', tls: 'Ошибка TLS', connection: 'Ошибка соединения',
    too_large: 'Слишком большой ответ', consent: 'Запрос согласия', challenge: 'Проверка браузера',
    redirect: 'Перенаправление', unrecognized: 'Страна не указана', warp_unconfirmed: 'WARP не подтверждён'
  };
  if (/^http_[45]\d{2}$/.test(issue)) return 'HTTP ' + issue.slice(5);
  return messages[issue] || 'Нет данных';
}
function regionCells(row) {
  const google = regionLabel(googleRegionCode(row.google));
  const yt = regionLabel(row.youtube);
  const cf = regionLabel(row.cloudflare);
  return [
    row.ip || '—',
    google || regionIssue(row.google_issue || (row.google ? 'unrecognized' : '')),
    yt || regionIssue(row.youtube_issue),
    (cf || regionIssue(row.trace_issue)) + (row.warp === 'on' || row.warp === 'plus' ? ' · WARP' : '')
  ];
}
function renderRegionTable(rows, includeGemini = true) {
  const table = element('table');
  const head = table.createTHead().insertRow();
  const body = table.createTBody();
  table.setAttribute('aria-label', 'Регион по способу подключения');
  const cols = includeGemini
    ? ['Выход', 'IP у Cloudflare', 'Google Поиск', 'YouTube', 'Cloudflare', 'Gemini']
    : ['Выход', 'IP у Cloudflare', 'Google Поиск', 'YouTube', 'Cloudflare'];
  const hints = {
    'Google Поиск': 'Страна в нижней части страницы Google без входа в аккаунт.',
    'YouTube': 'Регион, который YouTube указал для этой страницы.',
    'Cloudflare': 'Страна из поля loc в ответе Cloudflare Trace.'
  };
  for (const name of cols) {
    const th = element('th', name);
    th.scope = 'col';
    if (hints[name]) th.title = hints[name];
    head.append(th);
  }
  const modeNames = {direct: 'Напрямую', warp: 'WARP', psiphon: 'Psiphon'};
  for (const row of rows) {
    const tr = body.insertRow();
    const name = element('th', modeNames[row.mode] || row.mode);
    name.scope = 'row';
    tr.append(name);
    const cells = regionCells(row);
    cells.forEach((value, idx) => {
      const td = tr.insertCell();
      td.textContent = value;
      if (idx === 0) td.className = 'axo-region-ip';
    });
    if (includeGemini) {
      const g = row.gemini && row.gemini.label ? row.gemini : (typeof geminiStatusForRow === 'function' ? geminiStatusForRow(row) : {state: 'muted', label: '—'});
      const td = tr.insertCell();
      td.append(element('span', g.label, 'axo-geo-pill axo-geo-pill-' + (g.state || 'muted')));
    }
  }
  return table;
}
function mountRegionCheck(container, node) {
  opsMount(container, 'region:' + node, box => {
    const live = opsScope(box);
    const path = 'nodes/' + encodeURIComponent(node) + '/egress-region';
    box.className = 'axo-ext-card axo-region';

    const header = element('div', '', 'xj-head');
    const title = element('div', '', 'xj-title');
    title.append(
      element('h3', 'Регион выхода'),
      element('p', 'Каждый сервис отвечает на отдельный запрос с ноды. Результат сохраняется в движке панели.')
    );
    const check = element('button', 'Проверить регион', 'xj-btn axo-focus-ring');
    check.type = 'button';
    header.append(title, check);

    const feedback = element('p', '', 'xj-muted');
    feedback.setAttribute('role', 'status');
    const result = element('div', '', 'axo-region-results');
    result.hidden = true;
    box.append(header, feedback, result);

    let timer = 0, sequence = 0;
    async function read(start = false) {
      clearTimeout(timer);
      const seq = ++sequence;
      check.disabled = true;
      if (start) feedback.textContent = 'Отправляем запрос проверки на ноду…';
      try {
        const job = start ? await opsWrite(path, 'POST', {}) : await opsGet(path);
        if (!live() || seq !== sequence) return;
        result.replaceChildren();
        const hasRows = Array.isArray(job.rows) && job.rows.length > 0;
        if (hasRows) {
          result.append(renderRegionTable(job.rows, true));
          result.hidden = false;
        } else {
          result.hidden = true;
        }
        check.disabled = job.state === 'pending' || job.state === 'no_agent';
        if (job.state === 'pending') {
          feedback.textContent = hasRows
            ? 'Обновляем замер с ноды… (ниже показан предыдущий результат)'
            : 'Ожидаем замер с ноды (обычно до 20 сек)…';
          timer = setTimeout(() => { if (live()) void read(false); }, 3000);
        } else if (job.state === 'no_agent') {
          feedback.textContent = 'Для проверки подключите агент во вкладке «Установка».';
        } else if (job.state === 'timeout') {
          feedback.textContent = job.agent_status && job.agent_status !== 'online'
            ? 'Агент ноды сейчас не в сети. Проверьте подключение агента.'
            : 'Нода не вернула результат. Убедитесь, что на ноде активен таймер axottle-region.timer (вкладка «Агент»).';
        } else if (job.state === 'done' && hasRows) {
          feedback.textContent = 'Проверено ' + opsDate(job.finished_at) + '.';
        } else {
          feedback.textContent = 'Проверка ещё не запускалась. Нажмите «Проверить регион».';
        }
      } catch (e) {
        if (live() && seq === sequence) {
          check.disabled = false;
          feedback.textContent = e.message;
        }
      }
    }
    check.onclick = () => void read(true);
    void read(false);
  });
}
