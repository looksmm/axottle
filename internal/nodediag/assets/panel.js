const el = (id) => document.getElementById(id);
const project = el("project");
const node = el("node");
const button = el("check").querySelector("button");
let nodeLoad, siteLoad, portCheck;

async function request(url, signal, body) {
  const headers = {};
  if (project.value) headers["X-Axottle-Project"] = project.value;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(url, {
    method: body === undefined ? "GET" : "POST",
    headers,
    signal,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    body: JSON.stringify(body),
  });
  if (response.status === 401) {
    el("login").hidden = false;
    throw new Error("Сессия истекла. Войдите в панель.");
  }
  if (response.status === 403)
    throw new Error("Недостаточно прав для этой операции.");
  if (!response.ok) throw new Error("Ошибка панели · HTTP " + response.status);
  return response.json();
}

function options(select, rows, empty) {
  select.replaceChildren(...rows.map((row) => new Option(row.name, row.id)));
  select.disabled = !rows.length;
  if (!rows.length) select.add(new Option(empty, ""));
}
function details(container, values) {
  const list = document.createElement("dl");
  for (const [label, value] of values) {
    if (value === undefined || value === null || value === "") continue;
    const dt = document.createElement("dt"),
      dd = document.createElement("dd");
    dt.textContent = label;
    dd.textContent = value;
    list.append(dt, dd);
  }
  container.replaceChildren(list);
}
function report(controller, element, error) {
  if (!controller.signal.aborted)
    element.textContent = error.message || "Не удалось получить ответ.";
}
function resetNode() {
  siteLoad?.abort();
  portCheck?.abort();
  button.disabled = false;
  el("listener").replaceChildren();
  el("site").replaceChildren();
  el("workspace").hidden = !node.value;
}
async function loadNodes() {
  nodeLoad?.abort();
  const controller = (nodeLoad = new AbortController());
  options(node, [], "Загрузка…");
  resetNode();
  el("status").textContent = "";
  try {
    const { nodes } = await request("/api/v1/nodes", controller.signal);
    if (controller.signal.aborted) return;
    options(node, nodes, "Нет нод");
    resetNode();
    if (node.value) await loadSite();
  } catch (error) {
    if (!controller.signal.aborted) options(node, [], "Ноды недоступны");
    report(controller, el("status"), error);
  }
}
function verification(value) {
  return value === true
    ? "Подтверждено"
    : value === false
      ? "Проверка не пройдена"
      : "Нет данных";
}
async function loadSite() {
  siteLoad?.abort();
  const controller = (siteLoad = new AbortController());
  const box = el("site");
  box.textContent = "Получение последней проверки…";
  try {
    const state = await request(
      "/api/v1/nodes/" + encodeURIComponent(node.value) + "/selfsteal",
      controller.signal,
    );
    if (controller.signal.aborted) return;
    const d = state.deployment;
    if (!d) {
      box.textContent = "Заглушка для ноды не настроена.";
      return;
    }
    const v = state.validation || {},
      meta = d.metadata || {};
    const values = [
      [
        "Проверка файлов",
        meta.post_install_verification_required
          ? "Ожидает проверки после установки"
          : meta.active_version &&
              meta.verified_active_version === meta.active_version
            ? "Подтверждена текущая версия"
            : "Нет подтверждения текущей версии",
      ],
      ["Домен", d.domain],
      ["Развёртывание", d.deploy_status],
      ["Каталог", d.deployed_path],
      ["Привязка домена", verification(v.domain_bound)],
      ["DNS", verification(v.dns_resolves)],
      ["TLS", verification(v.ssl_valid)],
      ["Версия сайта", meta.active_version],
      ["Проверенная версия", meta.verified_active_version],
      [
        "Последняя проверка",
        d.last_checked_at
          ? new Date(d.last_checked_at).toLocaleString("ru")
          : "Нет данных",
      ],
    ];
    if (Array.isArray(v.reasons)) {
      for (const reason of v.reasons)
        if (typeof reason === "string") values.push(["Причина", reason]);
    }
    details(box, values);
  } catch (error) {
    report(controller, box, error);
  }
}
async function inspectPort(event) {
  event.preventDefault();
  portCheck?.abort();
  const controller = (portCheck = new AbortController());
  const box = el("listener");
  const port = el("port").valueAsNumber;
  const url =
    "/hidepanel/api/nodes/" + encodeURIComponent(node.value) + "/listeners";
  button.disabled = true;
  box.textContent = "Агент проверяет порт…";
  const timeout = setTimeout(() => {
    if (controller.signal.aborted || portCheck !== controller) return;
    controller.abort();
    box.textContent = "Агент не ответил за минуту. Статус порта неизвестен.";
    button.disabled = false;
  }, 60000);
  try {
    let task = await request(url, controller.signal, { port });
    const taskID = task.id;
    if (!taskID) throw new Error("Панель не вернула идентификатор проверки.");
    while (
      ["queued", "pending", "leased", "started", "running"].includes(
        task.status,
      )
    ) {
      await new Promise((resolve) => setTimeout(resolve, 1200));
      if (controller.signal.aborted) return;
      task = await request(
        url + "/" + encodeURIComponent(taskID),
        controller.signal,
      );
    }
    if (controller.signal.aborted) return;
    const t = task.result?.targets?.find(
      (x) => x.protocol === "tcp" && x.port === port,
    );
    if (
      task.status !== "succeeded" ||
      !t?.supported ||
      typeof t.free !== "boolean"
    ) {
      throw new Error(
        "Статус порта неизвестен. Результат агента: " + task.status,
      );
    }
    const values = [["TCP " + port, t.free ? "Свободен" : "Занят"]];
    for (const s of t.sockets || []) values.push(["Слушает", s.local_addr]);
    for (const o of t.owners || []) {
      values.push([
        "Процесс",
        [
          o.process,
          o.pid && "PID " + o.pid,
          o.container && "контейнер " + o.container,
        ]
          .filter(Boolean)
          .join(" · "),
      ]);
    }
    if (!t.free && !t.owners?.length)
      values.push(["Владелец", "Агент не определил процесс"]);
    details(box, values);
  } catch (error) {
    report(controller, box, error);
  } finally {
    clearTimeout(timeout);
    if (portCheck === controller) button.disabled = false;
  }
}

project.onchange = loadNodes;
node.onchange = () => {
  resetNode();
  if (node.value) loadSite();
};
el("refresh").onclick = loadSite;
el("check").onsubmit = inspectPort;
try {
  const { projects } = await request("/api/v1/projects");
  options(project, projects, "Нет доступных проектов");
  const last = sessionStorage.getItem("axo.workspace");
  if (projects.some((p) => p.id === last)) project.value = last;
  if (project.value) await loadNodes();
} catch (error) {
  el("status").textContent = error.message;
}
