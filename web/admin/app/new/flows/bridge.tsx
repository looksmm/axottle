"use client";
import { useEffect, useState } from "react";
import { Button } from "@/components/new/button";
import { Input, FormField } from "@/components/new/input";
import { Card } from "@/components/new/card";
import { request } from "@/lib/api";
import { useSession, useText } from "@/lib/state";

type Host = { uuid: string; remark: string; address: string; port: number };
type Report = {
  profile_name: string;
  result: {
    changed_paths: string[];
    branches: {
      group_id: string;
      strategy: string;
      members: { address: string; port: number; ipv6_source: boolean }[];
    }[];
  };
};
export function BridgeConnection({ project }: { project: string }) {
  const t = useText(),
    session = useSession();
  const [origin, setOrigin] = useState(""),
    [token, setToken] = useState(""),
    [enabled, setEnabled] = useState(false);
  const [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const path = "projects/" + encodeURIComponent(project) + "/bridge-connection";
  useEffect(() => {
    const c = new AbortController();
    request<{ origin: string }>(path, { project, signal: c.signal })
      .then((v) => {
        if (!c.signal.aborted) {
          setOrigin(v.origin);
          setEnabled(!!v.origin);
        }
      })
      .catch((e) => {
        if (!c.signal.aborted) setError(e.message);
      });
    return () => c.abort();
  }, [project, path]);
  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await request(path, { method: "PUT", project, body: { origin, token } });
      setToken("");
      setEnabled(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card className="mb-4 p-4">
      <details>
        <summary className="cursor-pointer">
          Remnawave ·{" "}
          {enabled
            ? t("Подключено", "Connected")
            : t("Подключение", "Connection")}
        </summary>
        {session.can("remnawave.manage") && (
          <form onSubmit={save} className="mt-4 flex flex-wrap items-end gap-3">
            <FormField
              label={t("Адрес панели", "Panel URL")}
              htmlFor="rw-origin"
            >
              <Input
                id="rw-origin"
                type="url"
                required
                value={origin}
                onChange={(e) => setOrigin(e.target.value)}
              />
            </FormField>
            <FormField label={t("API-токен", "API token")} htmlFor="rw-token">
              <Input
                id="rw-token"
                type="password"
                autoComplete="new-password"
                value={token}
                required
                onChange={(e) => setToken(e.target.value)}
              />
            </FormField>
            <Button loading={busy} type="submit">
              {t("Проверить и сохранить", "Verify and save")}
            </Button>
          </form>
        )}
      </details>
      {error && <p role="alert">{error}</p>}
    </Card>
  );
}
export function BridgeCheck({
  project,
  flow,
  revision,
  host,
  refresh,
}: {
  project: string;
  flow: string;
  revision: number;
  host?: string;
  refresh: () => Promise<void>;
}) {
  const t = useText(),
    session = useSession();
  const [hosts, setHosts] = useState<Host[] | null>(null),
    [selection, setSelection] = useState(host || "");
  const [report, setReport] = useState<Report | null>(null),
    [pending, setPending] = useState<"list" | "bind" | "check" | null>(null),
    [error, setError] = useState("");
  const root = "projects/" + encodeURIComponent(project),
    path =
      root +
      "/flow-archives/" +
      encodeURIComponent(flow) +
      "/" +
      revision +
      "/bridge";
  const busy = pending !== null;
  async function action(mode: "list" | "bind" | "check") {
    if (busy) return;
    setPending(mode);
    setError("");
    setReport(null);
    try {
      if (mode === "list") {
        setHosts(
          (
            await request<{ hosts: Host[] }>(root + "/bridge-hosts", {
              project,
            })
          ).hosts,
        );
        return;
      }
      if (mode === "bind") {
        const response = await fetch("/api/v1/" + path, {
          method: "PUT",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-Axottle-Project": project,
            "X-Axottle-Previous-Host": host || "",
          },
          body: JSON.stringify({ host_uuid: selection }),
        });
        const data = await response.json();
        if (!response.ok) throw Error(data.error || "HTTP " + response.status);
        setReport(data);
        setHosts(null);
        await refresh();
      } else setReport(await request<Report>(path, { project }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setPending(null);
    }
  }
  return (
    <div className="w-full space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        {host && (
          <Button
            variant="outline"
            disabled={busy}
            loading={pending === "check"}
            onClick={() => void action("check")}
          >
            {t("Сверить с Remnawave", "Compare with Remnawave")}
          </Button>
        )}
        {session.can("connection_units.edit") && hosts === null && (
          <Button
            variant="ghost"
            loading={pending === "list"}
            disabled={busy}
            onClick={() => void action("list")}
          >
            {host
              ? t("Изменить точку", "Change host")
              : t("Привязать точку Remnawave", "Bind Remnawave host")}
          </Button>
        )}
        {hosts !== null && (
          <>
            <select
              aria-label={t("Точка Remnawave", "Remnawave host")}
              className="max-w-full rounded-lg border p-2"
              disabled={busy}
              value={selection}
              onChange={(e) => setSelection(e.target.value)}
            >
              <option value="">{t("Выберите точку", "Select host")}</option>
              {hosts.map((h) => (
                <option key={h.uuid} value={h.uuid}>
                  {h.remark} · {h.address}:{h.port}
                </option>
              ))}
            </select>
            <Button
              loading={pending === "bind"}
              disabled={!selection || busy}
              onClick={() => void action("bind")}
            >
              {t("Привязать и сверить", "Bind and compare")}
            </Button>
            <Button
              variant="ghost"
              disabled={busy}
              onClick={() => setHosts(null)}
            >
              {t("Отмена", "Cancel")}
            </Button>
          </>
        )}
      </div>
      {error && <p role="alert">{error}</p>}
      {host &&
        session.can("connection_units.apply") &&
        session.can("connection_units.edit") && (
          <Publication
            project={project}
            path={path.replace(/\/bridge$/, "/publication")}
          />
        )}
      {report && (
        <div role="status" className="text-sm">
          <strong>
            {report.profile_name} ·{" "}
            {report.result.changed_paths.length
              ? t("Есть отличия", "Differences found")
              : t(
                  "Параметры входа и маршруты совпадают",
                  "Entry and routing match",
                )}
          </strong>
          {report.result.branches.map((b) => (
            <div key={b.group_id}>
              {b.strategy} ·{" "}
              {b.members.map((m) => m.address + ":" + m.port).join(", ")}
            </div>
          ))}
          {report.result.changed_paths.length > 0 && (
            <ul>
              {report.result.changed_paths.map((p) => (
                <li key={p}>
                  <code>{p}</code>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

type PublicationState = {
  changed_paths?: string[];
  id: string;
  state: string;
  hosts: number;
  nodes: number;
};
function Publication({ path, project }: { path: string; project: string }) {
  const t = useText();
  const [plan, setPlan] = useState<PublicationState | null>(null),
    [pending, setPending] = useState<"prepare" | "apply" | "rollback" | "check" | null>(null),
    [error, setError] = useState("");
  useEffect(() => {
    const c = new AbortController();
    setError("");
    setPlan(null);
    request<PublicationState>(path, { project, signal: c.signal })
      .then((p) => {
        if (!c.signal.aborted) setPlan(p);
      })
      .catch((e) => {
        if (!c.signal.aborted) setError(e.message);
      });
    return () => c.abort();
  }, [path, project]);
  const busy = pending !== null;
  async function act(action: "prepare" | "apply" | "rollback" | "check") {
    if (busy) return;
    setPending(action);
    setError("");
    try {
      setPlan(
        await request<PublicationState>(path, {
          project,
          method: "POST",
          body: { action, id: plan?.id || "" },
        }),
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      try {
        setPlan(await request<PublicationState>(path, { project }));
      } catch {}
    } finally {
      setPending(null);
    }
  }
  const state = plan?.state;
  const messages: Record<string, string> = {
    unchanged: t(
      "Опубликованный профиль совпадает",
      "Published profile matches",
    ),
    prepared: t("Xray проверен", "Validated by Xray"),
    applying: t(
      "Ожидается подтверждение от Remnawave",
      "Waiting for Remnawave",
    ),
    rolling_back: t(
      "Ожидается подтверждение отката",
      "Waiting for rollback confirmation",
    ),
    applied: t("Профиль применён", "Profile applied"),
    rolled_back: t(
      "Предыдущий профиль восстановлен",
      "Previous profile restored",
    ),
    rejected: t(
      "Remnawave отклонил изменение",
      "Remnawave rejected the change",
    ),
  };
  return (
    <div className="flex flex-wrap items-center gap-2">
      {plan &&
        !["applying", "rolling_back", "prepared"].includes(state || "") && (
          <Button
            loading={pending === "prepare"}
            disabled={busy}
            variant="outline"
            onClick={() => void act("prepare")}
          >
            {t("Подготовить применение", "Prepare publication")}
          </Button>
        )}
      {state === "prepared" && (
        <Button disabled={busy} loading={pending === "apply"} onClick={() => void act("apply")}>
          {t("Применить профиль", "Apply profile")}
        </Button>
      )}
      {state === "applied" && (
        <Button
          loading={pending === "rollback"}
          disabled={busy}
          variant="outline"
          onClick={() => void act("rollback")}
        >
          {t("Откатить профиль", "Roll back profile")}
        </Button>
      )}
      {(state === "applying" || state === "rolling_back") && (
        <Button
          disabled={busy}
          loading={pending === "check"}
          variant="outline"
          onClick={() => void act("check")}
        >
          {t("Сверить результат", "Reconcile result")}
        </Button>
      )}
      {state === "prepared" && !!plan?.changed_paths?.length && (
        <details className="w-full text-sm">
          <summary className="cursor-pointer">
            {t("Применятся изменения", "Changes to apply")} ·{" "}
            {Array.from(
              new Set(
                plan.changed_paths.map((path) => {
                  if (path.startsWith("/routing/balancers/"))
                    return t("Состав пулов", "Pool membership");
                  if (path.startsWith("/routing/rules"))
                    return t("Правила маршрутов", "Routing rules");
                  if (/^\/(burstObservatory|observatory)\//.test(path))
                    return t("Проверки доступности", "Health checks");
                  if (path.startsWith("/inbounds/"))
                    return t("Параметры входа", "Inbound settings");
                  if (path.startsWith("/outbounds/"))
                    return t("Параметры выхода", "Outbound settings");
                  return t("Другие параметры", "Other settings");
                }),
              ),
            ).join(" · ")}
          </summary>
          <ul className="pl-4">
            {plan.changed_paths.map((path) => (
              <li key={path}>
                <code>{path}</code>
              </li>
            ))}
          </ul>
        </details>
      )}
      {state && (
        <span role="status">
          {messages[state]}
          {state === "prepared" &&
            " · " +
              t("Точки", "Hosts") +
              " " +
              plan?.hosts +
              " · " +
              t("Ноды", "Nodes") +
              " " +
              plan?.nodes}
        </span>
      )}
      {error && <span role="alert">{error}</span>}
    </div>
  );
}
