"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { Button } from "@/components/new/button";
import { Card } from "@/components/new/card";
import { PageHeader } from "@/components/new/feedback";
import { FormField, Input } from "@/components/new/input";
import { request } from "@/lib/api";
import { useSession, useText } from "@/lib/state";

import { NodeNetwork } from "./network";
import { NodeServices } from "./services";

type XrayCheck = { state: "queued" | "running" | "done"; result?: string; sha256?: string; finished_at?: string };
type Node = { id: string; name: string; status: string; last_seen_at: string | null; agent_version: string; can_check_xray: boolean; xray_check?: XrayCheck };
type Invitation = { enrollment_token: string; expires_at: string };

export default function Nodes() {
  const { project } = useSession(), t = useText();
  return project ? <ProjectNodes key={project.id} project={project.id} /> : <PageHeader title={t("Выберите проект", "Select a project")} />;
}

function ProjectNodes({ project }: { project: string }) {
  const session = useSession(), t = useText();
  const [nodes, setNodes] = useState<Node[] | null>(null);
  const [name, setName] = useState("");
  const [invite, setInvite] = useState<Invitation | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  const path = "projects/" + encodeURIComponent(project) + "/nodes";
  const refresh = useCallback(async () => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    try {
      const result = await request<{ nodes: Node[] }>(path, { signal: controller.signal, project });
      if (!controller.signal.aborted) setNodes(result.nodes);
    } catch (e) {
      if (!controller.signal.aborted) setError(e instanceof Error ? e.message : String(e));
    }
  }, [path, project]);
  const checking = nodes?.some(n => n.xray_check && n.xray_check.state !== "done") ?? false;
  useEffect(() => {
    void refresh();
    const id = setInterval(() => { if (!document.hidden) void refresh(); }, checking ? 3000 : 30000);
    return () => { clearInterval(id); pending.current?.abort(); };
  }, [refresh, checking]);
  async function create(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !name.trim()) return;
    setBusy(true); setError(""); setInvite(null);
    try {
      setInvite(await request<Invitation>(path, { method: "POST", project, body: { name: name.trim() } }));
      setName(""); await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  }
  async function check(n: Node) {
    if (busy) return;
    setBusy(true); setError("");
    try { await request(path + "/" + encodeURIComponent(n.id) + "/xray-check", { method: "POST", project }); await refresh(); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  }
  const checkLabels: Record<string, string> = {
    queued: t("Ожидает агента", "Waiting for agent"), running: t("Проверяется…", "Checking…"),
    valid: t("Конфигурация прошла проверку", "Configuration passed"), invalid: t("Xray отклонил конфигурацию", "Xray rejected the configuration"),
    config_unavailable: t("Агент не смог прочитать файл конфигурации", "Agent could not read the configuration file"),
    config_too_large: t("Файл больше 8 МиБ", "File exceeds 8 MiB"),
    binary_unavailable: t("Проверьте установку Xray рядом с агентом", "Check the Xray installation beside the agent"),
    runner_error: t("Процесс проверки завершился с ошибкой", "Check process failed"),
    timeout: t("Проверка превысила 15 секунд", "Check exceeded 15 seconds"),
  };
  async function inviteNode(n:Node) {
    setBusy(true);setError("");setInvite(null);
    try { setInvite(await request<Invitation>(path+"/"+encodeURIComponent(n.id)+"/invitation",{project,method:"POST"}));await refresh(); }
    catch(e){setError(e instanceof Error?e.message:String(e));}finally{setBusy(false);}
  }
  async function revoke(n: Node) {
    if (busy || !window.confirm(t("Удалить ноду и отозвать доступ агента?", "Remove this node and revoke its agent credential?"))) return;
    setBusy(true); setError("");
    try { await request(path + "/" + encodeURIComponent(n.id), { method: "DELETE", project }); setInvite(null); await refresh(); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  }
  const status: Record<string, string> = { imported: t("Ожидает подключения","Ready to enroll"), online: t("На связи", "Online"), offline: t("Нет связи", "Offline"), pending: t("Ожидает агента", "Awaiting agent"), expired: t("Токен истёк", "Invitation expired") };
  return <>
    <PageHeader title={t("Ноды", "Nodes")} />
    {error && <p role="alert">{error}</p>}
    {session.can("nodes.create") && <Card className="mb-4 p-4">
      <form className="flex flex-wrap items-end gap-3" onSubmit={create}>
        <FormField label={t("Имя ноды", "Node name")} htmlFor="agent-node-name">
          <Input id="agent-node-name" value={name} onChange={e => setName(e.target.value)} maxLength={120} required />
        </FormField>
        <Button type="submit" disabled={busy || !name.trim()}>{t("Добавить ноду", "Add node")}</Button>
      </form>
    </Card>}
      {invite && <div className="mt-4 space-y-2" role="status">
        <FormField label={t("Одноразовый токен", "Single-use token")} htmlFor="agent-invitation">
          <Input id="agent-invitation" readOnly value={invite.enrollment_token} onFocus={e => e.currentTarget.select()} autoComplete="off" />
        </FormField>
        <small>{t("Действует до", "Valid until")} {new Date(invite.expires_at).toLocaleTimeString()}</small>
        <Button type="button" onClick={() => setInvite(null)}>{t("Скрыть", "Hide")}</Button>
      </div>}
    <Card className="space-y-3 p-4">
      {nodes === null ? t("Загрузка…", "Loading…") : nodes.length === 0 ? t("В проекте пока нет нод", "No nodes in this project yet") :
        nodes.map(n => <div key={n.id} className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 max-w-full"><strong>{n.name}</strong><div className="text-sm text-[var(--axo-text-muted)]">
            {status[n.status] || n.status}{n.agent_version && " · " + n.agent_version}
            {n.last_seen_at && " · " + t("Последняя связь", "Last seen") + " " + new Date(n.last_seen_at).toLocaleString()}
          </div>
            {n.agent_version && <NodeServices project={project} path={path + "/" + encodeURIComponent(n.id)} />}
            {n.agent_version && session.can("security.view") && <NodeNetwork project={project} path={path + "/" + encodeURIComponent(n.id)} />}
            {n.xray_check && <div role="status" className="text-sm" title={n.xray_check.sha256}>
              Xray · {checkLabels[n.xray_check.result || n.xray_check.state]}
              {n.xray_check.finished_at && " · " + new Date(n.xray_check.finished_at).toLocaleString()}
            </div>}
          </div>
          <div className="flex items-center gap-2">
          {session.can("nodes.operate") && ["imported","expired"].includes(n.status) && <Button disabled={busy} onClick={()=>void inviteNode(n)}>{t("Подключить агента","Enroll agent")}</Button>}
          {session.can("nodes.operate") && n.can_check_xray && <Button disabled={busy || (!!n.xray_check && n.xray_check.state !== "done")}
            onClick={() => void check(n)}>{t("Проверить Xray", "Check Xray")}</Button>}
          {session.can("nodes.delete") && <Button disabled={busy} onClick={() => void revoke(n)}>{t("Удалить", "Remove")}</Button>}
          </div>
        </div>)}
    </Card>
  </>;
}
