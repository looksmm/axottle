"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { Button } from "@/components/new/button";
import { Card } from "@/components/new/card";
import { PageHeader } from "@/components/new/feedback";
import { FormField, Input } from "@/components/new/input";
import { request } from "@/lib/api";
import { useSession, useText } from "@/lib/state";

import { FlowPools } from "./pools";
import {BridgeConnection,BridgeCheck} from "./bridge";

type Flow = { revisions:number[]; restored_active?:number; bridge_host?: string; id: string; name: string; revision: number; blocks: number; edges: number; saved_at: string };
export default function Flows() {
  const { project } = useSession(), t = useText();
  return project ? <Archive key={project.id} project={project.id} /> : <PageHeader title={t("Выберите проект", "Select a project")} />;
}

function Archive({ project }: { project: string }) {
  const session = useSession(), t = useText();
  const path = "projects/" + encodeURIComponent(project) + "/flow-archives";
  const [flows, setFlows] = useState<Flow[] | null>(null);
  const [editing, setEditing] = useState<Flow | null>(null);
  const [file, setFile] = useState<File | null>(null), [name, setName] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const [pending, setPending] = useState<string | null>(null), [error, setError] = useState(""), [status, setStatus] = useState("");
  const busy = pending !== null;
  const [versions, setVersions] = useState<Record<string, string>>({});
  const refresh = useCallback(async () => {
    const data = await request<{flows: Flow[]}>(path, { project });
    setFlows(data.flows);
  }, [path, project]);
  useEffect(() => { void refresh().catch(e => setError(e.message)); }, [refresh]);

  function select(flow: Flow | null) {
    setEditing(flow); setName(flow?.name ?? ""); setFile(null); setError(""); setStatus("");
    if (input.current) input.current.value = "";
  }
  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!file || busy || !name.trim()) return;
    if (file.size > 4 * 1024 * 1024) { setError(t("Файл больше 4 МиБ", "File exceeds 4 MiB")); return; }
    setPending("save"); setError(""); setStatus("");
    try {
      const res = await fetch("/api/v1/" + path + "?name=" + encodeURIComponent(name.trim()), {
        method: "POST", credentials: "same-origin", body: file, headers: {
          "Content-Type": "application/json", "X-Axottle-Project": project,
          "X-Axottle-Base-Revision": String(editing?.revision ?? 0),
        },
      });
      if (res.status === 409) {
        await refresh();
        throw new Error(t("Версия изменилась или имя занято. Выберите нужный Flow в списке.", "Version changed or name already exists. Select the Flow in the list."));
      }
      if (!res.ok) throw new Error((await res.json()).error || "HTTP " + res.status);
      const data = await res.json();
      select(null); setStatus(t("Сохранена версия", "Saved version") + " " + data.revision);
      await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setPending(null); }
  }
  async function download(flow: Flow) {
    if (busy) return;
    setError(""); setPending("download/" + flow.id);
    try {
      const rev = versions[flow.id] ?? String(flow.revision);
      const res = await fetch("/api/v1/" + path + "/" + encodeURIComponent(flow.id) + "/" + encodeURIComponent(rev), {
        credentials: "same-origin", headers: { "X-Axottle-Project": project },
      });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a"); a.href = url; a.download = flow.name.replace(/[^\p{L}\p{N}_. -]/gu, "_") + "-v" + rev + ".json";
      a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setPending(null); }
  }
  return <>
    <PageHeader title={t("Архив Flow", "Flow archive")} />
    {session.can("remnawave.view") && <BridgeConnection project={project}/>}
    {error && <p role="alert">{error}</p>}
    {status && <p role="status">{status}</p>}
    {session.can("connection_units.edit") && <Card className="mb-4 p-4">
      <form className="flex flex-wrap items-end gap-3" onSubmit={save}>
        <FormField label={t("Название Flow", "Flow name")} htmlFor="flow-name">
          <Input id="flow-name" value={name} onChange={e => setName(e.target.value)} readOnly={!!editing} maxLength={120} required />
        </FormField>
        <FormField label={t("JSON холста", "Canvas JSON")} htmlFor="flow-file">
          <Input ref={input} id="flow-file" type="file" accept=".json,application/json" onChange={e => {
            const next = e.target.files?.[0] ?? null; setFile(next);
            if (next && !name.trim()) setName(next.name.replace(/\.json$/i, "").slice(0,120));
          }} required />
        </FormField>
        <Button type="submit" loading={pending === "save"} disabled={busy || !file || !name.trim()}>{editing ? t("Сохранить версию", "Save version") : t("Импортировать", "Import")}</Button>
        {editing && <Button type="button" variant="ghost" onClick={() => select(null)}>{t("Отмена", "Cancel")}</Button>}
      </form>
    </Card>}
    <Card className="space-y-4 p-4">
      {flows === null ? t("Загрузка…", "Loading…") : flows.length === 0 ? t("В проекте ещё нет сохранённых Flow", "No archived flows in this project") :
        flows.map(f => <div key={f.id} className="flex flex-wrap items-center justify-between gap-3">
          <div><strong>{f.name}</strong><div className="text-sm text-[var(--axo-text-muted)]">
            {f.restored_active ? t("Импортирована активная v","Imported active v")+f.restored_active+" · "+t("Черновик ","Draft "):""}v{f.revision} · {t("Блоки", "Blocks")} {f.blocks} · {t("Связи", "Edges")} {f.edges}
          </div></div>
          {session.can("connection_units.edit") && <div className="flex flex-wrap items-center gap-2">
            <label>{t("Версия", "Version")} <select className="rounded border border-[var(--axo-border)] bg-[var(--axo-surface)] px-2 py-1" value={versions[f.id] ?? f.revision}
              onChange={e => setVersions(prev => ({...prev, [f.id]: e.target.value}))}>
              {f.revisions.map(rev=><option key={rev} value={rev}>v{rev}</option>)}
            </select></label>
            <Button variant="outline" loading={pending === "download/" + f.id} disabled={busy} onClick={() => void download(f)}>{t("Скачать JSON", "Download JSON")}</Button>
            <Button variant="subtle" disabled={busy} onClick={() => { select(f); input.current?.focus(); }}>{t("Новая версия", "New version")}</Button>
          </div>}
          {f.bridge_host && session.can("remnawave.view") && <FlowPools key={f.id+"-p-"+f.revision+"-"+(versions[f.id]||f.revision)+"-"+f.bridge_host}
            project={project} path={path+"/"+encodeURIComponent(f.id)+"/"+(versions[f.id]||f.revision)+"/pool-members"}
            editable={session.can("connection_units.edit") && Number(versions[f.id]||f.revision)===f.revision}
            onSaved={async revision=>{ setVersions(v=>({...v,[f.id]:String(revision)}));setStatus(t("Черновик сохранён","Draft saved")+" · v"+revision);await refresh(); }}/>}
          {session.can("remnawave.view") && <BridgeCheck key={f.id+"-"+f.revision+"-"+(versions[f.id]||f.revision)} project={project} flow={f.id} revision={Number(versions[f.id]||f.revision)} host={f.bridge_host} refresh={refresh}/>}
        </div>)}
    </Card>
  </>;
}
