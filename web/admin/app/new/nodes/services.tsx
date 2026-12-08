"use client";
import { useState } from "react";
import { Button } from "@/components/new/button";
import { request } from "@/lib/api";
import { useText } from "@/lib/state";

type Report = {
  checked_at: string | null;
  services: { name: string; state: string; sub_state?: string }[];
};

export function NodeServices({ project, path }: { project: string; path: string }) {
  const t = useText();
  const [report, setReport] = useState<Report | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function load() {
    setBusy(true);
    setError("");
    try {
      setReport(await request<Report>(path + "/services", { project }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return <details onToggle={e => { if (e.currentTarget.open) void load(); }}>
    <summary className="cursor-pointer text-sm">{t("Службы", "Services")}</summary>
    {busy && <p role="status">{t("Загрузка…", "Loading…")}</p>}
    {error && <p role="alert">{error}</p>}
    {report && (report.checked_at ? <>
      <p className="my-1 text-xs text-[var(--axo-text-muted)]">
        {Date.now() - Date.parse(report.checked_at) > 5 * 60000 ? t("Последние данные", "Last report") : t("Проверено", "Checked")} · {new Date(report.checked_at).toLocaleString()}
      </p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 text-sm">
      {report.services.map(s => <div key={s.name} className="contents">
        <dt>{s.name}</dt><dd>{s.state}{s.sub_state && " · " + s.sub_state}</dd>
      </div>)}</dl>
    </> : <p className="text-sm">{t("От агента ещё нет отчёта о службах", "No service report from the agent yet")}</p>)}
    {(report || error) && <Button variant="ghost" size="sm" disabled={busy} onClick={() => void load()}>{t("Обновить", "Refresh")}</Button>}
  </details>;
}
