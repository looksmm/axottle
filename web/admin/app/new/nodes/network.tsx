"use client";
import { useState } from "react";
import { Button } from "@/components/new/button";
import { request } from "@/lib/api";
import { useText } from "@/lib/state";

type SocketRow = {
  address: string;
  interface?: string;
  port: number;
  protocol: string;
  owners?: { name: string; pid: number }[];
  more_owners?: boolean;
};
type Family = { status: string; sockets: SocketRow[] };
type FirewallRule = { action: string; to: string; from: string };
type PortRule = { protocol: string; ports: number[]; action: string };
type Reference = {
  version: number;
  requested_at: string;
  rules: PortRule[] | null;
};
type Snapshot = {
  report: NetworkReport | null;
  reference: Reference | null;
  comparison: "match" | "different" | "no_chain" | "unverified";
};
type NetworkReport = {
  checked_at: string;
  ipv4: Family;
  ipv6: Family;
  ufw: {
    status: string;
    enabled?: boolean;
    incoming?: string;
    outgoing?: string;
    routed?: string;
    rules?: FirewallRule[];
  };
  egress: {
    status: string;
    present?: boolean;
    output_hook: boolean;
    policy?: string;
    rules?: PortRule[];
    unrecognized?: number;
  };
};

export function NodeNetwork({
  project,
  path,
}: {
  project: string;
  path: string;
}) {
  const t = useText();
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const report = snapshot?.report;
  const [port, setPort] = useState("");
  const [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  async function load() {
    setBusy(true);
    setError("");
    try {
      const r = await request<Snapshot>(path + "/network-status", { project });
      setSnapshot(r);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const states: Record<string, string> = {
    partial: t("Неполные данные", "Partial result"),
    missing_tool: t("Утилита отсутствует", "Tool missing"),
    permission_denied: t("Недостаточно прав", "Permission denied"),
    timeout: t("Истекло время проверки", "Timed out"),
    unavailable: t("Источник недоступен", "Source unavailable"),
  };
  const comparisonLabels = {
    match: t("Правила портов совпадают", "Port rules match"),
    different: t("Правила портов отличаются", "Port rules differ"),
    no_chain: t("Цепочка из копии отсутствует", "Expected chain is absent"),
    unverified: t(
      "Сверка правил недоступна",
      "Port rules could not be compared",
    ),
  };
  const sockets = report
    ? [...report.ipv4.sockets, ...report.ipv6.sockets]
        .filter((r) => !port || r.port === Number(port))
        .sort(
          (a, b) =>
            a.port - b.port ||
            a.protocol.localeCompare(b.protocol) ||
            a.address.localeCompare(b.address),
        )
    : [];
  const invalid =
    !!port && (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535);
  return (
    <details
      className="min-w-0 max-w-full"
      onToggle={(e) => {
        if (e.target === e.currentTarget && e.currentTarget.open && !busy)
          void load();
      }}
    >
      <summary className="cursor-pointer text-sm">
        {t("Порты и firewall", "Ports and firewall")}
      </summary>
      {busy && <p role="status">{t("Загрузка…", "Loading…")}</p>}
      {error && <p role="alert">{error}</p>}
      {report === null && (
        <p className="text-sm">
          {t(
            "Агент ещё не прислал сетевую диагностику",
            "Waiting for a network report from the agent",
          )}
        </p>
      )}
      {report && (
        <div className="my-2 space-y-3 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <time dateTime={report.checked_at}>
              {t("Замер", "Measured")} ·{" "}
              {new Date(report.checked_at).toLocaleString()}
            </time>
            {Date.now() - Date.parse(report.checked_at) > 300000 && (
              <span>{t("Данные устарели", "Report is stale")}</span>
            )}
          </div>
          <label className="flex items-center gap-2">
            {t("Порт", "Port")}
            <input
              type="search"
              inputMode="numeric"
              placeholder={t("Все порты", "All ports")}
              value={port}
              onChange={(e) => setPort(e.target.value)}
              className="w-32 rounded border border-[var(--axo-border)] bg-transparent px-2 py-1"
            />
          </label>
          {(["ipv4", "ipv6"] as const).map(
            (f) =>
              report[f].status !== "ok" && (
                <p key={f} role="status">
                  {f.toUpperCase()} · {states[report[f].status]}
                </p>
              ),
          )}
          {invalid ? (
            <p>
              {t("Введите порт от 1 до 65535", "Enter a port from 1 to 65535")}
            </p>
          ) : sockets.length ? (
            <div className="max-h-64 overflow-auto">
              <table className="w-full text-left">
                <thead>
                  <tr>
                    <th>{t("Локальный адрес", "Local address")}</th>
                    <th>{t("Протокол", "Protocol")}</th>
                    <th>{t("Процесс · PID", "Process · PID")}</th>
                  </tr>
                </thead>
                <tbody>
                  {sockets.map((s, i) => (
                    <tr key={i}>
                      <td className="pr-3 font-mono">
                        {s.address.includes(":")
                          ? "[" + s.address + "]"
                          : s.address}
                        :{s.port}
                        {s.interface && " · " + s.interface}
                      </td>
                      <td className="pr-3">{s.protocol.toUpperCase()}</td>
                      <td>
                        {s.owners?.length
                          ? s.owners
                              .map((o) => o.name + " · " + o.pid)
                              .join(", ")
                          : t("Владелец не определён", "Owner unknown")}
                        {s.more_owners && " …"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p>
              {report.ipv4.status === "ok" && report.ipv6.status === "ok"
                ? t(
                    "На момент замера сокет не обнаружен",
                    "No socket found at measurement time",
                  )
                : t(
                    "В доступной части замера совпадений нет",
                    "No match in the available data",
                  )}
            </p>
          )}
          <details>
            <summary className="cursor-pointer">
              UFW ·{" "}
              {report.ufw.enabled === true
                ? t("включён", "enabled")
                : report.ufw.enabled === false
                  ? t("выключен", "disabled")
                  : t("статус неизвестен", "status unknown")}
            </summary>
            {states[report.ufw.status] && (
              <p role="status">{states[report.ufw.status]}</p>
            )}
            {report.ufw.incoming && (
              <p>
                {t("По умолчанию", "Defaults")} · IN {report.ufw.incoming} · OUT{" "}
                {report.ufw.outgoing} · FORWARD {report.ufw.routed}
              </p>
            )}
            {!!report.ufw.rules?.length && (
              <div className="max-h-56 overflow-auto">
                <table className="w-full text-left">
                  <thead>
                    <tr>
                      <th>{t("Откуда", "From")}</th>
                      <th>{t("Куда", "To")}</th>
                      <th>{t("Действие", "Action")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.ufw.rules.map((r, i) => (
                      <tr key={i}>
                        <td className="pr-3">{r.from}</td>
                        <td className="pr-3">{r.to}</td>
                        <td>{r.action}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </details>
          <details>
            <summary className="cursor-pointer">
              Egress Guard ·{" "}
              {report.egress.output_hook
                ? t("цепочка OUTPUT подключена", "OUTPUT chain attached")
                : report.egress.present === false
                  ? t("таблица отсутствует", "table absent")
                  : t(
                      "цепочка OUTPUT не подтверждена",
                      "OUTPUT chain unconfirmed",
                    )}
            </summary>
            {states[report.egress.status] && (
              <p role="status">{states[report.egress.status]}</p>
            )}
            {snapshot?.reference && (
              <div className="my-2">
                <p>
                  {comparisonLabels[snapshot.comparison]} ·{" "}
                  {t("копия v", "snapshot v")}
                  {snapshot.reference.version}
                </p>
                {snapshot.comparison !== "match" &&
                  snapshot.reference.rules && (
                    <details>
                      <summary className="cursor-pointer">
                        {t("Правила из копии", "Rules from snapshot")} ·{" "}
                        {new Date(
                          snapshot.reference.requested_at,
                        ).toLocaleString()}
                      </summary>
                      {snapshot.reference.rules.length ? (
                        snapshot.reference.rules.map((r, i) => (
                          <p key={i}>
                            {r.protocol.toUpperCase()} · {r.ports.join(", ")} ·{" "}
                            {r.action}
                          </p>
                        ))
                      ) : (
                        <p>{t("Список пуст", "No rules")}</p>
                      )}
                    </details>
                  )}
              </div>
            )}
            {report.egress.policy && (
              <p>
                {t("Политика цепочки", "Chain policy")} · {report.egress.policy}
              </p>
            )}
            {report.egress.rules?.map((r, i) => (
              <p key={i}>
                {r.protocol.toUpperCase()} · {r.ports.join(", ")} · {r.action}
              </p>
            ))}
            {!!report.egress.unrecognized && (
              <p>
                {t("Правил с другими условиями", "Rules with other conditions")}{" "}
                · {report.egress.unrecognized}
              </p>
            )}
          </details>
        </div>
      )}
      {(report !== undefined || error) && (
        <Button
          variant="ghost"
          size="sm"
          disabled={busy}
          onClick={() => void load()}
        >
          {t("Обновить отчёт", "Refresh report")}
        </Button>
      )}
    </details>
  );
}
