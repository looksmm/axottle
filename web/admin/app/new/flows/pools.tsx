"use client";
import { useState } from "react";
import { Button } from "@/components/new/button";
import { request } from "@/lib/api";
import { useSession, useText } from "@/lib/state";

type Placement = {
  state: string;
  previous_profile: string;
  destination: string;
  previous_listeners: number;
  squad_additions: number;
  token: string;
  blocked?: string;
};
type Stage = {
  placement?: string;
  state: "prepared" | "publishing" | "saved";
  profile_name: string;
  ipv6: string;
  template_node: string;
  entry_outbounds: number;
};
type Node = {
  id: string;
  name: string;
  domain: string;
  ipv6: string[];
  stage?: Stage;
};
type Member = { tag: string; address: string; port: number };
type Pool = {
  block_id: string;
  name: string;
  group_id: string;
  strategy: string;
  members: Member[];
  choices: (Member & { published: boolean; selected: boolean })[];
  labels: Record<string, string>;
  node_ids: Record<string, string>;
  unprepared: Node[];
  missing?: number;
};
type Inventory = {
  profile_id: string;
  host_uuid: string;
  profile_sha256: string;
  branches: Pool[];
};

export function FlowPools({
  project,
  path,
  editable,
  onSaved,
}: {
  project: string;
  path: string;
  editable: boolean;
  onSaved: (revision: number) => Promise<void>;
}) {
  const t = useText();
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [draft, setDraft] = useState<Record<string, string[]>>({});
  const [pending, setPending] = useState<"load" | "save" | null>(null),
    [error, setError] = useState("");
  const busy = pending !== null;
  async function load() {
    if (busy) return;
    setPending("load");
    setError("");
    try {
      const current = await request<Inventory>(path, { project });
      setInventory(current);
      setDraft(
        Object.fromEntries(
          current.branches.map((b) => [
            b.block_id,
            b.members.map((m) => m.tag),
          ]),
        ),
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setPending(null);
    }
  }
  async function refreshPlacement(
    block: string,
    node: string,
    select: boolean,
  ) {
    const current = await request<Inventory>(path, { project });
    setInventory(current);
    setDraft((old) =>
      Object.fromEntries(
        current.branches.map((b) => {
          const tags = b.choices
            .filter((c) => old[b.block_id]?.includes(c.tag) ?? c.selected)
            .map((c) => c.tag);
          if (select && b.block_id === block) {
            const member = b.choices.find((c) => b.node_ids?.[c.tag] === node);
            if (member && !tags.includes(member.tag)) tags.push(member.tag);
          }
          return [b.block_id, tags];
        }),
      ),
    );
  }
  function toggle(id: string, tag: string) {
    setDraft((old) => ({
      ...old,
      [id]: old[id].includes(tag)
        ? old[id].filter((x) => x !== tag)
        : [...old[id], tag],
    }));
  }
  const edits: Record<string, string[]> = {};
  for (const b of inventory?.branches ?? []) {
    const selection = draft[b.block_id] ?? [];
    if (
      b.missing ||
      b.choices.some((c) => selection.includes(c.tag) !== c.selected)
    )
      edits[b.block_id] = selection;
  }
  const empty = inventory?.branches.some((b) => !draft[b.block_id]?.length);
  async function save() {
    if (!inventory || busy || empty || !Object.keys(edits).length) return;
    setPending("save");
    setError("");
    try {
      const { revision } = await request<{ revision: number }>(path, {
        project,
        method: "PUT",
        body: {
          profile_id: inventory.profile_id,
          host_uuid: inventory.host_uuid,
          profile_sha256: inventory.profile_sha256,
          blocks: edits,
        },
      });
      await onSaved(revision);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setPending(null);
    }
  }
  return (
    <details
      className="w-full"
      onToggle={(e) => {
        if (
          e.target === e.currentTarget &&
          e.currentTarget.open &&
          !busy &&
          !inventory
        )
          void load();
      }}
    >
      <summary className="cursor-pointer text-sm font-medium">
        {t("Выходы в пулах", "Pool exits")}
      </summary>
      {busy && !inventory && <p role="status">{t("Загрузка…", "Loading…")}</p>}
      {error && (
        <div role="alert" className="my-2 flex items-center gap-2 text-sm">
          {error}
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            loading={pending === "load"}
            onClick={() => void load()}
          >
            {t("Обновить список", "Reload list")}
          </Button>
        </div>
      )}
      {inventory && (
        <div className="mt-3 space-y-3">
          {inventory.branches.map((b) => (
            <fieldset
              key={b.block_id}
              disabled={!editable || busy}
              className="rounded-xl border border-[var(--axo-border)] px-3 py-2"
            >
              <legend className="px-1 text-sm font-medium">
                {b.name || b.group_id} · {b.strategy}
              </legend>
              {b.choices.map((c) => {
                const selected = draft[b.block_id]?.includes(c.tag) ?? false;
                const address =
                  (c.address.includes(":")
                    ? "[" + c.address + "]"
                    : c.address) +
                  ":" +
                  c.port;
                return (
                  <label
                    key={c.tag}
                    className="flex flex-wrap items-center gap-2 py-1 text-sm"
                  >
                    <input
                      type="checkbox"
                      checked={selected}
                      onChange={() => toggle(b.block_id, c.tag)}
                    />
                    <span>{b.labels[c.tag] || address}</span>
                    {b.labels[c.tag] && (
                      <span className="text-[var(--axo-text-muted)]">
                        {address}
                      </span>
                    )}
                    {selected !== c.published && (
                      <span className="text-[var(--axo-text-muted)]">
                        {selected
                          ? t(
                              "Включится при применении",
                              "Will enable on apply",
                            )
                          : t(
                              "Отключится при применении",
                              "Will disable on apply",
                            )}
                      </span>
                    )}
                  </label>
                );
              })}
              {!!b.unprepared.length && (
                <div className="mt-2 border-t border-[var(--axo-border)]">
                  {b.unprepared.map((node) => (
                    <TransitRow
                      key={node.id}
                      node={node}
                      block={b.block_id}
                      path={path}
                      project={project}
                      inventory={inventory}
                      editable={editable}
                      refreshPlacement={refreshPlacement}
                      onStage={(stage) =>
                        setInventory(
                          (old) =>
                            old && {
                              ...old,
                              branches: old.branches.map((branch) => ({
                                ...branch,
                                unprepared: branch.unprepared.map((n) =>
                                  n.id === node.id ? { ...n, stage } : n,
                                ),
                              })),
                            },
                        )
                      }
                    />
                  ))}
                </div>
              )}
              {!!b.missing && (
                <p role="status" className="mt-1 text-sm">
                  {t(
                    "Часть выходов черновика исчезла из профиля. Выберите доступные и сохраните состав.",
                    "Some draft exits disappeared from the profile. Select available exits and save.",
                  )}
                </p>
              )}
              {editable && !draft[b.block_id]?.length && (
                <p role="status" className="text-sm">
                  {t("Выберите хотя бы один выход", "Select at least one exit")}
                </p>
              )}
            </fieldset>
          ))}
          {editable && (
            <Button
              size="sm"
              disabled={busy || empty || !Object.keys(edits).length}
              loading={pending === "save"}
              onClick={() => void save()}
            >
              {t("Сохранить черновик", "Save draft")}
            </Button>
          )}
        </div>
      )}
    </details>
  );
}

function TransitRow({
  node,
  block,
  project,
  path,
  inventory,
  editable,
  onStage,
  refreshPlacement,
}: {
  node: Node;
  block: string;
  project: string;
  path: string;
  inventory: Inventory;
  editable: boolean;
  onStage: (stage: Stage) => void;
  refreshPlacement: (
    block: string,
    node: string,
    select: boolean,
  ) => Promise<void>;
}) {
  const t = useText(),
    { can } = useSession();
  const [chosen, setChosen] = useState(
    node.stage?.ipv6 ?? (node.ipv6.length === 1 ? node.ipv6[0] : ""),
  );
  const [pending, setPending] = useState<"preview" | "install" | "resume" | "restore" | "prepare" | "save" | null>(null),
    [error, setError] = useState("");
  const busy = pending !== null;
  const stage = node.stage;
  const action = stage && can("remnawave.manage") ? "save" : "prepare";
  const [placement, setPlacement] = useState<Placement | null>(null);
  const operate =
    can("nodes.operate") &&
    can("connection_units.apply") &&
    can("remnawave.manage");
  async function place(action: "preview" | "install" | "resume" | "restore") {
    if (busy) return;
    setPending(action);
    setError("");
    try {
      const data = await request<Placement>(path + "/placement", {
        project,
        method: "POST",
        body: {
          profile_id: inventory.profile_id,
          host_uuid: inventory.host_uuid,
          profile_sha256: inventory.profile_sha256,
          node_id: node.id,
          block_id: block,
          action,
          token: placement?.token || "",
        },
      });
      setPlacement(data);
      if (action !== "preview")
        await refreshPlacement(
          block,
          node.id,
          data.state === "ready" && action !== "restore",
        );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setPlacement(null);
    } finally {
      setPending(null);
    }
  }
  async function run() {
    if (!chosen || busy) return;
    setPending(action);
    setError("");
    try {
      const reply = await request<Stage>(path + "/transit", {
        project,
        method: "POST",
        body: {
          profile_id: inventory.profile_id,
          host_uuid: inventory.host_uuid,
          profile_sha256: inventory.profile_sha256,
          node_id: node.id,
          block_id: block,
          ipv6: chosen,
          action,
        },
      });
      onStage(reply);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setPending(null);
    }
  }
  return (
    <div className="py-2 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span>
          {node.name}{" "}
          <span className="text-[var(--axo-text-muted)]">{node.domain}</span>
        </span>
        {editable && (
          <div className="flex items-center gap-2">
            {!stage && node.ipv6.length > 1 && (
              <select
                aria-label={t("IPv6 ноды", "Node IPv6")}
                disabled={busy}
                value={chosen}
                onChange={(e) => setChosen(e.target.value)}
              >
                <option value="">{t("Выберите IPv6", "Select IPv6")}</option>
                {node.ipv6.map((ip) => (
                  <option key={ip}>{ip}</option>
                ))}
              </select>
            )}
            {stage?.state !== "saved" &&
              (action !== "prepare" || stage?.state !== "prepared") && (
                <Button
                  size="sm"
                  type="button"
                  variant="outline"
                  loading={pending === action}
                  disabled={!chosen || busy}
                  onClick={() => void run()}
                >
                  {stage?.state === "publishing"
                    ? t("Проверить сохранение", "Check save status")
                    : action === "save"
                      ? t(
                          "Сохранить отдельный профиль",
                          "Save standalone profile",
                        )
                      : t("Подготовить ноду", "Prepare node")}
                </Button>
              )}
          </div>
        )}
      </div>
      {editable && stage?.state === "saved" && (
        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">
          {!placement && (
            <Button
              size="sm"
              type="button"
              variant="outline"
              disabled={busy}
              loading={pending === "preview"}
              onClick={() => void place("preview")}
            >
              {stage.placement === "ready"
                ? t("Привязка ноды", "Node binding")
                : t("Проверить подключение", "Check placement")}
            </Button>
          )}
          {placement && (
            <>
              <span role="status">
                {placement.state === "ready"
                  ? t("Профиль назначен", "Profile assigned")
                  : placement.state === "restored"
                    ? t(
                        "Исходный профиль восстановлен",
                        "Original profile restored",
                      )
                    : t("Профиль ноды", "Node profile")}
                {" · "}
                {placement.previous_profile} → {placement.destination}
              </span>
              {placement.state !== "ready" && (
                <span>
                  {t("Исходных входов", "Original inbounds")}{" "}
                  {placement.previous_listeners} ·{" "}
                  {t(
                    "Новых входов в служебном скваде",
                    "Service squad additions",
                  )}{" "}
                  {placement.squad_additions}
                </span>
              )}
              {placement.blocked && (
                <span className="w-full" role="alert">
                  {placement.blocked}
                </span>
              )}
              {operate &&
                (!placement.state || placement.state === "restored") &&
                !placement.blocked && (
                  <Button
                    size="sm"
                    type="button"
                    disabled={busy}
                    loading={pending === "install"}
                    onClick={() => void place("install")}
                  >
                    {t("Назначить профиль ноде", "Assign profile to node")}
                  </Button>
                )}
              {operate &&
                ["installing", "restoring"].includes(placement.state) && (
                  <Button
                    size="sm"
                    type="button"
                    disabled={busy}
                    loading={pending === "resume"}
                    onClick={() => void place("resume")}
                  >
                    {t("Сверить и продолжить", "Reconcile and continue")}
                  </Button>
                )}
              {operate && ["installing", "ready"].includes(placement.state) && (
                <Button
                  size="sm"
                  type="button"
                  variant="outline"
                  disabled={busy}
                  loading={pending === "restore"}
                  onClick={() => void place("restore")}
                >
                  {t("Вернуть исходный профиль", "Restore original profile")}
                </Button>
              )}
            </>
          )}
        </div>
      )}
      {stage && (
        <p role="status" className="mt-1 text-xs text-[var(--axo-text-muted)]">
          {stage.state === "saved"
            ? t("Сохранён отдельно", "Saved separately")
            : stage.state === "publishing"
              ? t("Ожидает подтверждения", "Awaiting confirmation")
              : t("Черновик готов", "Draft ready")}{" "}
          · {stage.profile_name}
          {" · [" + stage.ipv6 + "]:2053 · "}
          {t("Образец", "Template")} {stage.template_node}
          {" · "}
          {t("Подготовлено выходов", "Prepared outbounds")}{" "}
          {stage.entry_outbounds}
        </p>
      )}
      {!node.ipv6.length && (
        <p className="text-xs">
          {t(
            "В инвентаре нет публичного IPv6 интерфейса",
            "No public interface IPv6 in the inventory",
          )}
        </p>
      )}
      {error && (
        <p role="alert" className="mt-1 text-xs">
          {error}
        </p>
      )}
    </div>
  );
}
