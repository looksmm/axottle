"use client";
import { useState } from "react";
import { Button } from "@/components/new/button";
import { request } from "@/lib/api";
import { useText } from "@/lib/state";

type Member = { tag: string; address: string; port: number };
type Pool = {
  block_id: string;
  name: string;
  group_id: string;
  strategy: string;
  members: Member[];
  choices: (Member & { published: boolean; selected: boolean })[];
  labels: Record<string, string>;
  unprepared: { name: string; domain: string }[];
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
  const [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  async function load() {
    setBusy(true);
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
      setBusy(false);
    }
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
    setBusy(true);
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
      setBusy(false);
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
                <p className="mt-1 text-xs text-[var(--axo-text-muted)]">
                  {t(
                    "В группе из копии, без совпадающего выхода в профиле",
                    "In restored group without a matching profile outbound",
                  )}{" "}
                  · {b.unprepared.map((n) => n.name).join(", ")}
                </p>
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
              disabled={empty || !Object.keys(edits).length}
              loading={busy}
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
