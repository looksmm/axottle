"use client";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useI18n } from "@/lib/i18n";
import {
  APIError,
  onAPIMutation,
  request,
  WORKSPACE_KEY,
  type Account,
  type Project,
} from "./api";

const RESOURCE_CACHE_MAX = 32;
const RESOURCE_CACHE_TTL_MS = 60_000;
const resourceCache = new Map<string, { value: unknown; expiresAt: number }>();

export function clearResourceCache() {
  resourceCache.clear();
}

onAPIMutation(clearResourceCache);

function readCachedResource<T>(key: string): T | null {
  const hit = resourceCache.get(key);
  if (!hit) return null;
  if (Date.now() >= hit.expiresAt) {
    resourceCache.delete(key);
    return null;
  }
  return hit.value as T;
}

function writeCachedResource(key: string, value: unknown) {
  if (resourceCache.size >= RESOURCE_CACHE_MAX && !resourceCache.has(key)) {
    const oldest = resourceCache.keys().next().value;
    if (oldest !== undefined) resourceCache.delete(oldest);
  }
  resourceCache.set(key, {
    value,
    expiresAt: Date.now() + RESOURCE_CACHE_TTL_MS,
  });
}
export function useText() {
  const { lang } = useI18n();
  return useCallback(
    (ru: string, en: string) => (lang === "ru" ? ru : en),
    [lang],
  );
}
interface Session {
  me: Account | null;
  projects: Project[];
  project: Project | null;
  ready: boolean;
  error: string;
  can: (p: string) => boolean;
  choose: (id: string) => void;
  refresh: () => Promise<void>;
}
const Context = createContext<Session | null>(null);
export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<Account | null>(null),
    [projects, setProjects] = useState<Project[]>([]),
    [id, setID] = useState(""),
    [ready, setReady] = useState(false),
    [error, setError] = useState("");
  const choose = useCallback((value: string) => {
    setID(value);
    try {
      sessionStorage.setItem(WORKSPACE_KEY, value);
      localStorage.setItem(WORKSPACE_KEY, value);
    } catch {}
  }, []);
  const refresh = useCallback(async () => {
    const data = await request<{ projects: Project[] }>("projects");
    setProjects(data.projects);
    let saved = "";
    try {
      saved =
        sessionStorage.getItem(WORKSPACE_KEY) ||
        localStorage.getItem(WORKSPACE_KEY) ||
        "";
    } catch {}
    choose(
      data.projects.some((p) => p.id === saved)
        ? saved
        : data.projects[0]?.id || "",
    );
  }, [choose]);
  useEffect(() => {
    let current = true;
    const abort = new AbortController();
    (async () => {
      try {
        const account = await request<Account>("auth/me", {
          signal: abort.signal,
        });
        if (!current) return;
        setMe(account);
        await refresh();
      } catch (err) {
        if (!current) return;
        if (err instanceof APIError && err.status === 401)
          window.location.replace("/login/");
        else setError(err instanceof Error ? err.message : String(err));
      } finally {
        if (current) setReady(true);
      }
    })();
    return () => {
      current = false;
      abort.abort();
    };
  }, [refresh]);
  const can = useCallback(
    (p: string) =>
      Boolean(
        me?.permissions.some(
          (v) =>
            v === "global.admin" ||
            v === p ||
            (v === "*" &&
              (me?.is_bootstrap_superuser ||
                p === "accounts.manage" ||
                /^(nodes|connection_units|remnawave)\./.test(p) ||
                p === "support.access")),
        ),
      ),
    [me],
  );
  const project = useMemo(
    () => projects.find((p) => p.id === id) || null,
    [projects, id],
  );
  const value = useMemo<Session>(
    () => ({
      me,
      projects,
      project,
      ready,
      error,
      can,
      choose,
      refresh,
    }),
    [me, projects, project, ready, error, can, choose, refresh],
  );
  return <Context.Provider value={value}>{children}</Context.Provider>;
}
export function useSession() {
  const v = useContext(Context);
  if (!v) throw new Error("SessionProvider required");
  return v;
}
export function useResource<T>(path: string | null) {
  const { project } = useSession();
  const projectID = project?.id || "";
  const cacheKey = path ? `${projectID}\0${path}` : "";
  const [data, setData] = useState<T | null>(() =>
    cacheKey ? readCachedResource<T>(cacheKey) : null,
  ),
    [error, setError] = useState(""),
    [loading, setLoading] = useState(() =>
      Boolean(path) && !(cacheKey && readCachedResource<T>(cacheKey) !== null),
    ),
    [revision, setRevision] = useState(0);
  const manualRefresh = useRef(false);
  useEffect(() => {
    if (!path) {
      setData(null);
      setLoading(false);
      return;
    }
    const abort = new AbortController();
    const forced = manualRefresh.current;
    manualRefresh.current = false;
    const cached = forced ? null : readCachedResource<T>(cacheKey);
    setError("");
    if (cached !== null) {
      setData(cached);
      setLoading(false);
    } else {
      setLoading(true);
      if (!forced) setData(null);
    }
    request<T>(path, { signal: abort.signal, project: projectID })
      .then((value) => {
        if (!abort.signal.aborted) {
          writeCachedResource(cacheKey, value);
          setData(value);
        }
      })
      .catch((err) => {
        if (!abort.signal.aborted)
          setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!abort.signal.aborted) setLoading(false);
      });
    return () => abort.abort();
  }, [path, projectID, cacheKey, revision]);
  const refresh = useCallback(() => {
    if (cacheKey) resourceCache.delete(cacheKey);
    manualRefresh.current = true;
    setRevision((v) => v + 1);
  }, [cacheKey]);
  return { data, error, loading, refresh };
}
