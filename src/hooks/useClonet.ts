import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  clearSubscription,
  connectVpn,
  deleteServer,
  disconnectVpn,
  discoverApps,
  fetchSubscription,
  getTraffic,
  getVpnStatus,
  importManualConfig,
  loadSubscriptions,
  onVpnStatusChanged,
  onWindowVisible,
  pingActiveTunnel,
  readLogs,
  refreshSubscription,
  removeSubscription,
} from "../api";
import { detectLogLevel, isWebLink, maskSensitive, type LogLevel } from "../lib/format";
import type {
  AppRule,
  DiscoveredApp,
  ServerProfile,
  SplitTunnelConfig,
  SplitTunnelMode,
  SubscriptionInfo,
  VpnStatus,
} from "../types";

export type ThemeMode = "light" | "dark" | "auto";
export type Tab = "home" | "connections" | "rules" | "settings";

export interface Toast {
  id: number;
  kind: "error" | "success" | "info";
  text: string;
}

export interface JournalLine {
  key: string;
  source: string;
  level: LogLevel;
  text: string;
  ts?: number;
}

interface RulesState {
  enabled: boolean;
  mode: SplitTunnelMode;
  apps: AppRule[];
  bypass_ru: boolean;
}

const RULES_KEY = "clonet_rules_v2";
const SELECTED_KEY = "clonet_selected";
const REFRESH_HOURS_KEY = "clonet_sub_refresh_h";
const SPEED_HISTORY = 48;

export type SubRefreshHours = "0" | "1" | "6" | "12";

function loadSubRefreshHours(): SubRefreshHours {
  try {
    const v = localStorage.getItem(REFRESH_HOURS_KEY);
    if (v === "0" || v === "1" || v === "6" || v === "12") return v;
  } catch {
    // ignore
  }
  return "1";
}

function loadSelected(): string | null {
  try {
    return localStorage.getItem(SELECTED_KEY);
  } catch {
    return null;
  }
}

function pickDefaultServerId(servers: ServerProfile[]): string | null {
  return (servers.find((s) => !s.unsupported_reason) ?? servers[0])?.id ?? null;
}

function loadRules(): RulesState {
  try {
    const v2 = localStorage.getItem(RULES_KEY);
    if (v2) {
      const p = JSON.parse(v2) as Partial<RulesState>;
      const mode: SplitTunnelMode = p.mode === "bypass" ? "bypass" : "only_proxy";
      return {
        enabled: Boolean(p.enabled),
        mode,
        apps: Array.isArray(p.apps) ? p.apps : [],
        bypass_ru: Boolean(p.bypass_ru),
      };
    }
    // Migrate the previous "only through VPN" list.
    const old = localStorage.getItem("clonet_split_tunnel");
    if (old) {
      const p = JSON.parse(old) as {
        enabled?: boolean;
        only_proxy_apps?: AppRule[];
        apps?: AppRule[];
      };
      const apps = Array.isArray(p.only_proxy_apps)
        ? p.only_proxy_apps
        : Array.isArray(p.apps)
          ? p.apps
          : [];
      return { enabled: Boolean(p.enabled), mode: "only_proxy", apps, bypass_ru: false };
    }
  } catch {
    // ignore corrupted storage
  }
  return { enabled: false, mode: "only_proxy", apps: [], bypass_ru: false };
}

function loadSnow(): boolean {
  try {
    const v = localStorage.getItem("clonet_snow");
    if (v === "0") return false;
  } catch {
    // ignore
  }
  return true;
}

function loadTheme(): ThemeMode {
  return "dark";
}

const IDLE: VpnStatus = {
  state: "disconnected",
  active_server_id: null,
  active_server_name: null,
  active_protocol: null,
  message: null,
};

export function useClonet() {
  const [booting, setBooting] = useState(true);
  const [subs, setSubs] = useState<SubscriptionInfo[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [vpn, setVpn] = useState<VpnStatus>(IDLE);
  const [tab, setTab] = useState<Tab>("home");
  const [busyImport, setBusyImport] = useState(false);
  const [refreshingSubId, setRefreshingSubId] = useState<string | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [pingMap, setPingMap] = useState<Record<string, number | null>>({});
  const [pingLoading, setPingLoading] = useState(false);
  const [theme, setThemeState] = useState<ThemeMode>(loadTheme);
  const [snow, setSnowState] = useState<boolean>(loadSnow);
  const [subRefreshHours, setSubRefreshHoursState] = useState<SubRefreshHours>(loadSubRefreshHours);
  const [rules, setRules] = useState<RulesState>(loadRules);
  const [visible, setVisible] = useState(true);
  const visibleRef = useRef(true);
  const [now, setNow] = useState(() => Date.now());
  const [connectedAt, setConnectedAt] = useState<number | null>(null);
  const [events, setEvents] = useState<JournalLine[]>([]);

  const eventNo = useRef(0);

  // Live traffic
  const [speed, setSpeed] = useState({ down: 0, up: 0 });
  const [history, setHistory] = useState<number[]>(() => Array(SPEED_HISTORY).fill(0));
  const [totals, setTotals] = useState({ down: 0, up: 0 });
  const [trafficOk, setTrafficOk] = useState(true);
  const lastSample = useRef<{ rx: number; tx: number; t: number } | null>(null);
  const baseSample = useRef<{ rx: number; tx: number } | null>(null);

  // App picker
  const [apps, setApps] = useState<DiscoveredApp[]>([]);
  const [appsLoading, setAppsLoading] = useState(false);
  const [pickerOpen, setPickerOpen] = useState(false);

  const isConnected = vpn.state === "connected";
  const isBusy = vpn.state === "connecting" || vpn.state === "disconnecting";

  const pushToast = useCallback((kind: Toast["kind"], text: string) => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev.slice(-2), { id, kind, text }]);
    window.setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 6500);
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const logEvent = useCallback((level: LogLevel, text: string) => {
    const ts = Date.now();
    const n = ++eventNo.current;
    setEvents((prev) =>
      [...prev, { key: `app-${n}`, source: "app", level, text, ts }].slice(-200)
    );
  }, []);

  // ───────── boot ─────────
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let gone = false;
    (async () => {
      try {
        // Подписываемся до запроса состояния, чтобы не пропустить смену между ними.
        const off = await onVpnStatusChanged((next) => setVpn(next));
        if (gone) off();
        else unlisten = off;
        const [savedList, status] = await Promise.all([loadSubscriptions(), getVpnStatus()]);
        setVpn(status);
        setSubs(savedList);
        const flat = savedList.flatMap((s) => s.servers);
        if (flat.length > 0) {
          const last = loadSelected();
          setSelectedId(
            status.active_server_id ??
              (flat.some((s) => s.id === last) ? last : pickDefaultServerId(flat))
          );
        }
      } catch (err) {
        pushToast("error", String(err));
      } finally {
        setBooting(false);
      }
    })();
    return () => {
      gone = true;
      unlisten?.();
    };
  }, [pushToast]);

  // Последний выбранный сервер переживает перезапуск.
  useEffect(() => {
    if (!selectedId) return;
    try {
      localStorage.setItem(SELECTED_KEY, selectedId);
    } catch {
      // ignore
    }
  }, [selectedId]);

  // ───────── theme (locked to OLED dark monochrome) ─────────
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", "dark");
  }, [theme]);

  const setTheme = useCallback((mode: ThemeMode) => {
    setThemeState(mode);
  }, []);

  const setSnow = useCallback((next: boolean) => {
    setSnowState(next);
    try {
      localStorage.setItem("clonet_snow", next ? "1" : "0");
    } catch {
      // ignore
    }
  }, []);

  const setSubRefreshHours = useCallback((hours: SubRefreshHours) => {
    setSubRefreshHoursState(hours);
    try {
      localStorage.setItem(REFRESH_HOURS_KEY, hours);
    } catch {
      // ignore
    }
  }, []);

  // Pause CSS animations while the window is hidden to the tray.
  useEffect(() => {
    let shown = true;
    let gone = false;
    let off: (() => void) | undefined;
    const sync = () => {
      const on = shown && !document.hidden;
      visibleRef.current = on;
      setVisible(on);
      document.body.classList.toggle("is-hidden", !on);
    };
    sync();
    document.addEventListener("visibilitychange", sync);
    void onWindowVisible((v) => {
      shown = v;
      sync();
    }).then((f) => {
      if (gone) f();
      else off = f;
    });
    return () => {
      gone = true;
      off?.();
      document.removeEventListener("visibilitychange", sync);
    };
  }, []);

  // ───────── connection lifecycle ─────────
  const prevState = useRef(vpn.state);
  useEffect(() => {
    const before = prevState.current;
    prevState.current = vpn.state;
    if (before === vpn.state) return;
    if (vpn.state === "connected") {
      setConnectedAt(vpn.connected_at ?? Date.now());
      setNow(Date.now());
      lastSample.current = null;
      baseSample.current = null;
      setHistory(Array(SPEED_HISTORY).fill(0));
      setTotals({ down: 0, up: 0 });
      setSpeed({ down: 0, up: 0 });
      logEvent("info", `Подключено: ${vpn.active_server_name ?? "—"}`);
      return;
    }
    if (before === "connected") {
      setConnectedAt(null);
      setSpeed({ down: 0, up: 0 });
    }
    if (vpn.state === "error" && vpn.message) {
      logEvent("error", vpn.message);
      // Туннель упал сам: об этом надо сказать сразу, а не только сменить надпись.
      if (before === "connected") pushToast("error", vpn.message);
    } else if (vpn.state === "disconnected") {
      logEvent("info", "Отключено");
    }
  }, [vpn.state, vpn.active_server_name, vpn.message, vpn.connected_at, logEvent, pushToast]);

  // 1 Hz clock + real traffic counters, only while connected and visible.
  useEffect(() => {
    if (!isConnected) return;
    let stopped = false;
    const tick = async () => {
      if (stopped || !visibleRef.current) return;
      setNow(Date.now());
      try {
        const s = await getTraffic();
        if (!s || !s.adapter_found) {
          setTrafficOk(Boolean(s) ? false : true);
          return;
        }
        setTrafficOk(true);
        const t = performance.now();
        if (!baseSample.current) baseSample.current = { rx: s.rx_bytes, tx: s.tx_bytes };
        const last = lastSample.current;
        if (last) {
          const dt = Math.max(0.2, (t - last.t) / 1000);
          const down = Math.max(0, (s.rx_bytes - last.rx) / dt);
          const up = Math.max(0, (s.tx_bytes - last.tx) / dt);
          setSpeed({ down, up });
          setHistory((h) => [...h.slice(1), down + up]);
        }
        lastSample.current = { rx: s.rx_bytes, tx: s.tx_bytes, t };
        setTotals({
          down: Math.max(0, s.rx_bytes - baseSample.current.rx),
          up: Math.max(0, s.tx_bytes - baseSample.current.tx),
        });
      } catch {
        // counters are best-effort
      }
    };
    void tick();
    const id = window.setInterval(tick, 1000);
    return () => {
      stopped = true;
      window.clearInterval(id);
    };
  }, [isConnected]);

  const sessionSec = isConnected && connectedAt ? Math.max(0, (now - connectedAt) / 1000) : 0;

  // ───────── derived ─────────
  const allServers: ServerProfile[] = useMemo(
    () => subs.flatMap((s) => s.servers),
    [subs]
  );

  const selectedServer: ServerProfile | null = useMemo(() => {
    if (allServers.length === 0) return null;
    return allServers.find((s) => s.id === selectedId) ?? allServers[0];
  }, [allServers, selectedId]);

  const activeServerId = vpn.active_server_id;
  const needsSwitch = isConnected && selectedServer !== null && selectedServer.id !== activeServerId;
  const rulesActive = rules.enabled && rules.apps.length > 0;

  // ───────── actions ─────────
  const measurePing = useCallback(async () => {
    if (!isConnected || !activeServerId) return;
    setPingLoading(true);
    try {
      const ms = await pingActiveTunnel();
      setPingMap((prev) => ({ ...prev, [activeServerId]: ms }));
      logEvent("info", ms === null ? "Пинг: нет ответа" : `Пинг: ${ms} мс (медиана из 3)`);
    } catch {
      setPingMap((prev) => ({ ...prev, [activeServerId]: null }));
    } finally {
      setPingLoading(false);
    }
  }, [isConnected, activeServerId, logEvent]);

  /** Настоящее состояние после ошибки: туннель мог остаться включённым. */
  const syncStatus = useCallback(async (message: string) => {
    try {
      const real = await getVpnStatus();
      setVpn(real.state === "disconnected" ? { ...IDLE, state: "error", message } : real);
    } catch {
      setVpn({ ...IDLE, state: "error", message });
    }
  }, []);

  const disconnect = useCallback(async (): Promise<boolean> => {
    if (isBusy) return false;
    setVpn((p) => ({ ...p, state: "disconnecting" }));
    try {
      setVpn(await disconnectVpn());
      return true;
    } catch (err) {
      pushToast("error", String(err));
      await syncStatus(String(err));
      return false;
    }
  }, [isBusy, pushToast, syncStatus]);

  const toggleConnect = useCallback(async () => {
    if (isBusy) return;
    if (isConnected && !needsSwitch) {
      await disconnect();
      return;
    }
    if (!selectedServer) return;
    setVpn({
      state: "connecting",
      active_server_id: selectedServer.id,
      active_server_name: selectedServer.name,
      active_protocol: selectedServer.protocol,
      message: null,
    });
    logEvent("info", `Подключение: ${selectedServer.name}`);
    try {
      const payload: SplitTunnelConfig = {
        enabled: rules.enabled,
        mode: rules.mode,
        apps: rules.apps,
        bypass_ru: rules.bypass_ru,
      };
      const next = await connectVpn(selectedServer, payload);
      setVpn(next);
      if (next.state === "error" && next.message) pushToast("error", next.message);
      if (next.state === "connected") {
        setPingLoading(true);
        window.setTimeout(async () => {
          try {
            const ms = await pingActiveTunnel();
            setPingMap((prev) => ({ ...prev, [selectedServer.id]: ms }));
          } catch {
            setPingMap((prev) => ({ ...prev, [selectedServer.id]: null }));
          } finally {
            setPingLoading(false);
          }
        }, 700);
      }
    } catch (err) {
      pushToast("error", String(err));
      await syncStatus(String(err));
    }
  }, [
    selectedServer,
    isBusy,
    isConnected,
    needsSwitch,
    rules,
    pushToast,
    logEvent,
    disconnect,
    syncStatus,
  ]);

  const importConfig = useCallback(
    async (raw: string, title?: string): Promise<boolean> => {
      const text = raw.trim();
      if (!text) {
        pushToast("error", "Вставьте ссылку, ключ или выберите файл .conf");
        return false;
      }
      setBusyImport(true);
      try {
        const nextList = isWebLink(text)
          ? await fetchSubscription(text)
          : await importManualConfig(text, title);
        const had = new Set(allServers.map((s) => s.id));
        const nextFlat = nextList.flatMap((s) => s.servers);
        const fresh = nextFlat.filter((s) => !had.has(s.id));
        setSubs(nextList);
        // Сразу выбираем то, что человек только что добавил (предпочитая поддерживаемые узлы).
        setSelectedId((cur) => {
          const preferredFresh = pickDefaultServerId(fresh);
          if (preferredFresh) return preferredFresh;
          if (cur && nextFlat.some((s) => s.id === cur)) return cur;
          return pickDefaultServerId(nextFlat);
        });
        const done =
          fresh.length > 0 ? `Добавлено локаций: ${fresh.length}` : "Подписка обновлена";
        logEvent("info", done);
        pushToast("success", done);
        return true;
      } catch (err) {
        pushToast("error", String(err));
        logEvent("error", String(err));
        return false;
      } finally {
        setBusyImport(false);
      }
    },
    [pushToast, logEvent, allServers]
  );

  const refreshSub = useCallback(
    async (subId: string) => {
      if (refreshingSubId) return;
      setRefreshingSubId(subId);
      try {
        const nextList = await refreshSubscription(subId);
        const nextFlat = nextList.flatMap((s) => s.servers);
        setSubs(nextList);
        setSelectedId((cur) =>
          cur && nextFlat.some((s) => s.id === cur) ? cur : pickDefaultServerId(nextFlat)
        );
        pushToast("success", "Подписка обновлена");
        logEvent("info", "Подписка обновлена");
      } catch (err) {
        pushToast("error", String(err));
      } finally {
        setRefreshingSubId(null);
      }
    },
    [refreshingSubId, pushToast, logEvent]
  );

  // Автообновление всех URL-подписок (по умолчанию раз в 1 час, настраивается в Подключениях).
  const autoTried = useRef<Record<string, number>>({});
  useEffect(() => {
    const urlSubs = subs.filter((s) => Boolean(s.url));
    if (urlSubs.length === 0) return;
    const hours = Number(subRefreshHours);
    if (!hours || hours <= 0) return;
    const every = hours * 3_600_000;
    const check = async () => {
      const t = Date.now();
      for (const s of urlSubs) {
        const lastAttempt = autoTried.current[s.id] ?? 0;
        if (t - s.fetched_at < every || t - lastAttempt < Math.min(every, 1_800_000)) continue;
        autoTried.current[s.id] = t;
        try {
          const nextList = await refreshSubscription(s.id);
          setSubs(nextList);
          logEvent("info", `Подписка «${s.title}» обновлена автоматически`);
        } catch {
          // Нет сети — попробуем позже, старый список остаётся.
        }
      }
    };
    void check();
    const id = window.setInterval(() => void check(), 600_000);
    return () => window.clearInterval(id);
  }, [subs, subRefreshHours, logEvent]);

  const removeConnections = useCallback(async () => {
    if (isConnected && !(await disconnect())) return;
    try {
      await clearSubscription();
    } catch (err) {
      pushToast("error", String(err));
      return;
    }
    setVpn(IDLE);
    setSubs([]);
    setSelectedId(null);
    setPingMap({});
    logEvent("info", "Подключения удалены");
  }, [isConnected, disconnect, pushToast, logEvent]);

  const removeProvider = useCallback(
    async (provider: SubscriptionInfo) => {
      if (isBusy) return;
      const holdsActive =
        isConnected && provider.servers.some((s) => s.id === vpn.active_server_id);
      if (holdsActive && !(await disconnect())) return;
      let nextList: SubscriptionInfo[];
      try {
        nextList = await removeSubscription(provider.id);
      } catch (err) {
        pushToast("error", String(err));
        return;
      }
      const nextFlat = nextList.flatMap((s) => s.servers);
      setSubs(nextList);
      setSelectedId((cur) => {
        if (nextFlat.length === 0) return null;
        return cur && nextFlat.some((s) => s.id === cur) ? cur : pickDefaultServerId(nextFlat);
      });
      setPingMap((prev) => {
        const copy = { ...prev };
        for (const s of provider.servers) delete copy[s.id];
        return copy;
      });
      logEvent("info", `Удалена подписка: ${provider.title}`);
      pushToast("info", `Удалено: ${provider.title}`);
    },
    [isBusy, isConnected, vpn.active_server_id, disconnect, pushToast, logEvent]
  );

  const removeServer = useCallback(
    async (server: ServerProfile) => {
      if (isBusy) return;
      if (isConnected && vpn.active_server_id === server.id) {
        if (!(await disconnect())) return;
      }
      let nextList: SubscriptionInfo[];
      try {
        nextList = await deleteServer(server.id);
      } catch (err) {
        pushToast("error", String(err));
        return;
      }
      const nextFlat = nextList.flatMap((s) => s.servers);
      setSubs(nextList);
      setSelectedId((cur) => {
        if (nextFlat.length === 0) return null;
        return cur && nextFlat.some((s) => s.id === cur) ? cur : pickDefaultServerId(nextFlat);
      });
      setPingMap((prev) => {
        const copy = { ...prev };
        delete copy[server.id];
        return copy;
      });
      logEvent("info", `Удалено: ${server.name}`);
      pushToast("info", `Удалено: ${server.name}`);
    },
    [isBusy, isConnected, vpn.active_server_id, disconnect, pushToast, logEvent]
  );

  // ───────── rules ─────────
  const saveRules = useCallback((next: RulesState) => {
    setRules(next);
    try {
      localStorage.setItem(RULES_KEY, JSON.stringify(next));
    } catch {
      // ignore
    }
  }, []);

  const setRulesEnabled = useCallback(
    (enabled: boolean) => saveRules({ ...rules, enabled }),
    [rules, saveRules]
  );

  const setRulesMode = useCallback(
    (mode: SplitTunnelMode) => saveRules({ ...rules, mode }),
    [rules, saveRules]
  );

  const setBypassRu = useCallback(
    (bypass_ru: boolean) => saveRules({ ...rules, bypass_ru }),
    [rules, saveRules]
  );

  const addRule = useCallback(
    (rule: AppRule) => {
      const key = (rule.path || rule.name).toLowerCase();
      if (rules.apps.some((a) => (a.path || a.name).toLowerCase() === key)) return;
      saveRules({ ...rules, enabled: true, apps: [...rules.apps, rule] });
    },
    [rules, saveRules]
  );

  const removeRule = useCallback(
    (idx: number) => saveRules({ ...rules, apps: rules.apps.filter((_, i) => i !== idx) }),
    [rules, saveRules]
  );

  const toggleRuleMatch = useCallback(
    (idx: number) =>
      saveRules({
        ...rules,
        apps: rules.apps.map((a, i) =>
          i === idx && a.path
            ? { ...a, match_mode: a.match_mode === "path" ? "name" : "path" }
            : a
        ),
      }),
    [rules, saveRules]
  );

  // App discovery: first scan on open, then silent refresh every 8 s while open
  // (каждый проход запускает PowerShell — раз в 3 с заметно грузил слабые ПК).
  const scanApps = useCallback(async (silent: boolean) => {
    if (!silent) setAppsLoading(true);
    try {
      setApps(await discoverApps());
    } catch {
      // manual entry still works
    } finally {
      if (!silent) setAppsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!pickerOpen) return;
    let active = true;
    let inFlight = true;
    void scanApps(apps.length > 0).finally(() => {
      inFlight = false;
    });
    const id = window.setInterval(async () => {
      if (!active || inFlight || !visibleRef.current) return;
      inFlight = true;
      try {
        const list = await discoverApps();
        if (active) setApps(list);
      } catch {
        // ignore
      } finally {
        inFlight = false;
      }
    }, 8000);
    return () => {
      active = false;
      window.clearInterval(id);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pickerOpen, scanApps]);

  // ───────── journal ─────────
  const loadJournal = useCallback(async (): Promise<JournalLine[]> => {
    let core: JournalLine[] = [];
    try {
      const lines = await readLogs();
      core = lines.map((l, i) => {
        const text = maskSensitive(l.text);
        return { key: `${l.source}-${i}`, source: l.source, level: detectLogLevel(l.text), text };
      });
    } catch {
      // ignore
    }
    const app = events.map((e) => ({ ...e, text: maskSensitive(e.text) }));
    return [...core, ...app];
  }, [events]);

  return {
    booting,
    subs,
    allServers,
    selectedServer,
    selectedId,
    setSelectedId,
    vpn,
    isConnected,
    isBusy,
    needsSwitch,
    tab,
    setTab,
    toasts,
    dismissToast,
    pushToast,
    pingMap,
    pingLoading,
    measurePing,
    theme,
    setTheme,
    snow,
    setSnow,
    subRefreshHours,
    setSubRefreshHours,
    rules,
    rulesActive,
    setRulesEnabled,
    setRulesMode,
    setBypassRu,
    addRule,
    removeRule,
    toggleRuleMatch,
    busyImport,
    refreshingSubId,
    importConfig,
    refreshSub,
    removeConnections,
    removeProvider,
    removeServer,
    toggleConnect,
    disconnect,
    visible,
    sessionSec,
    speed,
    history,
    totals,
    trafficOk,
    apps,
    appsLoading,
    pickerOpen,
    setPickerOpen,
    scanApps,
    loadJournal,
  };
}

export type Clonet = ReturnType<typeof useClonet>;
