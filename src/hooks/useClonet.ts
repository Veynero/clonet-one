import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  clearSavedSubscription,
  connectVpn,
  disconnectVpn,
  discoverApps,
  fetchSubscription,
  getTraffic,
  getVpnStatus,
  importManualConfig,
  loadSavedSubscription,
  onVpnStatusChanged,
  pingActiveTunnel,
  readLogs,
} from "../api";
import { detectLogLevel, maskSensitive, type LogLevel } from "../lib/format";
import type {
  AppRule,
  DiscoveredApp,
  ServerProfile,
  SplitTunnelConfig,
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
  apps: AppRule[];
}

const RULES_KEY = "clonet_rules_v2";
const SPEED_HISTORY = 48;

function loadRules(): RulesState {
  try {
    const v2 = localStorage.getItem(RULES_KEY);
    if (v2) {
      const p = JSON.parse(v2) as Partial<RulesState>;
      return { enabled: Boolean(p.enabled), apps: Array.isArray(p.apps) ? p.apps : [] };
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
      return { enabled: Boolean(p.enabled), apps };
    }
  } catch {
    // ignore corrupted storage
  }
  return { enabled: false, apps: [] };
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
  const [sub, setSub] = useState<SubscriptionInfo | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [vpn, setVpn] = useState<VpnStatus>(IDLE);
  const [tab, setTab] = useState<Tab>("home");
  const [busyImport, setBusyImport] = useState(false);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [pingMap, setPingMap] = useState<Record<string, number | null>>({});
  const [pingLoading, setPingLoading] = useState(false);
  const [theme, setThemeState] = useState<ThemeMode>(loadTheme);
  const [snow, setSnowState] = useState<boolean>(loadSnow);
  const [rules, setRules] = useState<RulesState>(loadRules);
  const [now, setNow] = useState(() => Date.now());
  const [connectedAt, setConnectedAt] = useState<number | null>(null);
  const [events, setEvents] = useState<JournalLine[]>([]);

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
    setEvents((prev) =>
      [...prev, { key: `app-${ts}-${prev.length}`, source: "app", level, text, ts }].slice(-200)
    );
  }, []);

  // ───────── boot ─────────
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    (async () => {
      try {
        const [saved, status] = await Promise.all([loadSavedSubscription(), getVpnStatus()]);
        setVpn(status);
        if (status.state === "connected") setConnectedAt(Date.now());
        if (saved) {
          setSub(saved);
          setSelectedId(status.active_server_id ?? saved.servers[0]?.id ?? null);
        }
        unlisten = await onVpnStatusChanged((next) => setVpn(next));
      } catch (err) {
        pushToast("error", String(err));
      } finally {
        setBooting(false);
      }
    })();
    return () => unlisten?.();
  }, [pushToast]);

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

  // Pause CSS animations while the window is hidden to the tray.
  useEffect(() => {
    const sync = () => document.body.classList.toggle("is-hidden", document.hidden);
    sync();
    document.addEventListener("visibilitychange", sync);
    return () => document.removeEventListener("visibilitychange", sync);
  }, []);

  // ───────── connection lifecycle ─────────
  const prevState = useRef(vpn.state);
  useEffect(() => {
    const before = prevState.current;
    prevState.current = vpn.state;
    if (before === vpn.state) return;
    if (vpn.state === "connected") {
      setConnectedAt(Date.now());
      lastSample.current = null;
      baseSample.current = null;
      setHistory(Array(SPEED_HISTORY).fill(0));
      setTotals({ down: 0, up: 0 });
      setSpeed({ down: 0, up: 0 });
      logEvent("info", `Подключено: ${vpn.active_server_name ?? "—"}`);
    } else if (before === "connected") {
      setConnectedAt(null);
      setSpeed({ down: 0, up: 0 });
      logEvent("info", "Отключено");
    } else if (vpn.state === "error" && vpn.message) {
      logEvent("error", vpn.message);
    }
  }, [vpn.state, vpn.active_server_name, vpn.message, logEvent]);

  // 1 Hz clock + real traffic counters, only while connected and visible.
  useEffect(() => {
    if (!isConnected) return;
    let stopped = false;
    const tick = async () => {
      if (stopped || document.hidden) return;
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
  const selectedServer: ServerProfile | null = useMemo(() => {
    if (!sub || sub.servers.length === 0) return null;
    return sub.servers.find((s) => s.id === selectedId) ?? sub.servers[0];
  }, [sub, selectedId]);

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

  const toggleConnect = useCallback(async () => {
    if (!selectedServer || isBusy) return;
    if (isConnected && !needsSwitch) {
      setVpn((p) => ({ ...p, state: "disconnecting" }));
      try {
        setVpn(await disconnectVpn());
      } catch (err) {
        setVpn((p) => ({ ...p, state: "error", message: String(err) }));
        pushToast("error", String(err));
      }
      return;
    }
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
        mode: "only_proxy",
        apps: rules.apps,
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
      setVpn({ ...IDLE, state: "error", message: String(err) });
      pushToast("error", String(err));
    }
  }, [selectedServer, isBusy, isConnected, needsSwitch, rules, pushToast, logEvent]);

  const importConfig = useCallback(
    async (raw: string, title?: string): Promise<boolean> => {
      const text = raw.trim();
      if (!text) {
        pushToast("error", "Вставьте ссылку, ключ или выберите файл .conf");
        return false;
      }
      setBusyImport(true);
      try {
        const info =
          text.startsWith("http://") || text.startsWith("https://")
            ? await fetchSubscription(text)
            : await importManualConfig(text, title);
        setSub(info);
        setSelectedId((cur) =>
          cur && info.servers.some((s) => s.id === cur) ? cur : (info.servers[0]?.id ?? null)
        );
        setPingMap({});
        logEvent("info", `Добавлено локаций: ${info.servers.length}`);
        pushToast("success", `Добавлено локаций: ${info.servers.length}`);
        return true;
      } catch (err) {
        pushToast("error", String(err));
        logEvent("error", String(err));
        return false;
      } finally {
        setBusyImport(false);
      }
    },
    [pushToast, logEvent]
  );

  const refreshSub = useCallback(async () => {
    if (!sub || busyImport) return;
    setBusyImport(true);
    try {
      const info = await fetchSubscription(sub.url);
      setSub(info);
      setSelectedId((cur) =>
        cur && info.servers.some((s) => s.id === cur) ? cur : (info.servers[0]?.id ?? null)
      );
      pushToast("success", "Подписка обновлена");
      logEvent("info", "Подписка обновлена");
    } catch (err) {
      pushToast("error", String(err));
    } finally {
      setBusyImport(false);
    }
  }, [sub, busyImport, pushToast, logEvent]);

  const removeConnections = useCallback(async () => {
    try {
      if (isConnected) await disconnectVpn();
      await clearSavedSubscription();
    } catch (err) {
      pushToast("error", String(err));
    }
    setVpn(IDLE);
    setSub(null);
    setSelectedId(null);
    setPingMap({});
    logEvent("info", "Подключения удалены");
  }, [isConnected, pushToast, logEvent]);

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

  const addRule = useCallback(
    (rule: AppRule) => {
      const key = (rule.path || rule.name).toLowerCase();
      if (rules.apps.some((a) => (a.path || a.name).toLowerCase() === key)) return;
      saveRules({ enabled: true, apps: [...rules.apps, rule] });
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

  // App discovery: first scan on open, then silent refresh every 3 s while open.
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
    let inFlight = false;
    void scanApps(apps.length > 0);
    const id = window.setInterval(async () => {
      if (!active || inFlight || document.hidden) return;
      inFlight = true;
      try {
        const list = await discoverApps();
        if (active) setApps(list);
      } catch {
        // ignore
      } finally {
        inFlight = false;
      }
    }, 3000);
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
    sub,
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
    rules,
    rulesActive,
    setRulesEnabled,
    addRule,
    removeRule,
    toggleRuleMatch,
    busyImport,
    importConfig,
    refreshSub,
    removeConnections,
    toggleConnect,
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
