import { useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronDown,
  Clipboard,
  FileUp,
  Loader2,
  RefreshCw,
  Search,
  SlidersHorizontal,
} from "lucide-react";
import type { Clonet } from "../hooks/useClonet";
import type { ProtocolType, ServerProfile, SubscriptionInfo } from "../types";
import { Flag } from "../components/Flag";
import { ClonetMark, ProtocolBadge } from "../components/ui";
import { formatSpeed, formatTimer, plural, splitServerName } from "../lib/format";
import { WindowControls } from "../App";
import { getExternalIp } from "../api";

type Filter = "all" | ProtocolType;

function PingValue({ ms, loading }: { ms: number | null | undefined; loading: boolean }) {
  if (loading) return <Loader2 size={13} className="spin muted" />;
  if (ms === null || ms === undefined) return <span className="rtt none">—</span>;
  return <span className={`rtt${ms < 100 ? " good" : ""}`}>{ms}&nbsp;мс</span>;
}

function EmptyStart({ c }: { c: Clonet }) {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    let dc = 0;
    const onPaste = (e: ClipboardEvent) => {
      const text = e.clipboardData?.getData("text");
      if (text && text.trim()) {
        e.preventDefault();
        if (!c.busyImport) void c.importConfig(text);
      }
    };
    const onEnter = (e: DragEvent) => {
      e.preventDefault();
      dc++;
      setDragging(true);
    };
    const onLeave = () => {
      if (--dc <= 0) {
        dc = 0;
        setDragging(false);
      }
    };
    const onOver = (e: DragEvent) => e.preventDefault();
    const onDrop = (e: DragEvent) => {
      e.preventDefault();
      dc = 0;
      setDragging(false);
      const file = e.dataTransfer?.files?.[0];
      if (file) {
        const reader = new FileReader();
        reader.onload = () => {
          const body = typeof reader.result === "string" ? reader.result : "";
          if (body.trim()) void c.importConfig(body, file.name.replace(/\.[^.]+$/, ""));
        };
        reader.readAsText(file);
        return;
      }
      const text = e.dataTransfer?.getData("text");
      if (text && text.trim()) void c.importConfig(text);
    };
    window.addEventListener("paste", onPaste);
    window.addEventListener("dragenter", onEnter);
    window.addEventListener("dragleave", onLeave);
    window.addEventListener("dragover", onOver);
    window.addEventListener("drop", onDrop);
    return () => {
      window.removeEventListener("paste", onPaste);
      window.removeEventListener("dragenter", onEnter);
      window.removeEventListener("dragleave", onLeave);
      window.removeEventListener("dragover", onOver);
      window.removeEventListener("drop", onDrop);
    };
  }, [c]);

  async function pasteFromClipboard() {
    try {
      const clip = await navigator.clipboard.readText();
      if (clip && clip.trim()) {
        await c.importConfig(clip);
      } else {
        c.pushToast("info", "Буфер обмена пуст — скопируйте ключ или ссылку");
      }
    } catch {
      c.pushToast("info", "Нажмите Ctrl+V прямо в окне — формат определится сам");
    }
  }

  function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const body = typeof reader.result === "string" ? reader.result : "";
      if (body.trim()) void c.importConfig(body, file.name.replace(/\.[^.]+$/, ""));
    };
    reader.readAsText(file);
  }

  return (
    <div className="start-screen">
      <div className="start-stage">
        <header className="start-top" data-tauri-drag-region>
          <ClonetMark size={26} />
          <div className="start-top-right">
            <button
              type="button"
              className="start-gear"
              aria-label="Настройки"
              title="Настройки"
              onClick={() => c.setTab("settings")}
            >
              <SlidersHorizontal size={17} />
            </button>
            <WindowControls />
          </div>
        </header>

        <div className="start-body">
          <h1>Вставь любой ключ</h1>
          <p>Подписка, VLESS, Trojan, SS, VMess, Hysteria2, AmneziaWG или .conf.</p>
          <div className="start-actions">
            <button
              type="button"
              className="btn-oled-pri"
              disabled={c.busyImport}
              onClick={() => void pasteFromClipboard()}
            >
              {c.busyImport ? <Loader2 size={17} className="spin" /> : <Clipboard size={17} />}
              Вставить из буфера
            </button>
            <button
              type="button"
              className="btn-oled-sec"
              disabled={c.busyImport}
              onClick={() => fileRef.current?.click()}
            >
              <FileUp size={17} />
              Выбрать файл
            </button>
          </div>
          <div className="start-hint">
            или нажми <kbd>Ctrl</kbd> + <kbd>V</kbd> / перетащи файл в окно
          </div>
        </div>

        <footer className="start-foot">
          <span />
          <span>powered by Veynero</span>
        </footer>

        <input ref={fileRef} type="file" accept=".conf,.json,.txt,.vpn" hidden onChange={onFile} />
        {dragging && <div className="drop-overlay">Отпускай</div>}
      </div>
    </div>
  );
}

export function HomeView({ c }: { c: Clonet }) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [provFilter, setProvFilter] = useState<string>("all");
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [ipShown, setIpShown] = useState(false);
  const [ipText, setIpText] = useState<string | null>(null);
  const [ctx, setCtx] = useState<{ x: number; y: number; server: ServerProfile } | null>(null);

  useEffect(() => {
    if (!ctx) return;
    const close = () => setCtx(null);
    window.addEventListener("click", close);
    window.addEventListener("keydown", close);
    return () => {
      window.removeEventListener("click", close);
      window.removeEventListener("keydown", close);
    };
  }, [ctx]);

  useEffect(() => {
    if (!c.isConnected) {
      setIpShown(false);
      setIpText(null);
    }
  }, [c.isConnected]);

  // Reset provider filter if the selected provider was deleted.
  useEffect(() => {
    if (provFilter !== "all" && !c.subs.some((s) => s.id === provFilter)) {
      setProvFilter("all");
    }
  }, [c.subs, provFilter]);

  const servers = c.allServers;

  const filterOptions = useMemo(() => {
    const present = new Set(servers.map((s) => s.protocol));
    const opts: [Filter, string][] = [["all", "Все"]];
    const order: [ProtocolType, string][] = [
      ["vless", "VLESS"],
      ["amneziawg", "AWG"],
      ["trojan", "Trojan"],
      ["shadowsocks", "SS"],
      ["vmess", "VMess"],
      ["hysteria2", "Hy2"],
      ["tuic", "TUIC"],
    ];
    for (const [proto, label] of order) {
      if (present.has(proto)) opts.push([proto, label]);
    }
    return opts;
  }, [servers]);

  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    const matchServer = (s: ServerProfile) =>
      (filter === "all" || s.protocol === filter) &&
      (!q ||
        s.name.toLowerCase().includes(q) ||
        s.country.toLowerCase().includes(q) ||
        (s.provider_title ?? "").toLowerCase().includes(q));

    const activeSubs: SubscriptionInfo[] =
      provFilter === "all" ? c.subs : c.subs.filter((p) => p.id === provFilter);

    return activeSubs
      .map((provider) => ({
        provider,
        items: provider.servers.filter(matchServer),
      }))
      .filter((g) => g.items.length > 0);
  }, [c.subs, query, filter, provFilter]);

  if (servers.length === 0) {
    return <EmptyStart c={c} />;
  }

  const s = c.selectedServer;
  const unsupportedReason = s?.unsupported_reason ?? null;
  const { title, note } = s ? splitServerName(s.name) : { title: "—", note: null };
  const state = c.vpn.state;
  const status =
    state === "connected"
      ? "ПОДКЛЮЧЕНО"
      : state === "connecting"
        ? "ПОДКЛЮЧЕНИЕ"
        : state === "disconnecting"
          ? "ОТКЛЮЧЕНИЕ"
          : state === "error"
            ? "ОШИБКА"
            : "НЕ ПОДКЛЮЧЕНО";

  const dl = formatSpeed(c.speed.down);
  const ul = formatSpeed(c.speed.up);
  const cta = unsupportedReason
    ? "Не поддерживается"
    : c.needsSwitch
      ? "Переключиться"
      : c.isConnected
        ? "Отключить"
        : c.isBusy
          ? state === "disconnecting"
            ? "Отключаюсь…"
            : "Подключаюсь…"
          : "Подключиться";

  async function toggleIp() {
    if (ipShown) {
      setIpShown(false);
      return;
    }
    setIpShown(true);
    if (ipText) return;
    setIpText("…");
    try {
      setIpText(await getExternalIp());
    } catch {
      setIpText(null);
      setIpShown(false);
      c.pushToast("error", "Не удалось узнать внешний IP");
    }
  }

  const ruleCount = c.rules.apps.length;
  const ruleWord = plural(ruleCount, "приложение", "приложения", "приложений");

  return (
    <div className="view home-oled">
      <section className={`oled-hero state-${state}`} aria-live="polite">
        <div className="eyebrow-oled">
          <span className={`s-dot${c.isConnected ? " ok" : state === "error" ? " err" : ""}`} />
          <span>{status}</span>
        </div>

        <h1 className="hero-country">{title}</h1>

        <div className="hero-meta">
          {s && (
            <ProtocolBadge
              protocol={s.protocol}
              transport={s.transport}
              unsupported={Boolean(unsupportedReason)}
            />
          )}
          <span>{note || s?.provider_title || "Clonet One"}</span>
        </div>

        {unsupportedReason && (
          <div className="hero-unsupported-note" role="note">
            {unsupportedReason}
          </div>
        )}

        <button
          type="button"
          className={`oled-cta${c.isConnected && !c.needsSwitch && !unsupportedReason ? " is-stop" : ""}${c.isBusy ? " is-busy" : ""}`}
          onClick={() => void c.toggleConnect()}
          disabled={!s || c.isBusy || Boolean(unsupportedReason)}
        >
          {c.isBusy && <span className="cta-spin" aria-hidden="true" />}
          {cta}
        </button>

        {c.needsSwitch && (
          <button type="button" className="route-link" onClick={() => void c.disconnect()}>
            <span>
              Сейчас: <b>{c.vpn.active_server_name ?? "другой сервер"}</b> · отключить
            </span>
          </button>
        )}

        <button
          type="button"
          className="route-link"
          onClick={() => c.setTab("rules")}
          title="Открыть правила маршрутизации"
        >
          <span>
            {c.rulesActive ? (
              c.rules.mode === "bypass" ? (
                <>
                  <b>Весь трафик</b> → VPN · кроме{" "}
                  <b>
                    {ruleCount} {ruleWord}
                    {c.rules.bypass_ru ? " и RU" : ""}
                  </b>
                </>
              ) : (
                <>
                  <b>
                    {ruleCount} {ruleWord}
                  </b>{" "}
                  → VPN · {c.rules.bypass_ru ? "RU и остальное напрямую" : "остальное напрямую"}
                </>
              )
            ) : c.rules.bypass_ru ? (
              <>
                <b>Весь трафик</b> → VPN · <b>RU-сайты напрямую</b>
              </>
            ) : (
              <>
                <b>Весь трафик</b> → VPN · настроить правила
              </>
            )}
          </span>
          <span className="rl-arr">→</span>
        </button>

        <div className={`oled-metrics${c.isConnected ? " on" : ""}`}>
          <div className="m-item">
            <small>Загрузка</small>
            <b>{c.isConnected && c.trafficOk ? `${dl.value} ${dl.unit}` : "—"}</b>
          </div>
          <div className="m-item">
            <small>Отдача</small>
            <b>{c.isConnected && c.trafficOk ? `${ul.value} ${ul.unit}` : "—"}</b>
          </div>
          <div className="m-item">
            <small>Сессия</small>
            <b>{c.isConnected ? formatTimer(c.sessionSec) : "—"}</b>
          </div>
          <div className="m-item">
            <small>Внешний IP</small>
            <button
              type="button"
              className="ip-chip"
              onClick={() => void toggleIp()}
              title="Показать / скрыть внешний IP"
            >
              {ipShown ? (ipText ?? "…") : "••••••"}
            </button>
          </div>
        </div>
      </section>

      <section className="oled-locs">
        <header className="oled-locs-head">
          <h2>Локации</h2>
          <div className="oled-filters">
            {filterOptions.map(([val, label]) => (
              <button
                key={val}
                type="button"
                className={`oled-pill${filter === val ? " on" : ""}`}
                onClick={() => setFilter(val)}
              >
                {label}
              </button>
            ))}
            <button
              type="button"
              className="ping-btn"
              onClick={() => void c.measurePing()}
              disabled={!c.isConnected || c.pingLoading}
              title={
                c.isConnected
                  ? "Измерить задержку заново"
                  : "Сначала подключитесь для замера задержки"
              }
            >
              <RefreshCw size={13} className={c.pingLoading ? "spin" : ""} />
            </button>
          </div>
        </header>

        {c.subs.length > 1 && (
          <div className="oled-prov-strip" role="tablist" aria-label="Провайдеры">
            <button
              type="button"
              className={`oled-prov-pill${provFilter === "all" ? " on" : ""}`}
              onClick={() => setProvFilter("all")}
            >
              Все <span className="cnt">{servers.length}</span>
            </button>
            {c.subs.map((p) => (
              <button
                key={p.id}
                type="button"
                className={`oled-prov-pill${provFilter === p.id ? " on" : ""}`}
                onClick={() => setProvFilter(p.id)}
              >
                <span>{p.title}</span>
                <span className="cnt">{p.servers.length}</span>
              </button>
            ))}
          </div>
        )}

        <label className="oled-search">
          <Search size={14} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Поиск локации, страны или провайдера"
            spellCheck={false}
          />
        </label>

        <div className="oled-loc-list">
          {groups.length === 0 ? (
            <p className="empty">Ничего не найдено</p>
          ) : (
            groups.map(({ provider, items }) => {
              const isCollapsed = Boolean(collapsed[provider.id]);

              return (
                <div key={provider.id} className="oled-grp-block">
                  <button
                    type="button"
                    className={`oled-grp-btn${isCollapsed ? " collapsed" : ""}`}
                    onClick={() =>
                      setCollapsed((prev) => ({ ...prev, [provider.id]: !prev[provider.id] }))
                    }
                  >
                    <span className="oled-grp-left">
                      <ChevronDown size={13} className="oled-grp-chev" />
                      <span>{provider.title}</span>
                    </span>
                    <span className="oled-grp-stats">
                      {`${items.length} ${plural(items.length, "узел", "узла", "узлов")}`}
                    </span>
                  </button>

                  {!isCollapsed &&
                    items.map((server) => {
                      const parts = splitServerName(server.name);
                      const selected = c.selectedServer?.id === server.id;
                      const isActive = c.isConnected && c.vpn.active_server_id === server.id;
                      const isUnsupported = Boolean(server.unsupported_reason);
                      return (
                        <button
                          key={server.id}
                          type="button"
                          className={`oled-loc-row compact${selected ? " sel" : ""}${isUnsupported ? " is-unsupported" : ""}`}
                          title={server.unsupported_reason ?? server.name}
                          onClick={() => c.setSelectedId(server.id)}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            setCtx({ x: e.clientX, y: e.clientY, server });
                          }}
                        >
                          <Flag name={server.name} size={20} />
                          <span className="oled-loc-inline">
                            <span className="oled-loc-name">{parts.title}</span>
                            {isActive && <span className="loc-active-dot" title="Активен" />}
                            <ProtocolBadge
                              protocol={server.protocol}
                              transport={server.transport}
                              unsupported={isUnsupported}
                            />
                            {parts.note && <span className="oled-loc-note">{parts.note}</span>}
                          </span>
                          {isUnsupported ? (
                            <span className="unsupported-tag">Не поддерживается</span>
                          ) : (
                            <PingValue
                              ms={c.pingMap[server.id]}
                              loading={c.pingLoading && c.vpn.active_server_id === server.id}
                            />
                          )}
                        </button>
                      );
                    })}
                </div>
              );
            })
          )}
        </div>
      </section>

      {ctx && (
        <div
          className="srv-ctx"
          role="menu"
          style={{
            left: Math.min(ctx.x, window.innerWidth - 190),
            top: Math.min(ctx.y, window.innerHeight - 190),
          }}
        >
          <button
            type="button"
            onClick={() => {
              c.setSelectedId(ctx.server.id);
              setCtx(null);
            }}
          >
            Выбрать
          </button>
          <button
            type="button"
            disabled={!c.isConnected}
            onClick={() => {
              void c.measurePing();
              setCtx(null);
            }}
          >
            Измерить пинг
          </button>
          <button
            type="button"
            onClick={() => {
              c.setTab("connections");
              setCtx(null);
            }}
          >
            Управление подписками
          </button>
          {ctx.server.manual && (
            <>
              <div className="srv-ctx-sep" />
              <button
                type="button"
                className="danger"
                disabled={c.isBusy}
                onClick={() => {
                  const target = ctx.server;
                  setCtx(null);
                  void c.removeServer(target);
                }}
              >
                Удалить
              </button>
            </>
          )}
        </div>
      )}
    </div>
  );
}
