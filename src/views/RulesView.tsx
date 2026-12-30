import { useEffect, useMemo, useState } from "react";
import { Check, Loader2, Lock, Plus, RefreshCw, Search, X } from "lucide-react";
import type { Clonet } from "../hooks/useClonet";
import type { AppRule, SplitTunnelMode } from "../types";
import { Dialog, Segmented, Toggle } from "../components/ui";
import { getAppIcons } from "../api";

const iconCache = new Map<string, string | null>();

function useAppIcons(paths: string[]) {
  const [, setTick] = useState(0);

  const missingKey = useMemo(() => {
    const uniq = new Set<string>();
    const missing: string[] = [];
    for (const raw of paths) {
      const p = raw.trim();
      if (!p) continue;
      const k = p.toLowerCase();
      if (iconCache.has(k) || uniq.has(k)) continue;
      uniq.add(k);
      missing.push(p);
    }
    return missing.join("\n");
  }, [paths]);

  useEffect(() => {
    if (!missingKey) return;
    const batch = missingKey.split("\n");
    let cancelled = false;
    void getAppIcons(batch)
      .then((map) => {
        for (const p of batch) {
          const k = p.toLowerCase();
          iconCache.set(k, map[k] ?? null);
        }
        if (!cancelled) setTick((t) => t + 1);
      })
      .catch(() => {
        for (const p of batch) {
          iconCache.set(p.toLowerCase(), null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [missingKey]);

  return (path: string): string | null => {
    const p = path.trim();
    if (!p) return null;
    return iconCache.get(p.toLowerCase()) ?? null;
  };
}

function AppIcon({ name, icon }: { name: string; icon?: string | null }) {
  if (icon) {
    return (
      <span className="app-icon has-img">
        <img src={icon} alt="" className="app-icon-img" />
      </span>
    );
  }
  return <span className="app-icon">{(name[0] || "A").toUpperCase()}</span>;
}

function shortPath(p: string): string {
  return p.length > 64 ? `${p.slice(0, 18)}…${p.slice(-40)}` : p;
}

function AppPicker({ c }: { c: Clonet }) {
  const [q, setQ] = useState("");

  const manual = useMemo<AppRule | null>(() => {
    const t = q.trim().replace(/^"+|"+$/g, "");
    if (!t) return null;
    if (t.includes("\\") || t.includes("/")) {
      const parts = t.split(/[\\/]/);
      return { name: parts[parts.length - 1] || t, path: t, match_mode: "path" };
    }
    return { name: t.toLowerCase().endsWith(".exe") ? t : `${t}.exe`, path: "", match_mode: "name" };
  }, [q]);

  const list = useMemo(() => {
    const t = q.trim().toLowerCase();
    return c.apps
      .filter(
        (a) =>
          !t ||
          a.label.toLowerCase().includes(t) ||
          a.name.toLowerCase().includes(t) ||
          a.path.toLowerCase().includes(t)
      )
      .slice(0, 80);
  }, [c.apps, q]);

  const listPaths = useMemo(() => list.map((a) => a.path), [list]);
  const getIcon = useAppIcons(listPaths);

  const running = list.filter((a) => a.running);
  const installed = list.filter((a) => !a.running);
  const added = (a: { path: string; name: string }) =>
    c.rules.apps.some((r) => (r.path || r.name).toLowerCase() === (a.path || a.name).toLowerCase());

  const row = (a: (typeof list)[number]) => {
    const has = added(a);
    return (
      <button
        key={a.path}
        type="button"
        className={`pick-row${has ? " added" : ""}`}
        onClick={() => !has && c.addRule({ name: a.name, path: a.path, match_mode: "path" })}
        disabled={has}
      >
        <AppIcon name={a.label} icon={getIcon(a.path)} />
        <span className="pick-text">
          <span className="pick-name">{a.label}</span>
          <span className="pick-path" title={a.path}>
            {shortPath(a.path)}
          </span>
        </span>
        {has ? (
          <span className="pick-state">
            <Check size={14} /> Добавлено
          </span>
        ) : (
          <span className="pick-state add">
            <Plus size={14} /> Добавить
          </span>
        )}
      </button>
    );
  };

  return (
    <Dialog
      title="Добавить приложение"
      subtitle="Список обновляется автоматически — запущенные программы сверху."
      onClose={() => c.setPickerOpen(false)}
      wide
    >
      <label className="search search-lg">
        <Search size={16} />
        <input
          autoFocus
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Название, имя файла или полный путь"
          spellCheck={false}
        />
        <button
          type="button"
          className="icon-btn"
          title="Обновить сейчас"
          onClick={() => void c.scanApps(false)}
        >
          <RefreshCw size={14} className={c.appsLoading ? "spin" : ""} />
        </button>
      </label>

      <div className="pick-list">
        {c.appsLoading && c.apps.length === 0 ? (
          <p className="empty">
            <Loader2 size={16} className="spin" /> Ищем приложения…
          </p>
        ) : (
          <>
            {manual && !list.some((a) => a.name.toLowerCase() === manual.name.toLowerCase()) && (
              <button
                type="button"
                className="pick-row manual"
                onClick={() => {
                  c.addRule(manual);
                  setQ("");
                }}
              >
                <AppIcon name={manual.name} />
                <span className="pick-text">
                  <span className="pick-name">{manual.name}</span>
                  <span className="pick-path">
                    {manual.path ? "Добавить по полному пути" : "Добавить по имени файла"}
                  </span>
                </span>
                <span className="pick-state add">
                  <Plus size={14} /> Добавить
                </span>
              </button>
            )}
            {running.length > 0 && <p className="pick-group">Запущены сейчас</p>}
            {running.map(row)}
            {installed.length > 0 && <p className="pick-group">Установлены</p>}
            {installed.map(row)}
            {list.length === 0 && !manual && <p className="empty">Ничего не найдено</p>}
          </>
        )}
      </div>
    </Dialog>
  );
}

export function RulesView({ c }: { c: Clonet }) {
  const locked = c.isConnected || c.isBusy;

  const resolvedRulePaths = useMemo(
    () =>
      c.rules.apps.map((r) => {
        if (r.path) return r.path;
        const lower = r.name.toLowerCase();
        return c.apps.find((a) => a.name.toLowerCase() === lower)?.path ?? "";
      }),
    [c.rules.apps, c.apps]
  );
  const getIcon = useAppIcons(resolvedRulePaths);

  return (
    <div className="view page">
      <header className="page-head">
        <h1>Правила</h1>
        <p>
          {c.rules.enabled && c.rules.apps.length > 0
            ? c.rules.mode === "bypass"
              ? `Весь трафик идёт через VPN, кроме выбранных приложений${c.rules.bypass_ru ? " и RU-сайтов" : ""}.`
              : `Выберите приложения, которые идут через VPN.${c.rules.bypass_ru ? " RU-сайты и всё остальное — напрямую." : " Всё остальное — напрямую."}`
            : c.rules.bypass_ru
              ? "RU-сайты, банки и российские IP идут напрямую; остальной трафик — через VPN."
              : "Настройте исключения для российских сайтов и отдельных приложений."}
        </p>
      </header>

      {locked && (
        <div className="notice">
          <Lock size={15} />
          <span>Правила можно менять только при отключённом VPN.</span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void c.disconnect()}
            disabled={c.isBusy}
          >
            Отключить
          </button>
        </div>
      )}

      <div className={`rules-stack${locked ? " locked" : ""}`}>
        <section className="card list-card">
          <div className="row-item">
            <div className="row-copy">
              <h2>RU-сайты и банки напрямую</h2>
              <p>
                Домены .ru / .рф, российские банки, Госуслуги и RU-IP идут в обход VPN (базы
                sing-geosite и sing-geoip).
              </p>
            </div>
            <Toggle
              label="RU-сайты и банки напрямую"
              checked={c.rules.bypass_ru}
              onChange={c.setBypassRu}
              disabled={locked}
            />
          </div>
        </section>

        <section className="card list-card">
          <div className="row-item">
            <div className="row-copy">
              <h2>Раздельное туннелирование</h2>
              <p>Работает для всех протоколов (VLESS, Trojan, SS, VMess, Hy2, TUIC, AmneziaWG).</p>
            </div>
            <Toggle
              label="Раздельное туннелирование"
              checked={c.rules.enabled}
              onChange={c.setRulesEnabled}
              disabled={locked}
            />
          </div>
          <div className="row-item">
            <div className="row-copy">
              <h2>Режим маршрутизации</h2>
              <p>
                {c.rules.mode === "bypass"
                  ? "Выбранные приложения идут напрямую в интернет."
                  : "Через VPN идут только выбранные приложения."}
              </p>
            </div>
            <div className={locked ? "is-disabled" : undefined}>
              <Segmented<SplitTunnelMode>
                label="Режим маршрутизации"
                value={c.rules.mode}
                onChange={(m) => !locked && c.setRulesMode(m)}
                options={[
                  { value: "only_proxy", label: "Только выбранные" },
                  { value: "bypass", label: "Кроме выбранных" },
                ]}
              />
            </div>
          </div>
        </section>

        <section className="card list-card">
          <header className="card-head">
            <div>
              <h2>
                {c.rules.mode === "bypass"
                  ? "Приложения напрямую (в обход VPN)"
                  : "Приложения через VPN"}
              </h2>
              <p className="muted">
                {c.rules.apps.length === 0 ? "Список пуст" : `Выбрано: ${c.rules.apps.length}`}
              </p>
            </div>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => c.setPickerOpen(true)}
              disabled={locked}
            >
              <Plus size={14} /> Добавить
            </button>
          </header>

          {c.rules.apps.length === 0 ? (
            <p className="empty">
              {c.rules.enabled
                ? "Пока ничего не выбрано — через VPN идёт весь трафик."
                : c.rules.mode === "bypass"
                  ? "Добавьте приложения для прямого доступа и включите переключатель выше."
                  : "Добавьте приложения, которым нужен VPN, и включите переключатель выше."}
            </p>
          ) : (
            <ul className="rule-list">
              {c.rules.apps.map((r, idx) => (
                <li key={`${r.path || r.name}-${idx}`}>
                  <AppIcon name={r.name} icon={getIcon(resolvedRulePaths[idx] ?? "")} />
                  <span className="pick-text">
                    <span className="pick-name">{r.name}</span>
                    <span className="pick-path" title={r.path}>
                      {r.path ? shortPath(r.path) : "Любой файл с таким именем"}
                    </span>
                  </span>
                  {r.path && (
                    <button
                      type="button"
                      className="chip-btn"
                      onClick={() => c.toggleRuleMatch(idx)}
                      disabled={locked}
                      title="Как искать процесс"
                    >
                      {r.match_mode === "path" ? "По пути" : "По имени"}
                    </button>
                  )}
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label={`Убрать ${r.name}`}
                    onClick={() => c.removeRule(idx)}
                    disabled={locked}
                  >
                    <X size={15} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {c.pickerOpen && <AppPicker c={c} />}
    </div>
  );
}
