import { useCallback, useEffect, useMemo, useState } from "react";
import { Copy, ExternalLink, FileText, LogOut, RefreshCw } from "lucide-react";
import type { Clonet, JournalLine } from "../hooks/useClonet";
import { Dialog, Segmented, Toggle } from "../components/ui";
import {
  checkUpdate,
  getAutostart,
  openExternal,
  quitApp,
  REPO_URL,
  setAutostart,
  SUPPORT_URL,
} from "../api";
import type { AutostartState } from "../types";
import { formatClock, type LogLevel } from "../lib/format";

export const APP_VERSION = "0.5.0";

type Level = "all" | "warn" | "error";

function Journal({ c, onClose }: { c: Clonet; onClose: () => void }) {
  const [lines, setLines] = useState<JournalLine[]>([]);
  const [level, setLevel] = useState<Level>("all");
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setLines(await c.loadJournal());
    setLoading(false);
  }, [c]);

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const rank: Record<LogLevel, number> = { debug: 0, info: 1, warn: 2, error: 3 };
  const shown = useMemo(
    () =>
      lines.filter((l) =>
        level === "all" ? true : level === "warn" ? rank[l.level] >= 2 : l.level === "error"
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [lines, level]
  );

  async function copyAll() {
    const text = shown
      .map((l) => `${l.ts ? formatClock(l.ts) : "        "} [${l.source}] ${l.text}`)
      .join("\n");
    try {
      await navigator.clipboard.writeText(
        `Clonet One ${APP_VERSION}\n— ключи, UUID, IP и токены скрыты —\n\n${text}`
      );
    } catch {
      c.pushToast("error", "Не удалось скопировать");
      return;
    }
    c.pushToast("success", "Журнал скопирован — ключи и IP скрыты");
  }

  return (
    <Dialog
      title="Журнал"
      subtitle="Ключи, UUID, IP-адреса и токены скрываются автоматически."
      onClose={onClose}
      wide
      footer={
        <>
          <Segmented<Level>
            label="Уровень"
            value={level}
            onChange={setLevel}
            options={[
              { value: "all", label: "Все" },
              { value: "warn", label: "Важные" },
              { value: "error", label: "Ошибки" },
            ]}
          />
          <span className="grow" />
          <button type="button" className="btn btn-ghost" onClick={() => void load()}>
            <RefreshCw size={14} className={loading ? "spin" : ""} /> Обновить
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void copyAll()}>
            <Copy size={14} /> Скопировать
          </button>
        </>
      }
    >
      <div className="journal">
        {shown.length === 0 ? (
          <p className="empty">Записей пока нет.</p>
        ) : (
          shown.map((l) => (
            <div key={l.key} className={`log-line lvl-${l.level}`}>
              <span className="log-time">{l.ts ? formatClock(l.ts) : ""}</span>
              <span className="log-src">{l.source}</span>
              <span className="log-text">{l.text}</span>
            </div>
          ))
        )}
      </div>
    </Dialog>
  );
}

export function SettingsView({ c }: { c: Clonet }) {
  const [journalOpen, setJournalOpen] = useState(false);
  const [checking, setChecking] = useState(false);
  const [autostart, setAutostartState] = useState<AutostartState>({
    enabled: false,
    minimized: true,
  });
  const [autostartBusy, setAutostartBusy] = useState(false);

  useEffect(() => {
    let gone = false;
    void getAutostart()
      .then((s) => {
        if (!gone) setAutostartState(s);
      })
      .catch(() => {
        // ignore on boot
      });
    return () => {
      gone = true;
    };
  }, []);

  async function applyAutostart(enabled: boolean, minimized: boolean) {
    if (autostartBusy) return;
    setAutostartBusy(true);
    try {
      const next = await setAutostart(enabled, minimized);
      setAutostartState(next);
    } catch (err) {
      c.pushToast("error", String(err));
    } finally {
      setAutostartBusy(false);
    }
  }

  async function onCheckUpdates() {
    if (checking) return;
    setChecking(true);
    try {
      const res = await checkUpdate();
      if (res) {
        window.dispatchEvent(new CustomEvent("clonet-update-found", { detail: res }));
      } else {
        c.pushToast("success", `У вас последняя версия (${APP_VERSION})`);
      }
    } catch (err) {
      c.pushToast("error", String(err));
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="view page oled-settings">
      <header className="page-head">
        <h1>Настройки</h1>
      </header>

      <section className="card list-card">
        <div className="row-item">
          <div className="row-copy">
            <h2>Запускать с Windows</h2>
          </div>
          <Toggle
            checked={autostart.enabled}
            onChange={(next) => void applyAutostart(next, next ? autostart.minimized : true)}
            disabled={autostartBusy}
            label="Запускать с Windows"
          />
        </div>
        {autostart.enabled && (
          <div className="row-item">
            <div className="row-copy">
              <h2>Сворачивать в трей при запуске</h2>
            </div>
            <Toggle
              checked={autostart.minimized}
              onChange={(next) => void applyAutostart(true, next)}
              disabled={autostartBusy}
              label="Сворачивать в трей при запуске"
            />
          </div>
        )}
        <div className="row-item">
          <div className="row-copy">
            <h2>Падающий снег</h2>
          </div>
          <Toggle checked={c.snow} onChange={c.setSnow} label="Падающий снег" />
        </div>
        <div className="row-item">
          <div className="row-copy">
            <h2>Журнал диагностики</h2>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setJournalOpen(true)}
          >
            <FileText size={14} /> Открыть
          </button>
        </div>
        <div className="row-item">
          <div className="row-copy">
            <h2>Поддержка</h2>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void openExternal(SUPPORT_URL)}
          >
            <ExternalLink size={14} /> Telegram
          </button>
        </div>
        <div className="row-item">
          <div className="row-copy">
            <h2>Обновления</h2>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void onCheckUpdates()}
            disabled={checking}
          >
            <RefreshCw size={14} className={checking ? "spin" : ""} /> Проверить
          </button>
        </div>
        <div className="row-item">
          <div className="row-copy">
            <h2>Clonet One {APP_VERSION}</h2>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void openExternal(REPO_URL)}
          >
            <ExternalLink size={14} /> GitHub
          </button>
        </div>
        <div className="row-item">
          <div className="row-copy">
            <h2>Выйти из Clonet One</h2>
          </div>
          <button type="button" className="btn btn-danger-soft btn-sm" onClick={() => void quitApp()}>
            <LogOut size={14} /> Выйти
          </button>
        </div>
      </section>

      <footer className="oled-powered">powered by Veynero</footer>

      {journalOpen && <Journal c={c} onClose={() => setJournalOpen(false)} />}
    </div>
  );
}
