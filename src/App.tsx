import {
  Layers,
  Minus,
  Route,
  Settings,
  Shield,
  X,
  AlertCircle,
  CheckCircle2,
} from "lucide-react";
import { useClonet, type Tab } from "./hooks/useClonet";
import { ClonetMark } from "./components/ui";
import { FlagSky } from "./components/FlagSky";
import { SnowCanvas } from "./components/SnowCanvas";
import { UpdateBar } from "./components/UpdateBar";
import { windowControls } from "./api";
import { HomeView } from "./views/HomeView";
import { ConnectionsView } from "./views/ConnectionsView";
import { RulesView } from "./views/RulesView";
import { SettingsView, APP_VERSION } from "./views/SettingsView";

const NAV: { id: Tab; label: string; icon: typeof Shield }[] = [
  { id: "home", label: "Главная", icon: Shield },
  { id: "connections", label: "Подключения", icon: Layers },
  { id: "rules", label: "Правила", icon: Route },
  { id: "settings", label: "Настройки", icon: Settings },
];

export function WindowControls() {
  return (
    <div className="win-controls">
      <button type="button" aria-label="Свернуть" onClick={() => void windowControls.minimize()}>
        <Minus size={15} />
      </button>
      <button
        type="button"
        className="close"
        aria-label="Скрыть в трей"
        onClick={() => void windowControls.hide()}
      >
        <X size={16} />
      </button>
    </div>
  );
}

export default function App() {
  const c = useClonet();

  if (c.booting) {
    return (
      <div className="boot" aria-label="Загрузка">
        <ClonetMark size={36} />
      </div>
    );
  }

  const isEmpty = !c.sub || c.sub.servers.length === 0;
  const fullStart = isEmpty && c.tab === "home";

  const stateLabel =
    c.vpn.state === "connected"
      ? "Защищено"
      : c.vpn.state === "connecting"
        ? "Подключение…"
        : c.vpn.state === "disconnecting"
          ? "Отключение…"
          : c.vpn.state === "error"
            ? "Ошибка"
            : "Отключено";

  return (
    <div className={`shell${fullStart ? " is-empty" : ""}${c.isConnected ? " is-connected" : ""}`}>
      <FlagSky
        name={c.selectedServer?.name ?? ""}
        visible={!fullStart && c.tab === "home"}
        connected={c.isConnected}
      />
      <SnowCanvas enabled={c.snow && c.visible} />

      {!fullStart && (
        <aside className="rail">
          <div className="rail-brand" data-tauri-drag-region>
            <ClonetMark size={22} />
            <span className="rail-brand-text">
              Clonet <b>One</b>
            </span>
          </div>
          <nav className="nav" aria-label="Разделы">
            {NAV.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                className={c.tab === id ? "on" : ""}
                aria-current={c.tab === id ? "page" : undefined}
                onClick={() => c.setTab(id)}
                title={label}
              >
                <Icon size={18} strokeWidth={1.85} />
                <span>{label}</span>
              </button>
            ))}
          </nav>
          <div className="rail-foot">
            <button
              type="button"
              className={`rail-status ${c.vpn.state}`}
              onClick={() => c.setTab("home")}
              title={stateLabel}
            >
              <span className="status-dot" />
              <span className="rail-status-text">{stateLabel}</span>
            </button>
            <span className="rail-meta">
              <span>v{APP_VERSION}</span>
              <span>clonet.vpn</span>
            </span>
          </div>
        </aside>
      )}

      <div className="stage">
        {!fullStart && (
          <header className="titlebar" data-tauri-drag-region>
            <WindowControls />
          </header>
        )}
        <main className={`content${fullStart ? " content-start" : ""}`}>
          {c.tab === "home" && <HomeView c={c} />}
          {c.tab === "connections" && <ConnectionsView c={c} />}
          {c.tab === "rules" && <RulesView c={c} />}
          {c.tab === "settings" && <SettingsView c={c} />}
        </main>
      </div>

      <UpdateBar onError={(msg) => c.pushToast("error", msg)} />

      <div className="toasts" role="status" aria-live="polite">
        {c.toasts.map((t) => (
          <button
            key={t.id}
            type="button"
            className={`toast ${t.kind}`}
            onClick={() => c.dismissToast(t.id)}
          >
            {t.kind === "error" ? <AlertCircle size={16} /> : <CheckCircle2 size={16} />}
            <span>{t.text}</span>
          </button>
        ))}
      </div>
    </div>
  );
}
