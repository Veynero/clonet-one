import { useState } from "react";
import { Check, Copy, KeyRound, Loader2, RefreshCw, Trash2 } from "lucide-react";
import type { Clonet } from "../hooks/useClonet";
import { Flag } from "../components/Flag";
import { Dialog, ProtocolBadge } from "../components/ui";
import { formatBytes, splitServerName } from "../lib/format";
import { AddConnection } from "./AddConnection";

export function ConnectionsView({ c }: { c: Clonet }) {
  const [keysOpen, setKeysOpen] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [copied, setCopied] = useState<number | null>(null);
  const sub = c.sub;

  async function copy(idx: number, text: string) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      c.pushToast("error", "Не удалось скопировать");
      return;
    }
    setCopied(idx);
    window.setTimeout(() => setCopied(null), 1500);
  }

  const used = sub ? sub.upload_bytes + sub.download_bytes : 0;
  // Лимит трафика бывает и у бессрочной подписки.
  const limited = sub && sub.total_bytes > 0;
  const pct = limited && sub ? Math.min(100, (used / sub.total_bytes) * 100) : 0;

  const hasSubUrl = Boolean(sub?.url);
  const manualServers = sub ? sub.servers.filter((s) => s.manual) : [];
  const subServers = sub ? sub.servers.filter((s) => !s.manual) : [];
  const orderedServers = [...manualServers, ...subServers];
  const hasBoth = hasSubUrl && manualServers.length > 0;

  return (
    <div className="view page">
      <header className="page-head">
        <h1>Подключения</h1>
        <p>Подписки, ключи и конфиги в одном месте.</p>
      </header>

      <section className="card pad">
        <h2 className="card-title">Добавить</h2>
        <AddConnection c={c} />
      </section>

      {sub && (
        <section className="card source">
          <div className="source-head">
            <span className="source-icon">{(sub.title || "C")[0].toUpperCase()}</span>
            <div className="source-title">
              <h2>{sub.title || "Clonet One"}</h2>
              <p className="muted">
                <span className={`status-dot ${sub.is_active ? "ok" : "bad"}`} />
                {sub.is_active ? "Активна" : "Неактивна"} · {sub.expire_label}
              </p>
            </div>
            <div className="source-actions">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void c.refreshSub()}
                disabled={c.busyImport || !sub.url}
              >
                {c.busyImport ? <Loader2 size={14} className="spin" /> : <RefreshCw size={14} />}
                Обновить
              </button>
              {sub.raw_amnezia_configs.length > 0 && (
                <button type="button" className="btn btn-ghost btn-sm" onClick={() => setKeysOpen(true)}>
                  <KeyRound size={14} /> Ключи Amnezia
                </button>
              )}
              <button
                type="button"
                className="btn btn-ghost btn-sm danger"
                onClick={() => setConfirmOpen(true)}
              >
                <Trash2 size={14} /> Удалить
              </button>
            </div>
          </div>

          <dl className="facts">
            <div>
              <dt>Локаций</dt>
              <dd>{sub.servers.length}</dd>
            </div>
            <div>
              <dt>Трафик</dt>
              <dd>
                {formatBytes(used)}
                {limited ? ` / ${formatBytes(sub.total_bytes)}` : ""}
              </dd>
            </div>
            {sub.devices_limit !== null && (
              <div>
                <dt>Устройства</dt>
                <dd>
                  {sub.devices_used ?? 0} / {sub.devices_limit}
                </dd>
              </div>
            )}
            <div>
              <dt>Срок</dt>
              <dd>{sub.is_unlimited ? "Бессрочно" : sub.expire_label}</dd>
            </div>
          </dl>

          {limited && (
            <div className="quota" aria-label="Использованный трафик">
              <span style={{ width: `${pct}%` }} />
            </div>
          )}
        </section>
      )}

      {sub && orderedServers.length > 0 && (
        <section className="card list-card">
          <header className="card-head">
            <div>
              <h2>Ключи и локации</h2>
              <p className="muted">
                Всего: {sub.servers.length}
                {manualServers.length > 0 ? ` · добавлено вручную: ${manualServers.length}` : ""}
              </p>
            </div>
          </header>
          <ul className="conn-server-list">
            {orderedServers.map((srv) => {
              const parts = splitServerName(srv.name);
              return (
                <li key={srv.id} className="conn-server-row">
                  <Flag name={srv.name} size={24} />
                  <span className="pick-text">
                    <span className="pick-name">{parts.title}</span>
                    <span className="oled-loc-sub">
                      <ProtocolBadge protocol={srv.protocol} />
                      {srv.manual && <span className="manual-pill">Вручную</span>}
                      {parts.note && <span>{parts.note}</span>}
                    </span>
                  </span>
                  <button
                    type="button"
                    className="icon-btn danger"
                    aria-label={`Удалить ${srv.name}`}
                    title="Удалить"
                    disabled={c.isBusy}
                    onClick={() => void c.removeServer(srv)}
                  >
                    <Trash2 size={15} />
                  </button>
                </li>
              );
            })}
          </ul>
        </section>
      )}

      {keysOpen && sub && (
        <Dialog
          title="Ключи Amnezia"
          subtitle={`Найдено: ${sub.raw_amnezia_configs.length}`}
          onClose={() => setKeysOpen(false)}
        >
          <ul className="key-list">
            {sub.raw_amnezia_configs.map((cfg, idx) => {
              const srv = sub.servers.find((s) => s.raw === cfg.content);
              return (
                <li key={idx}>
                  <span>{cfg.name}</span>
                  <div className="key-actions">
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => void copy(idx, cfg.content)}
                    >
                      {copied === idx ? <Check size={14} /> : <Copy size={14} />}
                      {copied === idx ? "Скопировано" : "Копировать"}
                    </button>
                    {srv && (
                      <button
                        type="button"
                        className="icon-btn danger"
                        aria-label={`Удалить ${cfg.name}`}
                        title="Удалить"
                        disabled={c.isBusy}
                        onClick={() => void c.removeServer(srv)}
                      >
                        <Trash2 size={14} />
                      </button>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        </Dialog>
      )}

      {confirmOpen && (
        <Dialog
          title={hasBoth ? "Удалить подписку?" : "Удалить подключения?"}
          subtitle={
            hasBoth
              ? "Можно удалить только подписку (добавленные вручную ключи сохранятся) или очистить всё."
              : "Подписка и все локации будут удалены с этого устройства. VPN отключится."
          }
          onClose={() => setConfirmOpen(false)}
          footer={
            hasBoth ? (
              <>
                <button type="button" className="btn btn-ghost" onClick={() => setConfirmOpen(false)}>
                  Отмена
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => {
                    setConfirmOpen(false);
                    void c.removeSubscriptionOnly();
                  }}
                >
                  Только подписку
                </button>
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => {
                    setConfirmOpen(false);
                    void c.removeConnections();
                  }}
                >
                  Удалить всё
                </button>
              </>
            ) : (
              <>
                <button type="button" className="btn btn-ghost" onClick={() => setConfirmOpen(false)}>
                  Отмена
                </button>
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => {
                    setConfirmOpen(false);
                    void c.removeConnections();
                  }}
                >
                  Удалить
                </button>
              </>
            )
          }
        >
          <p className="muted">Позже её можно добавить снова по ссылке или ключу.</p>
        </Dialog>
      )}
    </div>
  );
}
