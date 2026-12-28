import { useState } from "react";
import { Check, Copy, KeyRound, Loader2, RefreshCw, Trash2 } from "lucide-react";
import type { Clonet } from "../hooks/useClonet";
import { Dialog } from "../components/ui";
import { formatBytes } from "../lib/format";
import { AddConnection } from "./AddConnection";

export function ConnectionsView({ c }: { c: Clonet }) {
  const [keysOpen, setKeysOpen] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [copied, setCopied] = useState<number | null>(null);
  const sub = c.sub;

  async function copy(idx: number, text: string) {
    await navigator.clipboard.writeText(text);
    setCopied(idx);
    window.setTimeout(() => setCopied(null), 1500);
  }

  const used = sub ? sub.upload_bytes + sub.download_bytes : 0;
  const limited = sub && !sub.is_unlimited && sub.total_bytes > 0;
  const pct = limited && sub ? Math.min(100, (used / sub.total_bytes) * 100) : 0;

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
              <dd>{formatBytes(used)}</dd>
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

      {keysOpen && sub && (
        <Dialog
          title="Ключи Amnezia"
          subtitle={`Найдено: ${sub.raw_amnezia_configs.length}`}
          onClose={() => setKeysOpen(false)}
        >
          <ul className="key-list">
            {sub.raw_amnezia_configs.map((cfg, idx) => (
              <li key={idx}>
                <span>{cfg.name}</span>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => void copy(idx, cfg.content)}
                >
                  {copied === idx ? <Check size={14} /> : <Copy size={14} />}
                  {copied === idx ? "Скопировано" : "Копировать"}
                </button>
              </li>
            ))}
          </ul>
        </Dialog>
      )}

      {confirmOpen && (
        <Dialog
          title="Удалить подключения?"
          subtitle="Подписка и все локации будут удалены с этого устройства. VPN отключится."
          onClose={() => setConfirmOpen(false)}
          footer={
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
          }
        >
          <p className="muted">Позже её можно добавить снова по ссылке или ключу.</p>
        </Dialog>
      )}
    </div>
  );
}
