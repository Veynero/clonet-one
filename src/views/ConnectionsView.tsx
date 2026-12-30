import { useState } from "react";
import { ChevronDown, Loader2, RefreshCw, Trash2 } from "lucide-react";
import type { Clonet, SubRefreshHours } from "../hooks/useClonet";
import type { SubscriptionInfo } from "../types";
import { Flag } from "../components/Flag";
import { Dialog, ProtocolBadge, Segmented } from "../components/ui";
import { formatBytes, splitServerName } from "../lib/format";
import { AddConnection } from "./AddConnection";

export function ConnectionsView({ c }: { c: Clonet }) {
  const [confirmTarget, setConfirmTarget] = useState<SubscriptionInfo | null>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const hasAnyUrl = c.subs.some((s) => Boolean(s.url));

  const isExpanded = (p: SubscriptionInfo, idx: number) =>
    expanded[p.id] !== undefined ? expanded[p.id] : idx === 0 || c.subs.length === 1;

  return (
    <div className="view page">
      <header className="page-head">
        <h1>Подключения</h1>
        <p>Храните несколько подписок и ручных ключей одновременно.</p>
      </header>

      <section className="card pad">
        <h2 className="card-title">Добавить</h2>
        <AddConnection c={c} />
      </section>

      {hasAnyUrl && (
        <section className="card pad-sm global-autorefresh">
          <span>Автообновление подписок</span>
          <Segmented<SubRefreshHours>
            label="Интервал автообновления подписок"
            value={c.subRefreshHours}
            onChange={c.setSubRefreshHours}
            options={[
              { value: "0", label: "Выкл" },
              { value: "1", label: "1 ч" },
              { value: "6", label: "6 ч" },
              { value: "12", label: "12 ч" },
            ]}
          />
        </section>
      )}

      {c.subs.map((sub, idx) => {
        const used = sub.upload_bytes + sub.download_bytes;
        const limited = sub.total_bytes > 0;
        const pct = limited ? Math.min(100, (used / sub.total_bytes) * 100) : 0;
        const open = isExpanded(sub, idx);
        const refreshing = c.refreshingSubId === sub.id;

        return (
          <section key={sub.id} className="card prov-card">
            <div className="prov-head">
              <button
                type="button"
                className="prov-toggle"
                onClick={() => setExpanded((prev) => ({ ...prev, [sub.id]: !open }))}
                aria-expanded={open}
              >
                <ChevronDown size={16} className={`prov-chev${open ? " open" : ""}`} />
                <span className={`status-dot ${sub.is_active ? "ok" : "bad"}`} />
                <span className="prov-head-title">{sub.title || "Подписка"}</span>
                <span className="prov-head-meta muted">
                  {sub.is_unlimited ? "Бессрочно" : sub.expire_label}
                </span>
                <span className="prov-count-pill">{sub.servers.length}</span>
              </button>

              <div className="prov-head-actions">
                {sub.url && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void c.refreshSub(sub.id)}
                    disabled={Boolean(c.refreshingSubId)}
                  >
                    {refreshing ? (
                      <Loader2 size={14} className="spin" />
                    ) : (
                      <RefreshCw size={14} />
                    )}
                    Обновить
                  </button>
                )}
                <button
                  type="button"
                  className="icon-btn danger"
                  aria-label={`Удалить ${sub.title}`}
                  title="Удалить"
                  onClick={() => setConfirmTarget(sub)}
                >
                  <Trash2 size={15} />
                </button>
              </div>
            </div>

            {open && (
              <div className="prov-body">
                {sub.url && (
                  <>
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
                  </>
                )}

                <ul className="conn-server-list compact">
                  {sub.servers.map((srv) => {
                    const parts = splitServerName(srv.name);
                    const selected = c.selectedServer?.id === srv.id;
                    const isUnsupported = Boolean(srv.unsupported_reason);
                    return (
                      <li
                        key={srv.id}
                        className={`conn-server-row${selected ? " sel" : ""}${isUnsupported ? " is-unsupported" : ""}`}
                        title={srv.unsupported_reason ?? undefined}
                      >
                        <button
                          type="button"
                          className="conn-server-main"
                          onClick={() => {
                            c.setSelectedId(srv.id);
                            c.setTab("home");
                          }}
                        >
                          <Flag name={srv.name} size={20} />
                          <span className="oled-loc-inline">
                            <span className="pick-name">{parts.title}</span>
                            <ProtocolBadge
                              protocol={srv.protocol}
                              transport={srv.transport}
                              unsupported={isUnsupported}
                            />
                            {isUnsupported && (
                              <span className="unsupported-tag">Не поддерживается</span>
                            )}
                            {parts.note && <span className="oled-loc-note">{parts.note}</span>}
                          </span>
                        </button>
                        {srv.manual && (
                          <button
                            type="button"
                            className="icon-btn danger"
                            aria-label={`Удалить ${srv.name}`}
                            title="Удалить"
                            disabled={c.isBusy}
                            onClick={() => void c.removeServer(srv)}
                          >
                            <Trash2 size={14} />
                          </button>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </div>
            )}
          </section>
        );
      })}

      {confirmTarget && (
        <Dialog
          title={`Удалить «${confirmTarget.title}»?`}
          subtitle={
            confirmTarget.url
              ? "Подписка и все её локации будут удалены. Остальные подписки и ручные ключи останутся."
              : "Все добавленные вручную ключи и конфиги будут удалены."
          }
          onClose={() => setConfirmTarget(null)}
          footer={
            <>
              <button type="button" className="btn btn-ghost" onClick={() => setConfirmTarget(null)}>
                Отмена
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => {
                  const target = confirmTarget;
                  setConfirmTarget(null);
                  void c.removeProvider(target);
                }}
              >
                Удалить
              </button>
            </>
          }
        >
          <p className="muted">Если нужно, позже её можно добавить снова по ссылке или ключу.</p>
        </Dialog>
      )}
    </div>
  );
}
