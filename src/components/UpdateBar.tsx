import { useEffect, useState } from "react";
import { checkUpdate, downloadUpdate, installUpdate, onUpdateProgress } from "../api";
import type { UpdateInfo } from "../types";

type Phase = "available" | "downloading" | "ready" | "installing";

export function UpdateBar({
  onError,
}: {
  onError: (msg: string) => void;
}) {
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [phase, setPhase] = useState<Phase>("available");
  const [percent, setPercent] = useState(0);
  const [filePath, setFilePath] = useState<string | null>(null);

  useEffect(() => {
    let gone = false;
    let off: (() => void) | undefined;

    void onUpdateProgress((p) => {
      if (!gone) setPercent(p.percent);
    }).then((f) => {
      if (gone) f();
      else off = f;
    });

    const onManualFound = (e: Event) => {
      const detail = (e as CustomEvent<UpdateInfo>).detail;
      if (detail) {
        setInfo(detail);
        setPhase((cur) => (cur === "downloading" || cur === "installing" ? cur : "available"));
      }
    };
    window.addEventListener("clonet-update-found", onManualFound);

    // Silent background check shortly after launch
    const timer = window.setTimeout(() => {
      void checkUpdate()
        .then((res) => {
          if (!gone && res) {
            setInfo(res);
            setPhase("available");
          }
        })
        .catch(() => {
          // Offline or rate-limited — stay silent on auto-check
        });
    }, 2500);

    return () => {
      gone = true;
      window.clearTimeout(timer);
      window.removeEventListener("clonet-update-found", onManualFound);
      off?.();
    };
  }, []);

  if (!info) return null;

  async function handleAction() {
    if (!info) return;
    if (phase === "available") {
      setPhase("downloading");
      setPercent(0);
      try {
        const path = await downloadUpdate(info.url, info.sha256);
        setFilePath(path);
        setPercent(100);
        setPhase("ready");
      } catch (err) {
        setPhase("available");
        setPercent(0);
        onError(String(err));
      }
      return;
    }
    if (phase === "ready" && filePath) {
      setPhase("installing");
      try {
        await installUpdate(filePath);
      } catch (err) {
        setPhase("ready");
        onError(String(err));
      }
    }
  }

  return (
    <div className="upd-bottom" role="status" aria-live="polite">
      <span className="status-dot ok" />
      {phase === "available" && (
        <>
          <span>
            Clonet One <b>{info.version}</b> готова к загрузке
          </span>
          <button type="button" className="upd-bottom-btn" onClick={() => void handleAction()}>
            Обновить
          </button>
        </>
      )}
      {phase === "downloading" && (
        <>
          <span>
            Скачиваем <b>{info.version}</b>… {percent}%
          </span>
          <span className="upd-bottom-bar" aria-hidden="true">
            <i style={{ width: `${percent}%` }} />
          </span>
        </>
      )}
      {phase === "ready" && (
        <>
          <span>
            <b>{info.version}</b> скачана и проверена
          </span>
          <button type="button" className="upd-bottom-btn" onClick={() => void handleAction()}>
            Установить
          </button>
        </>
      )}
      {phase === "installing" && (
        <span>
          Обновляем до <b>{info.version}</b>…
        </span>
      )}
    </div>
  );
}
