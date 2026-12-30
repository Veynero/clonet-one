import { useRef, useState } from "react";
import { ClipboardPaste, FileUp, Loader2 } from "lucide-react";
import type { Clonet } from "../hooks/useClonet";
import { detectFormatLabel } from "../lib/format";

const FORMATS = [
  "https://подписка",
  "vless://",
  "trojan://",
  "ss://",
  "vmess://",
  "hy2://",
  "tuic://",
  "amneziawg://",
  ".conf",
];

/** One smart input for every format: link, key, subscription URL or .conf file. */
export function AddConnection({ c, autoFocus }: { c: Clonet; autoFocus?: boolean }) {
  const [text, setText] = useState("");
  const fileRef = useRef<HTMLInputElement | null>(null);
  const format = detectFormatLabel(text);

  async function submit(raw: string, title?: string) {
    if (await c.importConfig(raw, title)) setText("");
  }

  async function paste() {
    try {
      const clip = await navigator.clipboard.readText();
      if (clip.trim()) setText(clip);
    } catch {
      c.pushToast("error", "Нет доступа к буферу обмена — вставьте через Ctrl+V");
    }
  }

  function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const body = typeof reader.result === "string" ? reader.result : "";
      if (body.trim()) void submit(body, file.name.replace(/\.[^.]+$/, ""));
    };
    reader.readAsText(file);
  }

  return (
    <div className="add-connection">
      <div className="add-field">
        <textarea
          value={text}
          rows={2}
          autoFocus={autoFocus}
          spellCheck={false}
          placeholder="Вставьте ссылку, ключ или содержимое .conf"
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && !c.busyImport && !text.includes("[Interface]")) {
              e.preventDefault();
              void submit(text);
            }
          }}
        />
        {format && <span className="add-format">{format}</span>}
      </div>
      <div className="add-actions">
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => void paste()}>
          <ClipboardPaste size={14} /> Из буфера
        </button>
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => fileRef.current?.click()}>
          <FileUp size={14} /> Файл .conf
        </button>
        <span className="grow" />
        <button
          type="button"
          className="btn btn-primary btn-sm"
          disabled={c.busyImport || !text.trim()}
          onClick={() => void submit(text)}
        >
          {c.busyImport && <Loader2 size={14} className="spin" />}
          Добавить
        </button>
      </div>
      <div className="format-chips" aria-label="Поддерживаемые форматы">
        {FORMATS.map((f) => (
          <span key={f}>{f}</span>
        ))}
      </div>
      <input ref={fileRef} type="file" accept=".conf,.txt,.vpn" hidden onChange={onFile} />
    </div>
  );
}
