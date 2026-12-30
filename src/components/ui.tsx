import { useEffect, useId, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import type { ProtocolType } from "../types";
import { protocolLabel, transportLabel } from "../lib/format";

/** The Clonet mark. Uses `currentColor`, so it follows any state colour. */
export function ClonetMark({ size = 24, className }: { size?: number; className?: string }) {
  return (
    <svg
      className={className}
      width={size}
      height={Math.round((size * 278) / 300)}
      viewBox="390 239 300 278"
      fill="currentColor"
      aria-hidden="true"
    >
      <path d="M529 239.5C452.5 239.5 390.5 301.5 390.5 378C390.5 454.5 452.5 516.5 529 516.5H638Q648 516.5 641.6 509.3L612.6 477.1Q608 472.3 601.5 472.3H529C477 472.3 434.7 430 434.7 378C434.7 326 477 283.7 529 283.7H600.9Q607.5 283.7 611.9 278.8L641.9 246.8Q648.6 239.5 638.4 239.5Z" />
      <rect x="551" y="359" width="138.8" height="38" rx="19" />
    </svg>
  );
}

export function Wordmark() {
  return (
    <span className="wordmark">
      <ClonetMark size={22} />
      <span>
        Clonet <b>One</b>
      </span>
    </span>
  );
}

export function ProtocolBadge({
  protocol,
  transport,
  unsupported,
}: {
  protocol: ProtocolType;
  transport?: string | null;
  unsupported?: boolean;
}) {
  const tLabel = transportLabel(transport);
  return (
    <span className={`badge proto-${protocol}${unsupported ? " is-unsupported" : ""}`}>
      {protocolLabel(protocol)}
      {tLabel ? ` · ${tLabel}` : ""}
    </span>
  );
}

export function Toggle({
  checked,
  onChange,
  disabled,
  label,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      className={`switch${checked ? " on" : ""}`}
      onClick={() => onChange(!checked)}
    >
      <span />
    </button>
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label,
}: {
  value: T;
  options: { value: T; label: string }[];
  onChange: (v: T) => void;
  label: string;
}) {
  return (
    <div className="segmented" role="radiogroup" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          className={value === o.value ? "on" : ""}
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/** Area sparkline for the live throughput history. */
export function Sparkline({ values, active }: { values: number[]; active: boolean }) {
  const gid = useId().replace(/:/g, "");
  const w = 320;
  const h = 56;
  const max = Math.max(...values, 64 * 1024);
  const step = w / (values.length - 1);
  const pts = values.map((v, i) => [i * step, h - 4 - (v / max) * (h - 12)] as const);
  const line = pts.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `${line} L${w},${h} L0,${h} Z`;
  const flat = values.every((v) => v < 1);
  return (
    <svg
      className={`sparkline${active ? " live" : ""}${flat ? " flat" : ""}`}
      viewBox={`0 0 ${w} ${h}`}
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gid} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor="currentColor" stopOpacity="0.28" />
          <stop offset="1" stopColor="currentColor" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#${gid})`} />
      <path d={line} fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
    </svg>
  );
}

export function Dialog({
  title,
  subtitle,
  onClose,
  children,
  footer,
  wide,
}: {
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCloseRef.current();
    };
    window.addEventListener("keydown", onKey);
    if (ref.current && !ref.current.contains(document.activeElement)) {
      ref.current.focus();
    }
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div
      className="scrim"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`dialog${wide ? " wide" : ""}`}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        ref={ref}
      >
        <header className="dialog-head">
          <div>
            <h2>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Закрыть">
            <X size={16} />
          </button>
        </header>
        <div className="dialog-body">{children}</div>
        {footer && <footer className="dialog-foot">{footer}</footer>}
      </div>
    </div>
  );
}
