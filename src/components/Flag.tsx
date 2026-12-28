import type { ReactNode } from "react";
import { Globe } from "lucide-react";
import { detectCountryCode } from "../lib/country";

type Stripe = { dir: "h" | "v"; colors: string[]; weights?: number[] };

const STRIPES: Record<string, Stripe> = {
  nl: { dir: "h", colors: ["#ae1c28", "#ffffff", "#21468b"] },
  de: { dir: "h", colors: ["#111111", "#dd0000", "#ffce00"] },
  ee: { dir: "h", colors: ["#0072ce", "#111111", "#ffffff"] },
  lt: { dir: "h", colors: ["#fdb913", "#006a44", "#c1272d"] },
  pl: { dir: "h", colors: ["#ffffff", "#dc143c"] },
  at: { dir: "h", colors: ["#ed2939", "#ffffff", "#ed2939"] },
  ua: { dir: "h", colors: ["#005bbb", "#ffd500"] },
  ru: { dir: "h", colors: ["#ffffff", "#0039a6", "#d52b1e"] },
  sg: { dir: "h", colors: ["#ef3340", "#ffffff"] },
  lv: { dir: "h", colors: ["#9e3039", "#ffffff", "#9e3039"], weights: [2, 1, 2] },
  fr: { dir: "v", colors: ["#002395", "#ffffff", "#ed2939"] },
  it: { dir: "v", colors: ["#009246", "#ffffff", "#ce2b37"] },
};

const W = 24;
const H = 16;

function stripes(s: Stripe): ReactNode {
  const total = (s.weights ?? s.colors.map(() => 1)).reduce((a, b) => a + b, 0);
  let acc = 0;
  return s.colors.map((color, i) => {
    const w = ((s.weights?.[i] ?? 1) / total) * (s.dir === "h" ? H : W);
    const el =
      s.dir === "h" ? (
        <rect key={i} x={0} y={acc} width={W} height={w + 0.2} fill={color} />
      ) : (
        <rect key={i} x={acc} y={0} width={w + 0.2} height={H} fill={color} />
      );
    acc += w;
    return el;
  });
}

function nordic(bg: string, cross: string, inner?: string): ReactNode {
  return (
    <>
      <rect width={W} height={H} fill={bg} />
      <rect x={7} width={4} height={H} fill={cross} />
      <rect y={6} width={W} height={4} fill={cross} />
      {inner && (
        <>
          <rect x={8} width={2} height={H} fill={inner} />
          <rect y={7} width={W} height={2} fill={inner} />
        </>
      )}
    </>
  );
}

function special(code: string): ReactNode | null {
  switch (code) {
    case "fi":
      return nordic("#ffffff", "#003580");
    case "se":
      return nordic("#006aa7", "#fecc00");
    case "dk":
      return nordic("#c60c30", "#ffffff");
    case "no":
      return nordic("#ba0c2f", "#ffffff", "#00205b");
    case "ch":
      return (
        <>
          <rect width={W} height={H} fill="#d52b1e" />
          <rect x={10.5} y={3.5} width={3} height={9} fill="#fff" />
          <rect x={7.5} y={6.5} width={9} height={3} fill="#fff" />
        </>
      );
    case "jp":
      return (
        <>
          <rect width={W} height={H} fill="#fff" />
          <circle cx={12} cy={8} r={4.2} fill="#bc002d" />
        </>
      );
    case "tr":
      return (
        <>
          <rect width={W} height={H} fill="#e30a17" />
          <circle cx={10.5} cy={8} r={4} fill="#fff" />
          <circle cx={11.8} cy={8} r={3.2} fill="#e30a17" />
        </>
      );
    case "kz":
      return (
        <>
          <rect width={W} height={H} fill="#00afca" />
          <circle cx={12} cy={8} r={3.4} fill="#fec50c" />
        </>
      );
    case "es":
      return (
        <>
          <rect width={W} height={H} fill="#aa151b" />
          <rect y={4} width={W} height={8} fill="#f1bf00" />
        </>
      );
    case "cz":
      return (
        <>
          <rect width={W} height={8} fill="#fff" />
          <rect y={8} width={W} height={8} fill="#d7141a" />
          <polygon points="0,0 11,8 0,16" fill="#11457e" />
        </>
      );
    case "gb":
      return (
        <>
          <rect width={W} height={H} fill="#012169" />
          <path d="M0 0L24 16M24 0L0 16" stroke="#fff" strokeWidth={2.8} />
          <path d="M0 0L24 16M24 0L0 16" stroke="#c8102e" strokeWidth={1.4} />
          <rect x={9.5} width={5} height={H} fill="#fff" />
          <rect y={5.5} width={W} height={5} fill="#fff" />
          <rect x={10.5} width={3} height={H} fill="#c8102e" />
          <rect y={6.5} width={W} height={3} fill="#c8102e" />
        </>
      );
    case "us":
      return (
        <>
          <rect width={W} height={H} fill="#fff" />
          {[0, 4.6, 9.2, 13.7].map((y) => (
            <rect key={y} y={y} width={W} height={2.3} fill="#b22234" />
          ))}
          <rect width={11} height={8.5} fill="#3c3b6e" />
        </>
      );
    default:
      return null;
  }
}

export function Flag({ name, size = 28 }: { name: string; size?: number }) {
  const code = detectCountryCode(name);
  const body = code ? (STRIPES[code] ? stripes(STRIPES[code]) : special(code)) : null;
  const style = { width: size, height: size };
  if (!body) {
    return (
      <span className="flag flag-fallback" style={style} aria-hidden="true">
        <Globe size={Math.round(size * 0.52)} strokeWidth={1.8} />
      </span>
    );
  }
  return (
    <span className="flag" style={style} aria-hidden="true">
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMid slice">
        {body}
      </svg>
    </span>
  );
}
