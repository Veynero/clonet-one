import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Check,
  ChevronDown,
  ClipboardPaste,
  FileUp,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  LogOut,
  Plus,
  Power,
  RefreshCw,
  Route,
  Search,
  Server,
  Settings,
  Shield,
  Snowflake,
  Trash2,
  X,
} from "lucide-react";
import {
  connectVpn,
  disconnectVpn,
  discoverApps,
  fetchSubscription,
  getHwid,
  getVpnStatus,
  importManualConfig,
  loadSavedSubscription,
  onVpnStatusChanged,
  openSupportUrl,
  pingActiveTunnel,
  quitApp,
} from "./api";
import type {
  AppRule,
  DiscoveredApp,
  ProtocolType,
  ServerProfile,
  SplitTunnelConfig,
  SplitTunnelMode,
  SubscriptionInfo,
  VpnStatus,
} from "./types";

type SplitTunnelStorage = {
  enabled: boolean;
  mode: SplitTunnelMode;
  only_proxy_apps: AppRule[];
  bypass_apps: AppRule[];
};

const APP_VERSION = "v0.2.0";
type NavTab = "home" | "subscriptions" | "routing" | "settings";

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 МБ";
  const gb = bytes / (1024 * 1024 * 1024);
  if (gb >= 1) return `${gb.toFixed(1)} ГБ`;
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(0)} МБ`;
}

function formatTimer(totalSec: number): string {
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  const h = Math.floor(m / 60);
  const mm = String(m % 60).padStart(2, "0");
  const ss = String(s).padStart(2, "0");
  if (h > 0) return `${String(h).padStart(2, "0")}:${mm}:${ss}`;
  return `${mm}:${ss}`;
}

function SnowCanvas() {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const snow = ref.current;
    const ctx = snow?.getContext("2d");
    if (!snow || !ctx) return;

    let w = 0;
    let h = 0;
    let dpr = 1;
    let raf = 0;
    let last = performance.now();
    const flakes: {
      x: number;
      y: number;
      r: number;
      vy: number;
      vx: number;
      phase: number;
      sway: number;
      a: number;
    }[] = [];

    const resize = () => {
      dpr = Math.min(2, window.devicePixelRatio || 1);
      w = window.innerWidth;
      h = window.innerHeight;
      snow.width = Math.round(w * dpr);
      snow.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const count = Math.min(38, Math.max(20, Math.round(w / 18)));
      while (flakes.length < count) {
        flakes.push({
          x: Math.random() * w,
          y: Math.random() * h,
          r: 0.9 + Math.random() * 1.9,
          vy: 14 + Math.random() * 20,
          vx: (Math.random() - 0.5) * 9,
          phase: Math.random() * Math.PI * 2,
          sway: 6 + Math.random() * 12,
          a: 0.18 + Math.random() * 0.4,
        });
      }
      if (flakes.length > count) flakes.length = count;
    };

    const draw = (now: number) => {
      const dt = Math.min(0.05, Math.max(0.001, (now - last) / 1000));
      last = now;
      ctx.clearRect(0, 0, w, h);
      if (!document.hidden) {
        for (const f of flakes) {
          f.phase += dt * (0.7 + f.r * 0.22);
          f.y += f.vy * dt;
          f.x += (f.vx + Math.sin(f.phase) * f.sway * 0.35) * dt;
          if (f.y > h + 6) {
            f.y = -6;
            f.x = Math.random() * w;
          }
          if (f.x < -8) f.x = w + 8;
          if (f.x > w + 8) f.x = -8;
          ctx.beginPath();
          ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
          ctx.fillStyle = `rgba(235, 244, 255, ${f.a.toFixed(3)})`;
          ctx.fill();
        }
      }
      raf = requestAnimationFrame(draw);
    };

    resize();
    window.addEventListener("resize", resize, { passive: true });
    raf = requestAnimationFrame(draw);

    return () => {
      window.removeEventListener("resize", resize);
      cancelAnimationFrame(raf);
    };
  }, []);

  return <canvas id="snow-canvas" ref={ref} aria-hidden="true" />;
}

function detectCountryCode(name: string): string | null {
  const s = name.toLowerCase();
  const rules: [string, string[]][] = [
    ["fi", ["финлянд", "finland", "helsinki", "хельсинки", "🇫🇮"]],
    ["nl", ["нидерланд", "голланди", "netherlands", "amsterdam", "амстердам", "🇳🇱"]],
    ["de", ["германи", "germany", "frankfurt", "франкфурт", "berlin", "берлин", "🇩🇪"]],
    ["se", ["швеци", "sweden", "stockholm", "стокгольм", "🇸🇪"]],
    ["ee", ["эстони", "estonia", "tallinn", "таллин", "🇪🇪"]],
    ["lv", ["латви", "latvia", "riga", "рига", "🇱🇻"]],
    ["lt", ["литв", "lithuania", "vilnius", "вильнюс", "🇱🇹"]],
    ["pl", ["польш", "poland", "warsaw", "варшава", "🇵🇱"]],
    ["fr", ["франци", "france", "paris", "париж", "🇫🇷"]],
    ["es", ["испани", "spain", "madrid", "мадрид", "🇪🇸"]],
    ["it", ["итали", "italy", "milan", "милан", "rome", "рим", "🇮🇹"]],
    ["tr", ["турци", "turkey", "türkiye", "istanbul", "стамбул", "🇹🇷"]],
    ["gb", ["великобрит", "британ", "united kingdom", "london", "лондон", "🇬🇧"]],
    ["us", ["сша", "америк", "united states", "usa", "🇺🇸"]],
    ["ch", ["швейцар", "switzerland", "zurich", "цюрих", "🇨🇭"]],
    ["at", ["австри", "austria", "vienna", "вена", "🇦🇹"]],
    ["no", ["норвег", "norway", "oslo", "осло", "🇳🇴"]],
    ["dk", ["дани", "denmark", "copenhagen", "🇩🇰"]],
    ["cz", ["чехи", "czech", "prague", "прага", "🇨🇿"]],
    ["kz", ["казахст", "kazakhstan", "almaty", "🇰🇿"]],
    ["jp", ["япони", "japan", "tokyo", "токио", "🇯🇵"]],
    ["sg", ["сингап", "singapore", "🇸🇬"]],
    ["ua", ["украин", "ukraine", "kyiv", "киев", "🇺🇦"]],
    ["ru", ["росси", "russia", "moscow", "москва", "🇷🇺"]],
  ];
  for (const [code, keys] of rules) {
    if (keys.some((k) => s.includes(k))) return code;
  }
  return null;
}

function CountryFlag({ name }: { name: string }) {
  const code = detectCountryCode(name);
  if (!code) {
    return (
      <span className="country-flag fallback" aria-hidden="true">
        <Globe size={12} />
      </span>
    );
  }
  let body: React.ReactNode;
  switch (code) {
    case "fi":
      body = (
        <>
          <rect width="24" height="16" fill="#fff" />
          <rect x="7" width="4" height="16" fill="#003580" />
          <rect y="6" width="24" height="4" fill="#003580" />
        </>
      );
      break;
    case "nl":
      body = (
        <>
          <rect width="24" height="5.4" fill="#ae1c28" />
          <rect y="5.3" width="24" height="5.4" fill="#fff" />
          <rect y="10.6" width="24" height="5.4" fill="#21468b" />
        </>
      );
      break;
    case "de":
      body = (
        <>
          <rect width="24" height="5.4" fill="#111" />
          <rect y="5.3" width="24" height="5.4" fill="#dd0000" />
          <rect y="10.6" width="24" height="5.4" fill="#ffce00" />
        </>
      );
      break;
    case "se":
      body = (
        <>
          <rect width="24" height="16" fill="#006aa7" />
          <rect x="7" width="3.5" height="16" fill="#fecc00" />
          <rect y="6.2" width="24" height="3.5" fill="#fecc00" />
        </>
      );
      break;
    case "ee":
      body = (
        <>
          <rect width="24" height="5.4" fill="#0072ce" />
          <rect y="5.3" width="24" height="5.4" fill="#111" />
          <rect y="10.6" width="24" height="5.4" fill="#fff" />
        </>
      );
      break;
    case "lv":
      body = (
        <>
          <rect width="24" height="16" fill="#9e3039" />
          <rect y="6.4" width="24" height="3.2" fill="#fff" />
        </>
      );
      break;
    case "lt":
      body = (
        <>
          <rect width="24" height="5.4" fill="#fdb913" />
          <rect y="5.3" width="24" height="5.4" fill="#006a44" />
          <rect y="10.6" width="24" height="5.4" fill="#c1272d" />
        </>
      );
      break;
    case "pl":
      body = (
        <>
          <rect width="24" height="8" fill="#fff" />
          <rect y="8" width="24" height="8" fill="#dc143c" />
        </>
      );
      break;
    case "fr":
      body = (
        <>
          <rect width="8" height="16" fill="#002395" />
          <rect x="8" width="8" height="16" fill="#fff" />
          <rect x="16" width="8" height="16" fill="#ed2939" />
        </>
      );
      break;
    case "it":
      body = (
        <>
          <rect width="8" height="16" fill="#009246" />
          <rect x="8" width="8" height="16" fill="#fff" />
          <rect x="16" width="8" height="16" fill="#ce2b37" />
        </>
      );
      break;
    case "es":
      body = (
        <>
          <rect width="24" height="16" fill="#aa151b" />
          <rect y="4" width="24" height="8" fill="#f1bf00" />
        </>
      );
      break;
    case "tr":
      body = (
        <>
          <rect width="24" height="16" fill="#e30a17" />
          <circle cx="10.5" cy="8" r="4" fill="#fff" />
          <circle cx="11.8" cy="8" r="3.2" fill="#e30a17" />
        </>
      );
      break;
    case "ch":
      body = (
        <>
          <rect width="24" height="16" fill="#d52b1e" />
          <rect x="10.5" y="3.5" width="3" height="9" fill="#fff" />
          <rect x="7.5" y="6.5" width="9" height="3" fill="#fff" />
        </>
      );
      break;
    case "at":
      body = (
        <>
          <rect width="24" height="5.4" fill="#ed2939" />
          <rect y="5.3" width="24" height="5.4" fill="#fff" />
          <rect y="10.6" width="24" height="5.4" fill="#ed2939" />
        </>
      );
      break;
    case "no":
      body = (
        <>
          <rect width="24" height="16" fill="#ba0c2f" />
          <rect x="6.5" width="4.5" height="16" fill="#fff" />
          <rect y="5.7" width="24" height="4.5" fill="#fff" />
          <rect x="7.7" width="2.1" height="16" fill="#00205b" />
          <rect y="6.9" width="24" height="2.1" fill="#00205b" />
        </>
      );
      break;
    case "dk":
      body = (
        <>
          <rect width="24" height="16" fill="#c60c30" />
          <rect x="7" width="3" height="16" fill="#fff" />
          <rect y="6.5" width="24" height="3" fill="#fff" />
        </>
      );
      break;
    case "cz":
      body = (
        <>
          <rect width="24" height="8" fill="#fff" />
          <rect y="8" width="24" height="8" fill="#d7141a" />
          <polygon points="0,0 11,8 0,16" fill="#11457e" />
        </>
      );
      break;
    case "ua":
      body = (
        <>
          <rect width="24" height="8" fill="#005bbb" />
          <rect y="8" width="24" height="8" fill="#ffd500" />
        </>
      );
      break;
    case "ru":
      body = (
        <>
          <rect width="24" height="5.4" fill="#fff" />
          <rect y="5.3" width="24" height="5.4" fill="#0039a6" />
          <rect y="10.6" width="24" height="5.4" fill="#d52b1e" />
        </>
      );
      break;
    case "kz":
      body = (
        <>
          <rect width="24" height="16" fill="#00afca" />
          <circle cx="12" cy="8" r="3.4" fill="#fec50c" />
        </>
      );
      break;
    case "jp":
      body = (
        <>
          <rect width="24" height="16" fill="#fff" />
          <circle cx="12" cy="8" r="4.2" fill="#bc002d" />
        </>
      );
      break;
    case "sg":
      body = (
        <>
          <rect width="24" height="8" fill="#ef3340" />
          <rect y="8" width="24" height="8" fill="#fff" />
        </>
      );
      break;
    case "gb":
      body = (
        <>
          <rect width="24" height="16" fill="#012169" />
          <path d="M0 0L24 16M24 0L0 16" stroke="#fff" strokeWidth="2.8" />
          <path d="M0 0L24 16M24 0L0 16" stroke="#c8102e" strokeWidth="1.4" />
          <rect x="9.5" width="5" height="16" fill="#fff" />
          <rect y="5.5" width="24" height="5" fill="#fff" />
          <rect x="10.5" width="3" height="16" fill="#c8102e" />
          <rect y="6.5" width="24" height="3" fill="#c8102e" />
        </>
      );
      break;
    case "us":
      body = (
        <>
          <rect width="24" height="16" fill="#fff" />
          <rect width="24" height="2.3" fill="#b22234" />
          <rect y="4.6" width="24" height="2.3" fill="#b22234" />
          <rect y="9.2" width="24" height="2.3" fill="#b22234" />
          <rect y="13.7" width="24" height="2.3" fill="#b22234" />
          <rect width="11" height="8.5" fill="#3c3b6e" />
        </>
      );
      break;
    default:
      body = null;
  }
  return (
    <span className="country-flag" aria-hidden="true">
      <svg viewBox="0 0 24 16" xmlns="http://www.w3.org/2000/svg">
        {body}
      </svg>
    </span>
  );
}

function Garland() {
  const segments = [0, 1, 2, 3, 4, 5];
  return (
    <div className="garland" aria-hidden="true">
      {segments.map((seg) => (
        <svg
          key={seg}
          className="garland-seg"
          viewBox="0 0 430 28"
          xmlns="http://www.w3.org/2000/svg"
        >
          <defs>
            <radialGradient id={`g-y-${seg}`}>
              <stop offset="0" stopColor="#ffd98a" stopOpacity=".85" />
              <stop offset=".45" stopColor="#ffd98a" stopOpacity=".3" />
              <stop offset="1" stopColor="#ffd98a" stopOpacity="0" />
            </radialGradient>
            <radialGradient id={`g-b-${seg}`}>
              <stop offset="0" stopColor="#6cc6f7" stopOpacity=".85" />
              <stop offset=".45" stopColor="#6cc6f7" stopOpacity=".3" />
              <stop offset="1" stopColor="#6cc6f7" stopOpacity="0" />
            </radialGradient>
            <radialGradient id={`g-r-${seg}`}>
              <stop offset="0" stopColor="#ff6b6b" stopOpacity=".85" />
              <stop offset=".45" stopColor="#ff6b6b" stopOpacity=".3" />
              <stop offset="1" stopColor="#ff6b6b" stopOpacity="0" />
            </radialGradient>
            <radialGradient id={`g-g-${seg}`}>
              <stop offset="0" stopColor="#7ce89d" stopOpacity=".85" />
              <stop offset=".45" stopColor="#7ce89d" stopOpacity=".3" />
              <stop offset="1" stopColor="#7ce89d" stopOpacity="0" />
            </radialGradient>
          </defs>
          <path
            d="M0 7 Q54 19 108 10 T215 10 T322 10 T430 7"
            fill="none"
            stroke="#ffffff2e"
            strokeWidth="1.2"
            strokeLinecap="round"
          />
          <g>
            <g className="bulb">
              <circle cx="24" cy="12" r="8.5" fill={`url(#g-y-${seg})`} />
              <circle cx="24" cy="12" r="3" fill="#ffd98a" />
            </g>
            <g className="bulb">
              <circle cx="68" cy="15" r="8.5" fill={`url(#g-b-${seg})`} />
              <circle cx="68" cy="15" r="3" fill="#6cc6f7" />
            </g>
            <g className="bulb">
              <circle cx="112" cy="10" r="8.5" fill={`url(#g-r-${seg})`} />
              <circle cx="112" cy="10" r="3" fill="#ff6b6b" />
            </g>
            <g className="bulb">
              <circle cx="158" cy="7" r="8" fill={`url(#g-g-${seg})`} />
              <circle cx="158" cy="7" r="2.9" fill="#7ce89d" />
            </g>
            <g className="bulb">
              <circle cx="206" cy="9" r="8.5" fill={`url(#g-y-${seg})`} />
              <circle cx="206" cy="9" r="3" fill="#ffd98a" />
            </g>
            <g className="bulb">
              <circle cx="252" cy="14" r="8.5" fill={`url(#g-b-${seg})`} />
              <circle cx="252" cy="14" r="3" fill="#6cc6f7" />
            </g>
            <g className="bulb">
              <circle cx="300" cy="13" r="8.5" fill={`url(#g-r-${seg})`} />
              <circle cx="300" cy="13" r="3" fill="#ff6b6b" />
            </g>
            <g className="bulb">
              <circle cx="348" cy="10" r="8.5" fill={`url(#g-g-${seg})`} />
              <circle cx="348" cy="10" r="3" fill="#7ce89d" />
            </g>
            <g className="bulb">
              <circle cx="394" cy="10" r="8.5" fill={`url(#g-b-${seg})`} />
              <circle cx="394" cy="10" r="3" fill="#6cc6f7" />
            </g>
          </g>
        </svg>
      ))}
    </div>
  );
}

const INTRO_LANDMARKS: [number, number, number, number, number][] = [
  [0, 518, 65, 709, 0],
  [13, 518, 65, 709, 0],
  [14, 516, 65, 709, 0.3],
  [17, 493, 65, 709, 0.87],
  [20, 470, 65, 709, 1],
  [27, 411, 65, 709, 1],
  [32, 372, 59, 709, 1],
  [37, 337, 50, 709, 1],
  [42, 301, 42, 709, 1],
  [49, 261, 30, 709, 1],
  [53, 240, 24, 709, 1],
  [55, 238, 21, 706, 1],
  [57, 237, 18, 687, 1],
  [60, 236, 14, 659, 1],
  [65, 235, 12, 625, 1],
  [68, 234, 10, 608, 1],
  [72, 234, 7, 589, 1],
  [78, 234, 0, 551, 1],
];

function ClonetLogo({ slotRef }: { slotRef?: React.RefObject<HTMLSpanElement> }) {
  return (
    <div className="clonet-brand" role="img" aria-label="Clonet One">
      <span
        ref={slotRef}
        id="logo-slot"
        className="clonet-brand-logo"
        aria-hidden="true"
      >
        <svg
          className="clonet-brand-logo"
          viewBox="390 239 300 278"
          xmlns="http://www.w3.org/2000/svg"
          fill="#fff"
          aria-hidden="true"
        >
          <path d="M529 239.5C452.5 239.5 390.5 301.5 390.5 378C390.5 454.5 452.5 516.5 529 516.5H638Q648 516.5 641.6 509.3L612.6 477.1Q608 472.3 601.5 472.3H529C477 472.3 434.7 430 434.7 378C434.7 326 477 283.7 529 283.7H600.9Q607.5 283.7 611.9 278.8L641.9 246.8Q648.6 239.5 638.4 239.5Z" />
          <rect x="551" y="359" width="138.8" height="38" rx="19" />
        </svg>
      </span>
      <span className="name" aria-hidden="true">
        lonet <b>One</b>
      </span>
    </div>
  );
}

function ProtocolPill({ protocol }: { protocol: ProtocolType }) {
  if (protocol === "amneziawg") {
    return <span className="proto-pill amneziawg">AmneziaWG</span>;
  }
  return <span className="proto-pill vless">VLESS</span>;
}

function PingBadge({
  ms,
  loading,
}: {
  ms: number | null | undefined;
  loading?: boolean;
}) {
  if (loading) {
    return (
      <span className="ping-pill pending" title="Измерение через туннель (3 замера)…">
        <Loader2 size={10} className="spin" />
      </span>
    );
  }
  if (ms === null || ms === undefined) {
    return (
      <span
        className="ping-pill idle"
        title="Пинг измеряется только через активный VPN-туннель (HTTP generate_204, медиана из 3)"
      >
        —
      </span>
    );
  }
  const tier = ms < 100 ? "good" : ms < 240 ? "warn" : "slow";
  return (
    <span
      className={`ping-pill ${tier}`}
      title="Медиана из 3 HTTP-замеров через активную локацию"
    >
      {ms} мс
    </span>
  );
}

export default function App() {
  const appRef = useRef<HTMLDivElement | null>(null);
  const paneRef = useRef<HTMLDivElement | null>(null);
  const slotRef = useRef<HTMLSpanElement | null>(null);
  const curtainRef = useRef<HTMLDivElement | null>(null);
  const introLogoRef = useRef<HTMLDivElement | null>(null);
  const finalMarkRef = useRef<SVGSVGElement | null>(null);
  const introVectorRef = useRef<SVGSVGElement | null>(null);
  const riseRef = useRef<SVGRectElement | null>(null);
  const dashRef = useRef<SVGRectElement | null>(null);
  const liftCRef = useRef<SVGGElement | null>(null);
  const liftDRef = useRef<SVGGElement | null>(null);
  const vectorRef = useRef<SVGGElement | null>(null);
  const [introActive, setIntroActive] = useState(true);

  const [initializing, setInitializing] = useState(true);
  const [sub, setSub] = useState<SubscriptionInfo | null>(null);
  const [previousSub, setPreviousSub] = useState<SubscriptionInfo | null>(null);
  const [hwid, setHwid] = useState<string>("");
  const [urlInput, setUrlInput] = useState("");
  const [subLoading, setSubLoading] = useState(false);
  const [refreshNote, setRefreshNote] = useState<string | null>(null);
  const [pingMap, setPingMap] = useState<Record<string, number | null>>({});
  const [pingLoading, setPingLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<NavTab>("home");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [keysOpen, setKeysOpen] = useState(false);
  const [addOpen, setAddOpen] = useState(false);
  const [addInput, setAddInput] = useState("");
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [appPickerOpen, setAppPickerOpen] = useState(false);
  const [appSearch, setAppSearch] = useState("");
  const [discoveredApps, setDiscoveredApps] = useState<DiscoveredApp[]>([]);
  const [appsScanning, setAppsScanning] = useState(false);
  const [appsScannedOnce, setAppsScannedOnce] = useState(false);
  const [winterTheme, setWinterTheme] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("clonet_winter_theme");
      return saved === null ? true : saved === "1";
    } catch {
      return true;
    }
  });
  const [splitTunnel, setSplitTunnel] = useState<SplitTunnelStorage>(() => {
    try {
      const raw = localStorage.getItem("clonet_split_tunnel");
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<SplitTunnelStorage> & {
          apps?: AppRule[];
        };
        if (parsed) {
          const mode: SplitTunnelMode =
            parsed.mode === "only_proxy" ? "only_proxy" : "bypass";
          if (
            Array.isArray(parsed.only_proxy_apps) ||
            Array.isArray(parsed.bypass_apps)
          ) {
            return {
              enabled: Boolean(parsed.enabled),
              mode,
              only_proxy_apps: Array.isArray(parsed.only_proxy_apps)
                ? parsed.only_proxy_apps
                : [],
              bypass_apps: Array.isArray(parsed.bypass_apps)
                ? parsed.bypass_apps
                : [],
            };
          }
          // Migrate single-list format into separate lists per mode
          if (Array.isArray(parsed.apps)) {
            return {
              enabled: Boolean(parsed.enabled),
              mode,
              only_proxy_apps: mode === "only_proxy" ? parsed.apps : [],
              bypass_apps: mode === "bypass" ? parsed.apps : [],
            };
          }
        }
      }
      // Migrate legacy string[] bypass list
      const oldRaw = localStorage.getItem("clonet_bypass_apps");
      if (oldRaw) {
        const oldList = JSON.parse(oldRaw) as string[];
        if (Array.isArray(oldList) && oldList.length > 0) {
          return {
            enabled: true,
            mode: "bypass",
            only_proxy_apps: [],
            bypass_apps: oldList.map((name) => ({
              name,
              path: "",
              match_mode: "name",
            })),
          };
        }
      }
    } catch {
      // ignore
    }
    return {
      enabled: false,
      mode: "only_proxy",
      only_proxy_apps: [],
      bypass_apps: [],
    };
  });
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const [sessionSec, setSessionSec] = useState(0);

  const [vpnStatus, setVpnStatus] = useState<VpnStatus>({
    state: "disconnected",
    active_server_id: null,
    active_server_name: null,
    active_protocol: null,
    message: null,
  });

  const isConnected = vpnStatus.state === "connected";
  const isBusy =
    vpnStatus.state === "connecting" || vpnStatus.state === "disconnecting";

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    (async () => {
      try {
        const [saved, deviceId, status] = await Promise.all([
          loadSavedSubscription(),
          getHwid(),
          getVpnStatus(),
        ]);
        setHwid(deviceId);
        setVpnStatus(status);
        if (saved) {
          setSub(saved);
          setSelectedId(saved.servers[0]?.id ?? null);
        }
        unlisten = await onVpnStatusChanged((next) => setVpnStatus(next));
      } catch (err) {
        setError(String(err));
      } finally {
        setInitializing(false);
      }
    })();
    return () => {
      unlisten?.();
    };
  }, []);

  // Session timer when connected
  useEffect(() => {
    if (!isConnected) {
      setSessionSec(0);
      return;
    }
    const id = window.setInterval(() => setSessionSec((s) => s + 1), 1000);
    return () => window.clearInterval(id);
  }, [isConnected]);

  // Exact Clonet 3.0 Mini App launch splash animation
  useEffect(() => {
    if (initializing || !introActive) return;

    const appEl = appRef.current;
    const paneEl = paneRef.current;
    const slotEl = slotRef.current;
    const curtainEl = curtainRef.current;
    const logoEl = introLogoRef.current;
    const finalMarkEl = finalMarkRef.current;
    const introVectorEl = introVectorRef.current;
    const riseEl = riseRef.current;
    const dashEl = dashRef.current;
    const liftCEl = liftCRef.current;
    const liftDEl = liftDRef.current;
    const vectorEl = vectorRef.current;

    if (
      !appEl ||
      !paneEl ||
      !slotEl ||
      !curtainEl ||
      !logoEl ||
      !finalMarkEl ||
      !introVectorEl ||
      !riseEl ||
      !dashEl ||
      !liftCEl ||
      !liftDEl ||
      !vectorEl ||
      !logoEl.animate
    ) {
      setIntroActive(false);
      return;
    }

    let cancelled = false;
    let vectorRaf = 0;
    let startRaf = 0;
    const clips: Animation[] = [];

    const drawVector = (frame: number) => {
      let i = 0;
      while (i < INTRO_LANDMARKS.length - 2 && frame > INTRO_LANDMARKS[i + 1][0]) {
        i++;
      }
      const [f0, y0, d0, x0, o0] = INTRO_LANDMARKS[i];
      const [f1, y1, d1, x1, o1] = INTRO_LANDMARKS[i + 1];
      const p = Math.min(1, Math.max(0, (frame - f0) / (f1 - f0)));
      const mix = (a: number, b: number) => a + (b - a) * p;
      const y = mix(y0, y1);
      const d = mix(d0, d1);
      const x = mix(x0, x1);
      riseEl.setAttribute("y", String(y));
      riseEl.setAttribute("height", String(Math.max(0, 523 - y)));
      dashEl.setAttribute("x", String(x));
      dashEl.setAttribute("width", String(710 - x));
      liftCEl.setAttribute("transform", `translate(0 ${d})`);
      liftDEl.setAttribute("transform", `translate(0 ${d * 0.35})`);
      vectorEl.setAttribute("opacity", String(mix(o0, o1)));
    };

    const runIntro = () => {
      if (cancelled) return;
      try {
        const s = slotEl.getBoundingClientRect();
        const a = appEl.getBoundingClientRect();
        const slotW = s.width > 0 ? s.width : 21;
        const slotH = s.height > 0 ? s.height : 19.5;
        const size = Math.min(120, (a.width > 0 ? a.width : 520) * 0.28);
        const fullH = (size * slotH) / slotW;
        const endScale = slotW / size;
        const dx = a.left + a.width / 2 - size / 2 - s.left;
        const dy = Math.max(a.top, 0) + a.height * 0.49 - fullH / 2 - s.top;

        logoEl.style.setProperty("--left", `${s.left}px`);
        logoEl.style.setProperty("--top", `${s.top}px`);
        logoEl.style.width = `${size}px`;
        logoEl.style.height = `${fullH}px`;
        logoEl.style.willChange = "transform";
        const initial = { transform: `translate3d(${dx}px,${dy}px,0) scale(1)` };
        const landed = { transform: `translate3d(0px,0px,0) scale(${endScale})` };
        logoEl.style.transform = initial.transform;
        logoEl.style.opacity = "1";
        slotEl.style.opacity = "0";

        const animate = (
          el: Element | null,
          frames: Keyframe[],
          options: KeyframeAnimationOptions
        ) => {
          if (!el) return;
          clips.push(el.animate(frames, { fill: "both", ...options }));
        };

        const reveal = 1450;
        const flightDuration = 670;
        const afterLanding = reveal + flightDuration;
        const fadeDuration = 600;
        const enterEase = "cubic-bezier(.58,.04,.16,1)";

        animate(curtainEl, [{ opacity: 1 }, { opacity: 0 }], {
          delay: afterLanding,
          duration: fadeDuration,
          easing: "ease-in-out",
        });
        animate(paneEl, [{ opacity: 0 }, { opacity: 1 }], {
          delay: afterLanding,
          duration: 340,
          easing: "ease-out",
        });

        drawVector(0);
        const begin = performance.now();
        const tickVector = (t: number) => {
          if (cancelled) return;
          const frame = Math.min(78, Math.max(0, (t - begin) * 0.06));
          drawVector(frame);
          if (frame < 78) vectorRaf = requestAnimationFrame(tickVector);
        };
        vectorRaf = requestAnimationFrame(tickVector);

        animate(introVectorEl, [{ opacity: 1 }, { opacity: 0 }], {
          delay: afterLanding,
          duration: 190,
          easing: "ease-in-out",
        });
        animate(finalMarkEl, [{ opacity: 0 }, { opacity: 1 }], {
          delay: afterLanding,
          duration: 190,
          easing: "ease-in-out",
        });
        animate(logoEl, [initial, landed], {
          delay: reveal,
          duration: flightDuration,
          easing: enterEase,
        });

        Promise.all(clips.map((c) => c.finished))
          .then(() => {
            if (cancelled) return;
            slotEl.style.opacity = "1";
            curtainEl.classList.add("done");
            setIntroActive(false);
          })
          .catch(() => {
            if (cancelled) return;
            slotEl.style.opacity = "1";
            setIntroActive(false);
          });
      } catch {
        slotEl.style.opacity = "1";
        setIntroActive(false);
      }
    };

    startRaf = requestAnimationFrame(runIntro);

    return () => {
      cancelled = true;
      cancelAnimationFrame(startRaf);
      cancelAnimationFrame(vectorRaf);
      clips.forEach((c) => c.cancel());
    };
  }, [initializing, introActive]);

  const selectedServer: ServerProfile | null = useMemo(() => {
    if (!sub || sub.servers.length === 0) return null;
    return sub.servers.find((s) => s.id === selectedId) ?? sub.servers[0];
  }, [sub, selectedId]);

  const activeServerId = vpnStatus.active_server_id;

  async function measureActiveTunnel() {
    if (!isConnected || !activeServerId || pingLoading) return;
    setPingLoading(true);
    try {
      const ms = await pingActiveTunnel();
      setPingMap((prev) => ({ ...prev, [activeServerId]: ms }));
    } catch {
      setPingMap((prev) => ({ ...prev, [activeServerId]: null }));
    } finally {
      setPingLoading(false);
    }
  }

  function detectFormatLabel(raw: string): string | null {
    const t = raw.trim();
    if (!t) return null;
    const low = t.toLowerCase();
    if (low.startsWith("http://") || low.startsWith("https://")) return "HTTPS-подписка";
    if (low.includes("[interface]") && low.includes("[peer]")) return "AmneziaWG .conf";
    if (low.includes("vless://") && (low.includes("amneziawg://") || low.includes("awg://")))
      return "VLESS + AmneziaWG";
    if (low.includes("vless://")) return "Ключ VLESS";
    if (low.includes("amneziawg://") || low.includes("awg://") || low.includes("vpn://"))
      return "Ключ AmneziaWG";
    return "Подписка / Base64";
  }

  async function submitSmartImport(rawText: string, fileTitle?: string) {
    const cleaned = rawText.trim();
    if (!cleaned) {
      setError("Вставьте ссылку, ключ или выберите .conf файл");
      return;
    }
    setError(null);
    setSubLoading(true);
    try {
      let info: SubscriptionInfo;
      if (cleaned.startsWith("http://") || cleaned.startsWith("https://")) {
        info = await fetchSubscription(cleaned);
      } else {
        info = await importManualConfig(cleaned, fileTitle);
      }
      setSub(info);
      setPreviousSub(null);
      if (!selectedId || !info.servers.some((s) => s.id === selectedId)) {
        setSelectedId(info.servers[0]?.id ?? null);
      }
      setUrlInput("");
      setAddInput("");
      setAddOpen(false);
      setPingMap({});
    } catch (err) {
      setError(String(err));
    } finally {
      setSubLoading(false);
    }
  }

  async function handleImport(e?: React.FormEvent) {
    if (e) e.preventDefault();
    await submitSmartImport(urlInput);
  }

  async function handlePasteFromClipboard() {
    try {
      const txt = await navigator.clipboard.readText();
      if (txt) {
        setAddInput(txt);
        setError(null);
      }
    } catch {
      setError("Не удалось прочитать буфер обмена — вставьте через Ctrl+V");
    }
  }

  function handleConfFileSelected(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result : "";
      if (text.trim()) {
        setAddInput(text);
        void submitSmartImport(text, file.name.replace(/\.conf$/i, ""));
      }
    };
    reader.readAsText(file);
    e.target.value = "";
  }

  async function handleRefresh() {
    if (!sub || subLoading) return;
    setError(null);
    setRefreshNote(null);
    setSubLoading(true);
    try {
      const info = await fetchSubscription(sub.url);
      setSub(info);
      if (
        selectedId &&
        !info.servers.some((server) => server.id === selectedId)
      ) {
        setSelectedId(info.servers[0]?.id ?? null);
      }
      const now = new Date();
      const hh = String(now.getHours()).padStart(2, "0");
      const mm = String(now.getMinutes()).padStart(2, "0");
      setRefreshNote(`Обновлено · ${hh}:${mm}`);
      setTimeout(() => setRefreshNote(null), 4000);
    } catch (err) {
      setError(String(err));
    } finally {
      setSubLoading(false);
    }
  }

  async function handleResetSub() {
    if (isConnected) {
      await disconnectVpn();
    }
    setPreviousSub(sub);
    setSub(null);
    setSelectedId(null);
    setPingMap({});
    setError(null);
    setActiveTab("home");
  }

  function handleCancelResetSub() {
    if (previousSub) {
      setSub(previousSub);
      setSelectedId(previousSub.servers[0]?.id ?? null);
      setPreviousSub(null);
      setUrlInput("");
      setError(null);
    }
  }

  async function handleToggleConnect() {
    if (!selectedServer || isBusy) return;
    setError(null);
    if (isConnected) {
      setVpnStatus((prev) => ({ ...prev, state: "disconnecting" }));
      try {
        const next = await disconnectVpn();
        setVpnStatus(next);
      } catch (err) {
        setVpnStatus((prev) => ({
          ...prev,
          state: "error",
          message: String(err),
        }));
      }
    } else {
      setVpnStatus({
        state: "connecting",
        active_server_id: selectedServer.id,
        active_server_name: selectedServer.name,
        active_protocol: selectedServer.protocol,
        message: null,
      });
      try {
        const payload: SplitTunnelConfig = {
          enabled: splitTunnel.enabled,
          mode: splitTunnel.mode,
          apps:
            splitTunnel.mode === "only_proxy"
              ? splitTunnel.only_proxy_apps
              : splitTunnel.bypass_apps,
        };
        const next = await connectVpn(selectedServer, payload);
        setVpnStatus(next);
        if (next.state === "connected") {
          // Run honest 3-sample HTTP probe through the newly connected tunnel
          setPingLoading(true);
          window.setTimeout(async () => {
            try {
              const ms = await pingActiveTunnel();
              setPingMap((prev) => ({ ...prev, [selectedServer.id]: ms }));
            } catch {
              setPingMap((prev) => ({ ...prev, [selectedServer.id]: null }));
            } finally {
              setPingLoading(false);
            }
          }, 600);
        } else if (next.state === "error" && next.message) {
          setError(next.message);
        }
      } catch (err) {
        setVpnStatus({
          state: "error",
          active_server_id: null,
          active_server_name: null,
          active_protocol: null,
          message: String(err),
        });
        setError(String(err));
      }
    }
  }

  function toggleWinterTheme() {
    setWinterTheme((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("clonet_winter_theme", next ? "1" : "0");
      } catch {
        // ignore
      }
      return next;
    });
  }

  const activeRuleApps =
    splitTunnel.mode === "only_proxy"
      ? splitTunnel.only_proxy_apps
      : splitTunnel.bypass_apps;

  function saveSplitTunnel(next: SplitTunnelStorage) {
    setSplitTunnel(next);
    try {
      localStorage.setItem("clonet_split_tunnel", JSON.stringify(next));
    } catch {
      // ignore
    }
  }

  function setSplitEnabled(enabled: boolean) {
    saveSplitTunnel({ ...splitTunnel, enabled });
  }

  function setSplitMode(mode: SplitTunnelMode) {
    saveSplitTunnel({ ...splitTunnel, mode });
  }

  function setActiveRuleApps(apps: AppRule[], forceEnable?: boolean) {
    if (splitTunnel.mode === "only_proxy") {
      saveSplitTunnel({
        ...splitTunnel,
        enabled: forceEnable ?? splitTunnel.enabled,
        only_proxy_apps: apps,
      });
    } else {
      saveSplitTunnel({
        ...splitTunnel,
        enabled: forceEnable ?? splitTunnel.enabled,
        bypass_apps: apps,
      });
    }
  }

  function addAppRule(rule: AppRule) {
    const key = (rule.path || rule.name).toLowerCase();
    if (activeRuleApps.some((a) => (a.path || a.name).toLowerCase() === key)) {
      return;
    }
    setActiveRuleApps([...activeRuleApps, rule], true);
  }

  function removeAppRule(idx: number) {
    setActiveRuleApps(activeRuleApps.filter((_, i) => i !== idx));
  }

  function toggleAppMatchMode(idx: number) {
    const updated = activeRuleApps.map((a, i) => {
      if (i !== idx) return a;
      if (!a.path) return a;
      return {
        ...a,
        match_mode: (a.match_mode === "path" ? "name" : "path") as
          | "path"
          | "name",
      };
    });
    setActiveRuleApps(updated);
  }

  async function scanInstalledApps(force = false) {
    if (appsScanning || (appsScannedOnce && !force)) return;
    setAppsScanning(true);
    try {
      const list = await discoverApps();
      setDiscoveredApps(list);
      setAppsScannedOnce(true);
    } catch {
      // ignore scan error; manual entry still works
    } finally {
      setAppsScanning(false);
    }
  }

  function openAppPicker() {
    setAppSearch("");
    setAppPickerOpen(true);
    void scanInstalledApps(false);
  }

  const filteredDiscoveredApps = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    if (!q) return discoveredApps.slice(0, 60);
    return discoveredApps
      .filter(
        (a) =>
          a.label.toLowerCase().includes(q) ||
          a.name.toLowerCase().includes(q) ||
          a.path.toLowerCase().includes(q)
      )
      .slice(0, 60);
  }, [appSearch, discoveredApps]);

  const manualExeCandidate = useMemo(() => {
    const q = appSearch.trim();
    if (!q) return null;
    if (q.includes("\\") || q.includes("/")) {
      const cleanPath = q.replace(/^"+|"+$/g, "");
      const parts = cleanPath.split(/[\\/]/);
      const name = parts[parts.length - 1] || cleanPath;
      return { name, path: cleanPath, match_mode: "path" as const };
    }
    const name = q.toLowerCase().endsWith(".exe") ? q : `${q}.exe`;
    return { name, path: "", match_mode: "name" as const };
  }, [appSearch]);

  async function handleCopyConfig(idx: number, content: string) {
    await navigator.clipboard.writeText(content);
    setCopiedIdx(idx);
    setTimeout(() => setCopiedIdx(null), 1600);
  }

  const connectionLabel = isConnected
    ? "Защита активна"
    : vpnStatus.state === "connecting"
      ? "Подключение…"
      : vpnStatus.state === "disconnecting"
        ? "Отключение…"
        : "Не подключено";

  const statusTone = isConnected
    ? "connected"
    : vpnStatus.state === "connecting" || vpnStatus.state === "disconnecting"
      ? "connecting"
      : "idle";

  return (
    <div
      className={`clonet-shell${isConnected ? " is-connected" : ""}`}
      ref={appRef}
    >
      {winterTheme && <SnowCanvas />}
      {winterTheme && <Garland />}
      <div className="ambient-glow" aria-hidden="true" />

      <div className="clonet-pane" ref={paneRef}>
        <header className="clonet-header">
          <ClonetLogo slotRef={slotRef} />
          <div className="header-right">
            <button
              type="button"
              className="clonet-badge"
              onClick={() => openSupportUrl()}
            >
              Поддержка
            </button>
            <button
              type="button"
              className="header-exit-btn"
              title="Выйти из Clonet One"
              onClick={() => quitApp()}
            >
              <LogOut size={14} />
            </button>
          </div>
        </header>

        <main className="clonet-main">
          {activeTab === "subscriptions" ? (
            <div className="tab-stack">
              <div className="section-head">
                <h1 className="page-title">Подписки</h1>
                <div style={{ display: "flex", gap: 6 }}>
                  {sub && sub.url && (
                    <button
                      type="button"
                      className="icon-pill-btn sm"
                      title="Обновить подписку"
                      disabled={subLoading}
                      onClick={handleRefresh}
                    >
                      <RefreshCw
                        size={14}
                        className={subLoading ? "spin" : undefined}
                      />
                    </button>
                  )}
                  <button
                    type="button"
                    className="ping-action-btn primary"
                    onClick={() => {
                      setError(null);
                      setAddOpen(true);
                    }}
                  >
                    <Plus size={13} />
                    <span>Добавить</span>
                  </button>
                </div>
              </div>

              {!sub ? (
                <section className="clonet-panel">
                  <p className="panel-title">Нет подключений</p>
                  <p className="clonet-meta" style={{ marginTop: 6 }}>
                    Добавьте ссылку на подписку, ключ VLESS / AmneziaWG или файл .conf.
                  </p>
                  <button
                    type="button"
                    className="incy-cta"
                    style={{ marginTop: 16 }}
                    onClick={() => setAddOpen(true)}
                  >
                    Добавить подключение
                  </button>
                </section>
              ) : (
                <div className="subs-grid">
                  <div className="subs-left">
                    <section className="clonet-panel">
                      <div className="provider-top">
                        <div>
                          <p className="panel-title">{sub.title || "Clonet One"}</p>
                          <p className="clonet-meta" style={{ marginTop: 4 }}>
                            {sub.is_active ? "Активна" : "Неактивна"}
                            {` · ${sub.expire_label}`}
                          </p>
                        </div>
                        <span
                          className={`sub-status-chip${sub.is_active ? " active" : " inactive"}`}
                        >
                          {sub.is_unlimited ? "∞" : sub.expire_label}
                        </span>
                      </div>

                      <div className="stat-grid">
                        <div className="stat-cell">
                          <span className="stat-label">Трафик</span>
                          <span className="stat-value">
                            {formatBytes(sub.upload_bytes + sub.download_bytes)}
                          </span>
                        </div>
                        <div className="stat-cell">
                          <span className="stat-label">Локаций</span>
                          <span className="stat-value">{sub.servers.length}</span>
                        </div>
                        {sub.devices_limit !== null && (
                          <div className="stat-cell">
                            <span className="stat-label">Устройства</span>
                            <span className="stat-value">
                              {sub.devices_used ?? 0} / {sub.devices_limit}
                            </span>
                          </div>
                        )}
                      </div>

                      {refreshNote && (
                        <p className="clonet-via" style={{ marginTop: 10 }}>
                          {refreshNote}
                        </p>
                      )}
                      {error && <div className="clonet-error">{error}</div>}
                    </section>

                    <div className="chip-actions" style={{ marginTop: 12 }}>
                      <button
                        type="button"
                        className="chip-btn"
                        onClick={() => setKeysOpen(true)}
                      >
                        <KeyRound size={15} />
                        <span>Ключи Amnezia</span>
                      </button>
                      <button
                        type="button"
                        className="chip-btn"
                        onClick={handleResetSub}
                      >
                        <Trash2 size={15} />
                        <span>Очистить</span>
                      </button>
                    </div>
                  </div>

                  <section className="clonet-panel subs-right">
                    <div className="card-head">
                      <span className="card-label">Серверы и ключи</span>
                    </div>
                    <div className="location-list">
                      {sub.servers.map((srv) => (
                        <div className="location-row static" key={srv.id}>
                          <div className="location-row-left">
                            <CountryFlag name={srv.name} />
                            <div className="location-row-main">
                              <span className="location-name">{srv.name}</span>
                              <span className="location-sub">
                                <ProtocolPill protocol={srv.protocol} />
                                <span className="endpoint-hint">
                                  {srv.address}:{srv.port}
                                </span>
                              </span>
                            </div>
                          </div>
                          <PingBadge
                            ms={pingMap[srv.id]}
                            loading={pingLoading && activeServerId === srv.id}
                          />
                        </div>
                      ))}
                    </div>
                  </section>
                </div>
              )}
            </div>
          ) : activeTab === "routing" ? (
            <div className="tab-stack narrow-wide">
              <div className="section-head">
                <h1 className="page-title">Правила</h1>
              </div>

              {(isConnected || isBusy) && (
                <div className="rules-lock-banner" role="status">
                  <div className="rules-lock-copy">
                    <Lock size={16} />
                    <span>
                      Туннель активен — правила можно менять только после
                      отключения VPN.
                    </span>
                  </div>
                  {isConnected && (
                    <button
                      type="button"
                      className="rules-lock-btn"
                      onClick={handleToggleConnect}
                    >
                      Отключить
                    </button>
                  )}
                </div>
              )}

              {!isConnected &&
                !isBusy &&
                splitTunnel.enabled &&
                selectedServer?.protocol === "amneziawg" && (
                  <div className="rules-warn-banner" role="note">
                    Фильтр по приложениям сейчас работает только на локациях{" "}
                    <b>VLESS</b>. Выбран <b>AmneziaWG</b> — весь трафик пойдёт
                    через туннель.
                  </div>
                )}

              <div className={`rules-editable${isConnected || isBusy ? " locked" : ""}`}>
                <section className="clonet-panel">
                <p className="card-label">Раздельное туннелирование</p>

                <button
                  type="button"
                  className="settings-row-btn"
                  style={{ marginTop: 10 }}
                  onClick={() => setSplitEnabled(!splitTunnel.enabled)}
                >
                  <span className="settings-row-left">
                    <Route size={16} color={splitTunnel.enabled ? "#3fb0f3" : "#8e96a3"} />
                    <span className="rule-toggle-copy">
                      <span>Прокси по приложениям</span>
                      <small>Маршрутизация трафика в режиме TUN</small>
                    </span>
                  </span>
                  <span
                    className={`toggle-pill${splitTunnel.enabled ? " on" : ""}`}
                    aria-hidden="true"
                  >
                    <i />
                  </span>
                </button>

                <div className="mode-seg">
                  <button
                    type="button"
                    className={`mode-seg-btn${splitTunnel.mode === "only_proxy" ? " active" : ""}`}
                    onClick={() => setSplitMode("only_proxy")}
                  >
                    {splitTunnel.mode === "only_proxy" && <Check size={13} />}
                    <span>Через VPN</span>
                  </button>
                  <button
                    type="button"
                    className={`mode-seg-btn${splitTunnel.mode === "bypass" ? " active" : ""}`}
                    onClick={() => setSplitMode("bypass")}
                  >
                    {splitTunnel.mode === "bypass" && <Check size={13} />}
                    <span>В обход VPN</span>
                  </button>
                </div>

                <p className="clonet-meta" style={{ marginTop: 10, fontSize: "0.82rem", color: "#c9d4e3" }}>
                  {splitTunnel.mode === "only_proxy"
                    ? "Только выбранные приложения работают через VPN. Остальные — напрямую."
                    : "Выбранные приложения работают напрямую. Остальные — через VPN."}
                </p>
              </section>

              <section className="clonet-panel">
                <div className="card-head">
                  <div>
                    <p className="panel-title" style={{ fontSize: "0.98rem" }}>
                      {splitTunnel.mode === "only_proxy"
                        ? "Приложения через VPN"
                        : "Приложения в обход VPN"}
                    </p>
                    <p className="clonet-meta" style={{ fontSize: "0.78rem", marginTop: 2 }}>
                      Выбрано: {activeRuleApps.length}
                    </p>
                  </div>
                  <button
                    type="button"
                    className="ping-action-btn primary"
                    onClick={openAppPicker}
                  >
                    <Plus size={13} />
                    <span>Добавить…</span>
                  </button>
                </div>

                <div className="rule-app-list">
                  {activeRuleApps.length === 0 ? (
                    <p className="clonet-meta" style={{ padding: "12px 0 4px" }}>
                      Список пуст — нажмите «Добавить…», чтобы найти приложение на компьютере.
                    </p>
                  ) : (
                    activeRuleApps.map((rule, idx) => {
                      const letter = (rule.name[0] || "A").toUpperCase();
                      return (
                        <div className="rule-app-card" key={`${rule.path || rule.name}-${idx}`}>
                          <div className="rule-app-top">
                            <span className="rule-app-icon" aria-hidden="true">
                              {letter}
                            </span>
                            <div className="rule-app-meta">
                              <span className="rule-app-name">{rule.name}</span>
                              {rule.path ? (
                                <span className="rule-app-path" title={rule.path}>
                                  {rule.path}
                                </span>
                              ) : (
                                <span className="rule-app-path">
                                  Сопоставление по имени файла
                                </span>
                              )}
                            </div>
                            <button
                              type="button"
                              className="key-del"
                              title="Удалить правило"
                              onClick={() => removeAppRule(idx)}
                            >
                              <X size={15} />
                            </button>
                          </div>

                          <div className="rule-app-foot">
                            <button
                              type="button"
                              className="match-mode-btn"
                              disabled={!rule.path}
                              onClick={() => toggleAppMatchMode(idx)}
                              title={
                                rule.path
                                  ? "Нажмите, чтобы переключить способ сопоставления"
                                  : "Для ручного ввода без пути доступно только по имени"
                              }
                            >
                              <span>
                                {rule.match_mode === "path" && rule.path
                                  ? "По полному пути"
                                  : "По имени файла"}
                              </span>
                              {rule.path && <ChevronDown size={12} />}
                            </button>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </section>
              </div>

              <section className="clonet-panel">
                <div className="settings-row-static" style={{ marginTop: 0 }}>
                  <span className="settings-row-left">
                    <Route size={16} color="#3fb0f3" />
                    <span>Правила доменов и RU-сервисов</span>
                  </span>
                  <span className="settings-row-meta" style={{ color: "var(--sub)" }}>
                    Скоро
                  </span>
                </div>
              </section>
            </div>
          ) : activeTab === "settings" ? (
            <div className="tab-stack narrow-wide">
              <div className="section-head">
                <h1 className="page-title">Настройки</h1>
              </div>

              <section className="clonet-panel">
                <p className="card-label">Система</p>
                <div className="settings-row-static">
                  <span className="settings-row-left">
                    <Shield size={16} color="#30d158" />
                    <span>Фоновая служба Clonet One</span>
                  </span>
                  <span className="settings-row-meta">Без UAC</span>
                </div>
              </section>

              <section className="clonet-panel">
                <p className="card-label">Оформление</p>
                <button
                  type="button"
                  className="settings-row-btn"
                  onClick={toggleWinterTheme}
                >
                  <span className="settings-row-left">
                    <Snowflake size={16} color="#6cc6f7" />
                    <span>Зимняя тема (снег и гирлянда)</span>
                  </span>
                  <span
                    className={`toggle-pill${winterTheme ? " on" : ""}`}
                    aria-hidden="true"
                  >
                    <i />
                  </span>
                </button>
              </section>

              <section className="clonet-panel about-card">
                <div className="about-mini">
                  <span>
                    Clonet One <b>{APP_VERSION}</b> ·{" "}
                    <span style={{ color: "var(--blue-2)" }}>
                      Powered by clonet.vpn
                    </span>
                  </span>
                  <button
                    type="button"
                    className="about-exit-link"
                    onClick={() => quitApp()}
                  >
                    Выйти
                  </button>
                </div>
              </section>
            </div>
          ) : initializing ? (
            <div className="center-loader">
              <Loader2 size={28} className="spin" color="#3fb0f3" />
              <span>Загрузка…</span>
            </div>
          ) : !sub ? (
            <form className="clonet-panel import-card" onSubmit={handleImport}>
              <h1 className="page-title" style={{ marginBottom: 4 }}>
                Добавить подключение
              </h1>
              <p className="clonet-meta" style={{ marginBottom: 14 }}>
                Вставьте подписку, ключ VLESS / AmneziaWG или выберите файл .conf.
              </p>

              <textarea
                className="clonet-input"
                rows={3}
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://..., vless://..., amneziawg://... или [Interface]"
                style={{ resize: "none" }}
                autoFocus
              />

              {detectFormatLabel(urlInput) && (
                <p className="format-hint">
                  Формат: <b>{detectFormatLabel(urlInput)}</b>
                </p>
              )}

              {error && <div className="clonet-error">{error}</div>}

              <button
                type="submit"
                className="incy-cta"
                style={{ marginTop: 14 }}
                disabled={subLoading}
              >
                {subLoading ? (
                  <>
                    <Loader2 size={18} className="spin" /> Загрузка…
                  </>
                ) : (
                  "Добавить подключение"
                )}
              </button>
              <button
                type="button"
                className="chip-btn"
                style={{ width: "100%", marginTop: 8 }}
                onClick={() => fileInputRef.current?.click()}
              >
                <FileUp size={15} />
                <span>Выбрать .conf файл</span>
              </button>
              {previousSub && (
                <button
                  type="button"
                  className="chip-btn"
                  style={{ width: "100%", marginTop: 8 }}
                  onClick={handleCancelResetSub}
                >
                  Назад
                </button>
              )}
              <p className="clonet-via">
                Multiple protocols. One client. ·{" "}
                {hwid ? `HWID: ${hwid.slice(0, 10)}…` : ""}
              </p>
            </form>
          ) : (
            <div className="home-grid">
              {/* Central Connection Hero */}
              <div className="power-stage">
                <div className={`status-caption ${statusTone}`}>
                  <i className="status-dot" aria-hidden="true" />
                  <span>{connectionLabel}</span>
                  {isConnected && (
                    <span className="session-timer">
                      · {formatTimer(sessionSec)}
                    </span>
                  )}
                </div>

                <button
                  type="button"
                  className={`power-btn ${statusTone}`}
                  disabled={!selectedServer || isBusy}
                  onClick={handleToggleConnect}
                  aria-label={isConnected ? "Отключить VPN" : "Подключить VPN"}
                >
                  <span className="power-ring" aria-hidden="true" />
                  <span className="power-inner">
                    {isBusy ? (
                      <Loader2 size={50} className="spin" />
                    ) : (
                      <Power size={50} strokeWidth={2.2} />
                    )}
                  </span>
                </button>

                {selectedServer && (
                  <div className="hero-selected-meta">
                    <CountryFlag name={selectedServer.name} />
                    <span className="hero-selected-name">
                      {selectedServer.name}
                    </span>
                    <ProtocolPill protocol={selectedServer.protocol} />
                  </div>
                )}

                {error && (
                  <div className="clonet-error" style={{ width: "100%" }}>
                    {error}
                  </div>
                )}
              </div>

              {/* Location Selector Card */}
              <section className="clonet-panel locations-card">
                <div className="card-head">
                  <span className="card-label">Локации</span>
                  <button
                    type="button"
                    className="ping-action-btn"
                    disabled={!isConnected || pingLoading}
                    onClick={measureActiveTunnel}
                    title={
                      isConnected
                        ? "Замерить HTTP RTT через активный туннель (медиана из 3)"
                        : "Подключитесь к локации, чтобы измерить реальную задержку"
                    }
                  >
                    <Activity
                      size={13}
                      className={pingLoading ? "ping-pulse" : undefined}
                    />
                    <span>{pingLoading ? "Замер…" : "Пинг"}</span>
                  </button>
                </div>

                <div className="location-list">
                  {sub.servers.map((srv) => {
                    const isSelected = srv.id === selectedServer?.id;
                    const isActiveTunnel =
                      isConnected && activeServerId === srv.id;
                    return (
                      <button
                        key={srv.id}
                        type="button"
                        className={`location-row${isSelected ? " selected" : ""}${isActiveTunnel ? " live" : ""}`}
                        onClick={() => setSelectedId(srv.id)}
                      >
                        <div className="location-row-left">
                          <CountryFlag name={srv.name} />
                          <div className="location-row-main">
                            <span className="location-name">{srv.name}</span>
                            <span className="location-sub">
                              <ProtocolPill protocol={srv.protocol} />
                              {isActiveTunnel && (
                                <span className="live-tag">Активно</span>
                              )}
                            </span>
                          </div>
                        </div>
                        <div className="location-row-right">
                          <PingBadge
                            ms={pingMap[srv.id]}
                            loading={pingLoading && isActiveTunnel}
                          />
                          {isSelected && (
                            <Check size={16} color={isActiveTunnel ? "#30d158" : "#3fb0f3"} />
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </section>

              {/* Quick chips */}
              <div className="chip-actions home-chips">
                <button
                  type="button"
                  className="chip-btn"
                  onClick={() => {
                    setError(null);
                    setAddOpen(true);
                  }}
                >
                  <Plus size={15} />
                  <span>Добавить</span>
                </button>
                <button
                  type="button"
                  className="chip-btn"
                  onClick={() => setActiveTab("routing")}
                >
                  <Route size={15} />
                  <span>Исключения</span>
                  {splitTunnel.enabled && activeRuleApps.length > 0 && (
                    <span className="chip-badge">{activeRuleApps.length}</span>
                  )}
                </button>
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Hidden .conf file input */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".conf,.txt"
        style={{ display: "none" }}
        onChange={handleConfFileSelected}
      />

      {/* Floating Glass Pill Dock — 4 clean sections */}
      <nav className="floating-dock" aria-label="Навигация">
        <button
          type="button"
          className={`dock-item${activeTab === "home" ? " active" : ""}`}
          onClick={() => setActiveTab("home")}
        >
          <Shield size={14} />
          <span>Главная</span>
        </button>
        <button
          type="button"
          className={`dock-item${activeTab === "subscriptions" ? " active" : ""}`}
          onClick={() => setActiveTab("subscriptions")}
        >
          <Server size={14} />
          <span>Подписки</span>
        </button>
        <button
          type="button"
          className={`dock-item${activeTab === "routing" ? " active" : ""}`}
          onClick={() => setActiveTab("routing")}
        >
          <Route size={14} />
          <span>Правила</span>
        </button>
        <button
          type="button"
          className={`dock-item${activeTab === "settings" ? " active" : ""}`}
          onClick={() => setActiveTab("settings")}
        >
          <Settings size={14} />
          <span>Настройки</span>
        </button>
      </nav>

      {/* Bottom Sheet: Instant App Picker for Split Tunneling */}
      {appPickerOpen && (
        <div
          className="sheet-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setAppPickerOpen(false);
          }}
        >
          <div className="sheet picker-sheet">
            <div className="grabber" aria-hidden="true" />
            <div className="card-head">
              <div>
                <h2>Добавить приложение</h2>
                <p className="sheet-sub">
                  Введите название — путь подставится автоматически.
                </p>
              </div>
              <button
                type="button"
                className="icon-pill-btn sm"
                title="Пересканировать приложения"
                disabled={appsScanning}
                onClick={() => scanInstalledApps(true)}
              >
                <RefreshCw
                  size={14}
                  className={appsScanning ? "spin" : undefined}
                />
              </button>
            </div>

            <div className="picker-search-wrap">
              <Search size={15} className="picker-search-icon" />
              <input
                type="text"
                className="clonet-input picker-search-input"
                value={appSearch}
                onChange={(e) => setAppSearch(e.target.value)}
                placeholder="Например: vivaldi, discord, telegram, steam…"
                autoFocus
              />
            </div>

            <div className="picker-list">
              {appsScanning && discoveredApps.length === 0 ? (
                <div className="picker-empty">
                  <Loader2 size={18} className="spin" color="#3fb0f3" />
                  <span>Поиск установленных и запущенных программ…</span>
                </div>
              ) : (
                <>
                  {filteredDiscoveredApps.map((app) => {
                    const alreadyAdded = activeRuleApps.some(
                      (a) =>
                        (a.path || a.name).toLowerCase() ===
                        app.path.toLowerCase()
                    );
                    return (
                      <button
                        type="button"
                        key={app.path}
                        className={`picker-row${alreadyAdded ? " added" : ""}`}
                        onClick={() => {
                          addAppRule({
                            name: app.name,
                            path: app.path,
                            match_mode: "path",
                          });
                          setAppPickerOpen(false);
                        }}
                      >
                        <span className="rule-app-icon sm" aria-hidden="true">
                          {(app.label[0] || app.name[0] || "A").toUpperCase()}
                        </span>
                        <div className="picker-row-main">
                          <div className="picker-row-title">
                            <span>{app.label}</span>
                            <span className="picker-exe">{app.name}</span>
                            {app.running && (
                              <span className="picker-running">Запущено</span>
                            )}
                          </div>
                          <span className="rule-app-path" title={app.path}>
                            {app.path}
                          </span>
                        </div>
                        {alreadyAdded && <Check size={15} color="#30d158" />}
                      </button>
                    );
                  })}

                  {manualExeCandidate && (
                    <button
                      type="button"
                      className="picker-row manual"
                      onClick={() => {
                        addAppRule(manualExeCandidate);
                        setAppPickerOpen(false);
                      }}
                    >
                      <span className="rule-app-icon sm manual" aria-hidden="true">
                        <Plus size={14} />
                      </span>
                      <div className="picker-row-main">
                        <span className="picker-row-title">
                          <span>Добавить вручную: {manualExeCandidate.name}</span>
                        </span>
                        <span className="rule-app-path">
                          {manualExeCandidate.path || "Сопоставление по имени файла"}
                        </span>
                      </div>
                    </button>
                  )}

                  {!appsScanning &&
                    filteredDiscoveredApps.length === 0 &&
                    !manualExeCandidate && (
                      <div className="picker-empty">
                        <span>Ничего не найдено</span>
                      </div>
                    )}
                </>
              )}
            </div>

            <button
              type="button"
              className="chip-btn"
              style={{ width: "100%", marginTop: 12 }}
              onClick={() => setAppPickerOpen(false)}
            >
              Закрыть
            </button>
          </div>
        </div>
      )}

      {/* Bottom Sheet: Smart Universal Import */}
      {addOpen && (
        <div
          className="sheet-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setAddOpen(false);
          }}
        >
          <div className="sheet">
            <div className="grabber" aria-hidden="true" />
            <h2>Добавить подключение</h2>
            <p className="sheet-sub">
              Автоопределение: HTTPS-подписка, vless://, amneziawg://, vpn:// или .conf.
            </p>

            <textarea
              className="clonet-input"
              rows={4}
              value={addInput}
              onChange={(e) => setAddInput(e.target.value)}
              placeholder="Вставьте ссылку, ключ или содержимое .conf файла…"
              style={{ marginTop: 12, resize: "none" }}
              autoFocus
            />

            {detectFormatLabel(addInput) && (
              <p className="format-hint">
                Определён формат: <b>{detectFormatLabel(addInput)}</b>
              </p>
            )}

            {error && <div className="clonet-error">{error}</div>}

            <div className="chip-actions" style={{ marginTop: 12 }}>
              <button
                type="button"
                className="chip-btn"
                onClick={handlePasteFromClipboard}
              >
                <ClipboardPaste size={15} />
                <span>Из буфера</span>
              </button>
              <button
                type="button"
                className="chip-btn"
                onClick={() => fileInputRef.current?.click()}
              >
                <FileUp size={15} />
                <span>Файл .conf</span>
              </button>
            </div>

            <button
              type="button"
              className="incy-cta"
              style={{ marginTop: 12 }}
              disabled={subLoading}
              onClick={() => submitSmartImport(addInput)}
            >
              {subLoading ? (
                <>
                  <Loader2 size={16} className="spin" /> Добавление…
                </>
              ) : (
                "Добавить"
              )}
            </button>
          </div>
        </div>
      )}

      {/* Bottom Sheet: Amnezia Keys */}
      {keysOpen && sub && (
        <div
          className="sheet-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setKeysOpen(false);
          }}
        >
          <div className="sheet">
            <div className="grabber" aria-hidden="true" />
            <h2>Ключи Amnezia</h2>
            <p className="sheet-sub">
              Найдено ключей: {sub.raw_amnezia_configs.length}
            </p>
            <div className="key-list">
              {sub.raw_amnezia_configs.length === 0 ? (
                <p className="sheet-sub" style={{ padding: "14px 0" }}>
                  В этой подписке нет отдельных ключей AmneziaWG.
                </p>
              ) : (
                sub.raw_amnezia_configs.map((cfg, idx) => (
                  <div className="key-row" key={idx}>
                    <div className="key-meta">
                      <div className="key-title">{cfg.name}</div>
                      <div className="key-sub">
                        <i
                          className="clonet-dot"
                          style={{
                            width: 7,
                            height: 7,
                            color: "var(--green)",
                          }}
                        />
                        <span>AmneziaWG</span>
                      </div>
                    </div>
                    <button
                      type="button"
                      className="key-copy"
                      onClick={() => handleCopyConfig(idx, cfg.content)}
                    >
                      {copiedIdx === idx ? "Готово!" : "Скопировать"}
                    </button>
                  </div>
                ))
              )}
            </div>
            <button
              type="button"
              className="incy-cta"
              style={{ marginTop: 16 }}
              onClick={() => setKeysOpen(false)}
            >
              Назад
            </button>
          </div>
        </div>
      )}

      {/* Exact Clonet 3.0 Intro Splash Curtain & Animated Vector Logo */}
      {introActive && (
        <>
          <div id="clonet-curtain" ref={curtainRef} aria-hidden="true" />
          <div id="clonet-intro-logo" ref={introLogoRef} aria-hidden="true">
            <svg
              ref={finalMarkRef}
              className="final-mark"
              viewBox="390 239 300 278"
              xmlns="http://www.w3.org/2000/svg"
              fill="#fff"
            >
              <path d="M529 239.5C452.5 239.5 390.5 301.5 390.5 378C390.5 454.5 452.5 516.5 529 516.5H638Q648 516.5 641.6 509.3L612.6 477.1Q608 472.3 601.5 472.3H529C477 472.3 434.7 430 434.7 378C434.7 326 477 283.7 529 283.7H600.9Q607.5 283.7 611.9 278.8L641.9 246.8Q648.6 239.5 638.4 239.5Z" />
              <rect x="551" y="359" width="138.8" height="38" rx="19" />
            </svg>
            <svg
              ref={introVectorRef}
              className="intro-vector"
              viewBox="260 150 560 490"
              xmlns="http://www.w3.org/2000/svg"
              aria-hidden="true"
            >
              <defs>
                <clipPath id="clonet-cut-c">
                  <rect ref={riseRef} x="250" y="517" width="510" height="0" />
                </clipPath>
                <clipPath id="clonet-cut-d">
                  <rect ref={dashRef} x="709" y="350" width="0" height="62" />
                </clipPath>
              </defs>
              <g ref={vectorRef} fill="#fff">
                <g ref={liftCRef}>
                  <path
                    d="M529 239.5C452.5 239.5 390.5 301.5 390.5 378C390.5 454.5 452.5 516.5 529 516.5H638Q648 516.5 641.6 509.3L612.6 477.1Q608 472.3 601.5 472.3H529C477 472.3 434.7 430 434.7 378C434.7 326 477 283.7 529 283.7H600.9Q607.5 283.7 611.9 278.8L641.9 246.8Q648.6 239.5 638.4 239.5Z"
                    clipPath="url(#clonet-cut-c)"
                  />
                </g>
                <g ref={liftDRef}>
                  <rect
                    x="551"
                    y="359"
                    width="138.8"
                    height="38"
                    rx="19"
                    clipPath="url(#clonet-cut-d)"
                  />
                </g>
              </g>
            </svg>
          </div>
        </>
      )}
    </div>
  );
}
