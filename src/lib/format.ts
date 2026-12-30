import type { ProtocolType } from "../types";
import { stripFlag } from "./country";

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 МБ";
  const gb = bytes / 1024 ** 3;
  if (gb >= 1) return `${gb.toFixed(gb >= 10 ? 0 : 1)} ГБ`;
  const mb = bytes / 1024 ** 2;
  if (mb >= 1) return `${mb.toFixed(0)} МБ`;
  return `${Math.max(1, Math.round(bytes / 1024))} КБ`;
}

/** Speed in bytes/second → "12,4 МБ/с". */
export function formatSpeed(bps: number): { value: string; unit: string } {
  if (!bps || bps < 1) return { value: "0", unit: "КБ/с" };
  const kb = bps / 1024;
  if (kb < 1000) return { value: kb < 10 ? kb.toFixed(1) : kb.toFixed(0), unit: "КБ/с" };
  const mb = kb / 1024;
  return { value: mb < 10 ? mb.toFixed(1) : mb.toFixed(0), unit: "МБ/с" };
}

export function formatTimer(totalSec: number): string {
  const s = Math.max(0, Math.floor(totalSec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const ss = String(s % 60).padStart(2, "0");
  const mm = String(m).padStart(2, "0");
  return h > 0 ? `${String(h).padStart(2, "0")}:${mm}:${ss}` : `${mm}:${ss}`;
}

export function formatClock(ts: number): string {
  const d = new Date(ts);
  return [d.getHours(), d.getMinutes(), d.getSeconds()]
    .map((n) => String(n).padStart(2, "0"))
    .join(":");
}

const PROTOCOL_WORDS = [
  "vless",
  "trojan",
  "shadowsocks",
  "ss",
  "vmess",
  "hysteria2",
  "hy2",
  "tuic",
  "amneziawg",
  "awg",
  "wireguard",
];

/** "Финляндия · YT без рекламы" → { title: "Финляндия", note: "YT без рекламы" }. */
export function splitServerName(name: string): { title: string; note: string | null } {
  const parts = stripFlag(name).split(/\s+[·|—-]\s+/).map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return { title: name, note: null };
  if (parts.length === 1) return { title: parts[0], note: null };
  const first = parts[0].toLowerCase();
  if (PROTOCOL_WORDS.includes(first)) {
    return { title: parts[1], note: parts.slice(2).join(" · ") || null };
  }
  const last = parts[parts.length - 1].toLowerCase();
  if (PROTOCOL_WORDS.includes(last)) {
    return { title: parts[0], note: parts.slice(1, -1).join(" · ") || null };
  }
  return { title: parts[0], note: parts.slice(1).join(" · ") };
}

export function protocolLabel(p: ProtocolType): string {
  switch (p) {
    case "amneziawg":
      return "AmneziaWG";
    case "vless":
      return "VLESS";
    case "trojan":
      return "Trojan";
    case "shadowsocks":
      return "SS";
    case "vmess":
      return "VMess";
    case "hysteria2":
      return "Hy2";
    case "tuic":
      return "TUIC";
    default:
      return "Другой";
  }
}

export function transportLabel(t?: string | null): string | null {
  if (!t) return null;
  switch (t.toLowerCase()) {
    case "xhttp":
    case "splithttp":
      return "xHTTP";
    case "ws":
      return "WS";
    case "grpc":
      return "gRPC";
    case "httpupgrade":
      return "HTTPUp";
    case "http":
    case "h2":
      return "H2";
    case "kcp":
    case "mkcp":
      return "mKCP";
    case "tcp+http":
      return "TCP+HTTP";
    default:
      return t.toUpperCase();
  }
}

export function isWebLink(text: string): boolean {
  return /^https?:\/\/\S+$/i.test(text.trim());
}

/** «1 приложение», «2 приложения», «5 приложений», «21 приложение». */
export function plural(n: number, one: string, few: string, many: string): string {
  const d = n % 10;
  const h = n % 100;
  if (d === 1 && h !== 11) return one;
  if (d >= 2 && d <= 4 && (h < 12 || h > 14)) return few;
  return many;
}

export function detectFormatLabel(raw: string): string | null {
  const t = raw.trim();
  if (!t) return null;
  const low = t.toLowerCase();
  if (isWebLink(t)) return "Ссылка на подписку";
  if (low.includes("[interface]") && low.includes("[peer]")) return "Конфиг AmneziaWG (.conf)";
  if (low.includes("vless://") && (low.includes("amneziawg://") || low.includes("awg://")))
    return "VLESS + AmneziaWG";
  if (low.includes("vless://")) return "Ключ VLESS";
  if (low.includes("trojan://")) return "Ключ Trojan";
  if (low.includes("vmess://")) return "Ключ VMess";
  if (low.includes("hysteria2://") || low.includes("hy2://")) return "Ключ Hysteria2";
  if (low.includes("tuic://")) return "Ключ TUIC";
  if (low.includes("ss://")) return "Ключ Shadowsocks";
  if (/\b(wg|wireguard):\/\//.test(low)) return "Ключ WireGuard";
  if (low.includes("amneziawg://") || low.includes("awg://") || low.includes("vpn://"))
    return "Ключ AmneziaWG";
  return "Подписка (Base64)";
}

/** Hides keys, UUIDs, IPs, tokens and the Windows user name so logs are safe to share. */
export function maskSensitive(text: string): string {
  return text
    .replace(/(vless|vmess|trojan|hysteria2|hy2|tuic|ss|amneziawg|awg|wireguard|wg|vpn):\/\/\S+/gi, "$1://…")
    .replace(/(https?:\/\/[^/\s]+)\/\S*/gi, "$1/…")
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, "••••-uuid-••••")
    .replace(/\b(?!127\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?\b/g, "•.•.•.•")
    .replace(/(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}(?::|[0-9a-f]{1,4}|(?::[0-9a-f]{1,4}){1,5})(?![\w:])/gi, (m) =>
      /^\d{1,2}:\d{2}:\d{2}$/.test(m) ? m : "•:•:•"
    )
    .replace(/[A-Za-z0-9+/_-]{42,}={0,2}/g, "••• key •••")
    .replace(/Users\\[^\\\s]+/gi, "Users\\•••");
}

export type LogLevel = "debug" | "info" | "warn" | "error";

export function detectLogLevel(text: string): LogLevel {
  if (/\b(FATAL|ERROR|panic)\b/i.test(text)) return "error";
  if (/\bWARN(ING)?\b/i.test(text)) return "warn";
  if (/\bDEBUG\b/i.test(text)) return "debug";
  return "info";
}
