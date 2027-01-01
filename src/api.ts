import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type {
  AutostartState,
  DiscoveredApp,
  LogLine,
  TrafficSample,
  ServerProfile,
  SplitTunnelConfig,
  SubscriptionInfo,
  UpdateInfo,
  UpdateProgress,
  VpnStatus,
} from "./types";

function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const DEMO_SUBSCRIPTION: SubscriptionInfo = {
  id: "sub-demo-1",
  url: "https://example.invalid/incy/s/demo",
  title: "Clonet Demo",
  is_active: true,
  is_unlimited: true,
  expire_timestamp: null,
  expire_label: "бессрочно",
  upload_bytes: 0,
  download_bytes: 0,
  total_bytes: 0,
  devices_used: 4,
  devices_limit: 4,
  update_interval_hours: 12,
  hwid: "demo-win-hwid-preview",
  servers: [
    {
      id: "demo-vless-1",
      name: "Нидерланды · VLESS",
      country: "Нидерланды",
      protocol: "vless",
      address: "nl.example.invalid",
      port: 443,
      raw: "vless://00000000-0000-0000-0000-000000000000@nl.example.invalid:443?security=reality#NL",
      provider_id: "sub-demo-1",
      provider_title: "Clonet Demo",
    },
    {
      id: "demo-awg-1",
      name: "Эстония · AmneziaWG",
      country: "Эстония",
      protocol: "amneziawg",
      address: "0.0.0.0",
      port: 51820,
      raw: "[Interface]\nPrivateKey = DEMO\nAddress = 10.8.1.2/32\nJc = 4\nJmin = 40\nJmax = 70\n",
      provider_id: "sub-demo-1",
      provider_title: "Clonet Demo",
    },
    {
      id: "demo-hy2-1",
      name: "Германия · Hysteria2",
      country: "Германия",
      protocol: "hysteria2",
      address: "de.example.invalid",
      port: 443,
      raw: "hysteria2://demo@de.example.invalid:443/#DE",
      provider_id: "sub-demo-1",
      provider_title: "Clonet Demo",
    },
    {
      id: "demo-trojan-1",
      name: "Финляндия · Trojan",
      country: "Финляндия",
      protocol: "trojan",
      address: "fi.example.invalid",
      port: 443,
      raw: "trojan://demo@fi.example.invalid:443/#FI",
      provider_id: "sub-demo-1",
      provider_title: "Clonet Demo",
    },
    {
      id: "demo-tuic-1",
      name: "Швеция · TUIC",
      country: "Швеция",
      protocol: "tuic",
      address: "se.example.invalid",
      port: 443,
      raw: "tuic://00000000-0000-0000-0000-000000000000:demo@se.example.invalid:443/#SE",
      provider_id: "sub-demo-1",
      provider_title: "Clonet Demo",
    },
  ],
  raw_amnezia_configs: [
    {
      name: "Эстония · AmneziaWG",
      content:
        "[Interface]\nPrivateKey = DEMO\nAddress = 10.8.1.2/32\nDNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 70\n",
    },
  ],
  fetched_at: Date.now(),
};

let demoRx = 148_900_000;
let demoTx = 24_600_000;

export async function getHwid(): Promise<string> {
  if (!isTauri()) return "demo-win-hwid-preview";
  return invoke<string>("get_hwid");
}

export async function loadSubscriptions(): Promise<SubscriptionInfo[]> {
  if (!isTauri()) return [DEMO_SUBSCRIPTION];
  return invoke<SubscriptionInfo[]>("load_subscriptions");
}

export async function fetchSubscription(url: string): Promise<SubscriptionInfo[]> {
  if (!isTauri()) {
    await new Promise((r) => setTimeout(r, 500));
    return [{ ...DEMO_SUBSCRIPTION, url }];
  }
  return invoke<SubscriptionInfo[]>("fetch_subscription", { url });
}

export async function refreshSubscription(subId: string): Promise<SubscriptionInfo[]> {
  if (!isTauri()) {
    await new Promise((r) => setTimeout(r, 400));
    return [DEMO_SUBSCRIPTION];
  }
  return invoke<SubscriptionInfo[]>("refresh_subscription", { subId });
}

export async function importManualConfig(
  content: string,
  title?: string
): Promise<SubscriptionInfo[]> {
  if (!isTauri()) {
    await new Promise((r) => setTimeout(r, 300));
    return [DEMO_SUBSCRIPTION];
  }
  return invoke<SubscriptionInfo[]>("import_manual_config", {
    content,
    title: title ?? null,
  });
}

export async function clearSubscription(): Promise<void> {
  if (!isTauri()) return;
  return invoke<void>("clear_subscription");
}

export async function removeSubscription(subId: string): Promise<SubscriptionInfo[]> {
  if (!isTauri()) return [];
  return invoke<SubscriptionInfo[]>("remove_subscription", { subId });
}

export async function deleteServer(serverId: string): Promise<SubscriptionInfo[]> {
  if (!isTauri()) return [];
  return invoke<SubscriptionInfo[]>("delete_server", { serverId });
}

export async function getVpnStatus(): Promise<VpnStatus> {
  if (!isTauri()) {
    return {
      state: "disconnected",
      active_server_id: null,
      active_server_name: null,
      active_protocol: null,
      message: null,
    };
  }
  return invoke<VpnStatus>("get_vpn_status");
}

export async function connectVpn(
  server: ServerProfile,
  splitTunnel: SplitTunnelConfig
): Promise<VpnStatus> {
  if (!isTauri()) {
    await new Promise((r) => setTimeout(r, 700));
    return {
      state: "connected",
      active_server_id: server.id,
      active_server_name: server.name,
      active_protocol: server.protocol,
      message: null,
      connected_at: Date.now() - 842_000,
    };
  }
  return invoke<VpnStatus>("connect_vpn", { server, splitTunnel });
}

export async function discoverApps(): Promise<DiscoveredApp[]> {
  if (!isTauri()) {
    return [
      {
        label: "Discord",
        name: "Discord.exe",
        path: "C:\\Users\\User\\AppData\\Local\\Discord\\app-1.0.9163\\Discord.exe",
        running: true,
      },
      {
        label: "Telegram",
        name: "Telegram.exe",
        path: "C:\\Users\\User\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe",
        running: true,
      },
      {
        label: "Google Chrome",
        name: "chrome.exe",
        path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        running: true,
      },
      {
        label: "Vivaldi",
        name: "vivaldi.exe",
        path: "C:\\Users\\User\\AppData\\Local\\Vivaldi\\Application\\vivaldi.exe",
        running: false,
      },
      {
        label: "Steam",
        name: "steam.exe",
        path: "C:\\Program Files (x86)\\Steam\\steam.exe",
        running: false,
      },
    ];
  }
  return invoke<DiscoveredApp[]>("discover_apps");
}

export async function getAppIcons(paths: string[]): Promise<Record<string, string>> {
  if (!isTauri() || paths.length === 0) return {};
  return invoke<Record<string, string>>("get_app_icons", { paths });
}

export async function disconnectVpn(): Promise<VpnStatus> {
  if (!isTauri()) {
    await new Promise((r) => setTimeout(r, 300));
    return {
      state: "disconnected",
      active_server_id: null,
      active_server_name: null,
      active_protocol: null,
      message: null,
    };
  }
  return invoke<VpnStatus>("disconnect_vpn");
}

export async function onVpnStatusChanged(
  cb: (status: VpnStatus) => void
): Promise<() => void> {
  if (!isTauri()) return () => {};
  return listen<VpnStatus>("vpn-status-changed", (event) => cb(event.payload));
}

export async function pingActiveTunnel(): Promise<number | null> {
  if (!isTauri()) {
    return 28;
  }
  return invoke<number | null>("ping_active_tunnel");
}

/** Внешний IP через туннель (запрос делает само приложение, а не окно). */
export async function getExternalIp(): Promise<string> {
  if (!isTauri()) {
    return "198.51.100.42";
  }
  return invoke<string>("get_external_ip");
}

/** Окно спрятано в трей или снова показано. */
export async function onWindowVisible(cb: (visible: boolean) => void): Promise<() => void> {
  if (!isTauri()) return () => {};
  return listen<boolean>("window-visible", (event) => cb(event.payload));
}

export async function quitApp(): Promise<void> {
  if (!isTauri()) return;
  return invoke<void>("quit_app");
}

export async function getTraffic(): Promise<TrafficSample | null> {
  if (!isTauri()) {
    demoRx += 6_400_000;
    demoTx += 850_000;
    return {
      rx_bytes: demoRx,
      tx_bytes: demoTx,
      adapter_found: true,
    };
  }
  return invoke<TrafficSample>("get_traffic");
}

export async function readLogs(): Promise<LogLine[]> {
  if (!isTauri()) {
    return [
      { source: "app", text: "INFO demo mode: no core logs in browser preview" },
    ];
  }
  return invoke<LogLine[]>("read_logs");
}

export async function openExternal(url: string): Promise<void> {
  if (!isTauri()) {
    window.open(url, "_blank", "noopener,noreferrer");
    return;
  }
  return invoke<void>("open_external_url", { url });
}

export const SUPPORT_URL = "https://t.me/veynero";
export const REPO_URL = "https://github.com/Veynero/clonet-one";

export async function openSupportUrl(): Promise<void> {
  return openExternal(SUPPORT_URL);
}

export async function checkUpdate(): Promise<UpdateInfo | null> {
  if (!isTauri()) return null;
  return invoke<UpdateInfo | null>("check_update");
}

export async function getAutostart(): Promise<AutostartState> {
  if (!isTauri()) return { enabled: false, minimized: true };
  return invoke<AutostartState>("get_autostart");
}

export async function setAutostart(
  enabled: boolean,
  minimized: boolean
): Promise<AutostartState> {
  if (!isTauri()) return { enabled, minimized };
  return invoke<AutostartState>("set_autostart", { enabled, minimized });
}

export async function downloadUpdate(url: string, sha256: string): Promise<string> {
  return invoke<string>("download_update", { url, sha256 });
}

export async function installUpdate(path: string): Promise<void> {
  return invoke<void>("install_update", { path });
}

export async function onUpdateProgress(
  cb: (progress: UpdateProgress) => void
): Promise<() => void> {
  if (!isTauri()) return () => {};
  return listen<UpdateProgress>("update-progress", (event) => cb(event.payload));
}

export const windowControls = {
  minimize: async () => {
    if (isTauri()) await getCurrentWindow().minimize();
  },
  toggleMaximize: async () => {
    if (isTauri()) await getCurrentWindow().toggleMaximize();
  },
  isMaximized: async (): Promise<boolean> =>
    isTauri() ? getCurrentWindow().isMaximized() : false,
  hide: async () => {
    if (isTauri()) await invoke<void>("hide_window");
  },
};
