export type ProtocolType =
  | "vless"
  | "trojan"
  | "shadowsocks"
  | "vmess"
  | "hysteria2"
  | "tuic"
  | "amneziawg"
  | "unknown";

export interface ServerProfile {
  id: string;
  name: string;
  country: string;
  protocol: ProtocolType;
  address: string;
  port: number;
  raw: string;
  /** Добавлен вручную, а не из подписки. */
  manual?: boolean;
  /** Транспорт (xhttp, ws, grpc, httpupgrade, h2, tcp+http и т.п.). */
  transport?: string | null;
  /** Причина, почему ядро sing-box не поддерживает этот узел. */
  unsupported_reason?: string | null;
  /** Идентификатор провайдера (подписки или `manual`). */
  provider_id?: string;
  /** Название провайдера. */
  provider_title?: string;
}

export interface SubscriptionInfo {
  id: string;
  url: string;
  title: string;
  is_active: boolean;
  is_unlimited: boolean;
  expire_timestamp: number | null;
  expire_label: string;
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  devices_used: number | null;
  devices_limit: number | null;
  update_interval_hours: number | null;
  hwid: string;
  servers: ServerProfile[];
  raw_amnezia_configs: { name: string; content: string; manual?: boolean }[];
  fetched_at: number;
}

export type ConnectionState =
  | "disconnected"
  | "connecting"
  | "connected"
  | "disconnecting"
  | "error";

export type SplitTunnelMode = "bypass" | "only_proxy";
export type AppMatchMode = "path" | "name";

export interface AppRule {
  name: string;
  path: string;
  match_mode: AppMatchMode;
}

export interface SplitTunnelConfig {
  enabled: boolean;
  mode: SplitTunnelMode;
  apps: AppRule[];
  bypass_ru: boolean;
}

export interface DiscoveredApp {
  label: string;
  name: string;
  path: string;
  running: boolean;
}

export interface VpnStatus {
  state: ConnectionState;
  active_server_id: string | null;
  active_server_name: string | null;
  active_protocol: ProtocolType | null;
  message: string | null;
  /** Время подключения, мс Unix. */
  connected_at?: number | null;
}

export interface TrafficSample {
  rx_bytes: number;
  tx_bytes: number;
  adapter_found: boolean;
}

export interface LogLine {
  source: string;
  text: string;
}

export interface UpdateInfo {
  version: string;
  url: string;
  size: number;
  sha256: string;
}

export interface AutostartState {
  enabled: boolean;
  minimized: boolean;
}

export interface UpdateProgress {
  downloaded: number;
  total: number;
  percent: number;
}
