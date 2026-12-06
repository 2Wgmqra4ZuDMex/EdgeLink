import type { TunnelTransport } from "../types/api.ts";

export function extractEndpointPath(rawEndpoint: string): string {
  try {
    return new URL(rawEndpoint.trim()).pathname || "/";
  } catch {
    return "";
  }
}

export function getNginxWssPath(endpoint: string, generatePath: () => string) {
  const path = extractEndpointPath(endpoint);
  if (path && path !== "/") return { path, generated: false };
  return { path: generatePath(), generated: true };
}

export function countTunnelAdvancedSettings(values: {
  transport: TunnelTransport;
  isEdit: boolean;
  lockAutoCreate: boolean;
  congestionControl: string;
  upMbps: string;
  downMbps: string;
  obfsPassword: string;
  hasExistingObfs: boolean;
  autoCreateTargetInbound: boolean;
  autoCreateEntryOutbound: boolean;
  localPort: string;
  protocols: string;
  entryBindAddr: string;
  wssPathChanged: boolean;
  wssBindChanged: boolean;
  tlsFingerprint: string;
  enabled: boolean;
}): number {
  const isQuic = values.transport === "quic_mux";
  const isNewWss = values.transport === "wss_yamux" && !values.isEdit;
  const showAutoCreate = !values.isEdit && !values.lockAutoCreate;

  return [
    isQuic && values.congestionControl !== "bbr",
    isQuic && Number(values.upMbps) > 0,
    isQuic && Number(values.downMbps) > 0,
    isQuic && (Boolean(values.obfsPassword.trim()) || values.hasExistingObfs),
    showAutoCreate && !values.autoCreateTargetInbound,
    showAutoCreate && !values.autoCreateEntryOutbound,
    !values.isEdit && Number(values.localPort) !== 0,
    values.transport !== "wireguard" && values.protocols !== "auto",
    isQuic && Boolean(values.entryBindAddr.trim()),
    isNewWss && values.wssPathChanged,
    isNewWss && values.wssBindChanged,
    values.transport === "wss_yamux" && !values.tlsFingerprint,
    !values.enabled,
  ].filter(Boolean).length;
}

export function tunnelValidationFocus(field: string, transport: TunnelTransport): string | null {
  switch (field) {
    case "target_inbound_id": return "tunnel-inbound";
    case "entry_local_port": return "tunnel-local-port";
    case "protocols": return "tunnel-protocols";
    case "tls_fingerprint": return "tunnel-fingerprint-field";
    case "congestion_control": return "tunnel-congestion-control";
    case "bandwidth_required":
    case "up_mbps": return "tunnel-up-mbps";
    case "down_mbps": return "tunnel-down-mbps";
    case "obfs_password": return "tunnel-obfs-password";
    case "wss_path": return "tunnel-wss-path";
    case "entry_bind_addr": return transport === "quic_mux" ? "tunnel-quic-bind-addr" : "tunnel-bind-addr";
    default: return null;
  }
}

export function tunnelNativeValidationField(fieldId: string): string | null {
  switch (fieldId) {
    case "tunnel-up-mbps": return "up_mbps";
    case "tunnel-down-mbps": return "down_mbps";
    case "tunnel-local-port": return "entry_local_port";
    default: return null;
  }
}
