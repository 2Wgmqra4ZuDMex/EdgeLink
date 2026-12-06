import type { InboundProtocol, TLSMode, TransportType } from "../types/api.ts";

export function countInboundAdvancedSettings(values: {
  protocol: InboundProtocol;
  tlsMode: TLSMode;
  isNATMachine: boolean;
  showRoutePriority: boolean;
  listen: string;
  routePriority: string;
  handshakePort: string;
  fingerprint: string;
  ignoreBandwidth: boolean;
  upMbps: string;
  downMbps: string;
  salamanderPassword: string;
  flow: string;
  transportType: TransportType;
}): number {
  const defaultListen = values.isNATMachine ? "127.0.0.1" : "0.0.0.0";
  const listen = values.listen.trim() || "0.0.0.0";
  const defaultFlow = values.tlsMode === "reality" && !values.isNATMachine ? "xtls-rprx-vision" : "";
  const usesFlow = values.protocol === "vless";
  const usesTransport = usesFlow || values.protocol === "trojan";
  const isReality = values.tlsMode === "reality";
  const isHY2 = values.protocol === "hysteria2";

  return [
    listen !== defaultListen,
    values.showRoutePriority && Boolean(values.routePriority.trim()) && Number(values.routePriority) !== 100,
    isReality && (Number(values.handshakePort) || 443) !== 443,
    isReality && (values.fingerprint.trim() || "chrome") !== "chrome",
    isHY2 && values.ignoreBandwidth,
    isHY2 && Number(values.upMbps) > 0,
    isHY2 && Number(values.downMbps) > 0,
    isHY2 && Boolean(values.salamanderPassword.trim()),
    usesFlow && values.flow.trim() !== defaultFlow,
    usesTransport && values.transportType !== "tcp",
  ].filter(Boolean).length;
}

export function inboundValidationSection(fieldId: string): "advanced" | null {
  switch (fieldId) {
    case "inbound-route-priority":
    case "reality-hs-port":
    case "reality-priv":
    case "reality-sid":
    case "hy2-up":
    case "hy2-down":
      return "advanced";
    default:
      return null;
  }
}
