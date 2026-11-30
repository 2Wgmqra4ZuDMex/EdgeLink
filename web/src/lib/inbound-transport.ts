import type { InboundProtocol, TransportType } from "@/types/api";

export interface StructuredTransportInput {
  protocol: InboundProtocol;
  transportType: TransportType;
  transportPath: string;
  transportHost: string;
  grpcServiceName: string;
}

export function supportsStructuredTransport(protocol: InboundProtocol): boolean {
  return protocol === "vless" || protocol === "trojan";
}

export function buildStructuredTransport(
  input: StructuredTransportInput,
): Record<string, unknown> {
  const { protocol, transportType, transportPath, transportHost, grpcServiceName } = input;
  if (!supportsStructuredTransport(protocol) || transportType === "tcp") {
    return { type: "tcp" };
  }
  if (transportType === "ws") {
    const obj: Record<string, unknown> = {
      type: "ws",
      path: transportPath.trim() || "/",
    };
    if (transportHost.trim()) {
      obj.headers = { Host: transportHost.trim() };
    }
    return obj;
  }
  if (transportType === "httpupgrade") {
    const obj: Record<string, unknown> = {
      type: "httpupgrade",
      path: transportPath.trim() || "/",
    };
    if (transportHost.trim()) {
      obj.host = transportHost.trim();
    }
    return obj;
  }
  if (transportType === "grpc") {
    return {
      type: "grpc",
      service_name: grpcServiceName.trim() || "grpc",
    };
  }
  if (transportType === "http") {
    const obj: Record<string, unknown> = {
      type: "http",
      path: transportPath.trim() || "/",
    };
    if (transportHost.trim()) {
      obj.host = [transportHost.trim()];
    }
    return obj;
  }
  return { type: "tcp" };
}
