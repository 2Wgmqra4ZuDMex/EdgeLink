const formKeys = [
  "flow", "server_name", "handshake_server", "handshake_port", "private_key",
  "private_key_enc", "public_key", "short_id", "short_ids", "fingerprint",
  "certificate_path", "key_path", "up_mbps", "down_mbps", "ignore_client_bandwidth",
  "obfs_type", "obfs_password", "port_hopping", "ports", "mport", "hop_interval",
  "hop-interval", "masquerade_site_id",
];

function asSettings(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
}

export function mergeInboundFormSettings(existing: Record<string, unknown>, form: Record<string, unknown>) {
  const result = { ...existing };
  for (const key of formKeys) {
    delete result[key];
  }
  for (const [key, owned] of [
    ["obfs", ["type", "password"]],
    ["handshake", ["server", "server_port"]],
    ["reality", [...formKeys.slice(1, 10), "handshake"]],
  ] as const) {
    const merged = { ...asSettings(result[key]) };
    for (const field of owned) {
      delete merged[field];
    }
    Object.assign(merged, asSettings(form[key]));
    if (Object.keys(merged).length) {
      result[key] = merged;
    } else {
      delete result[key];
    }
  }
  return { ...form, ...result };
}
