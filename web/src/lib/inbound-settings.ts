const realityKeys = [
  "server_name", "handshake_server", "handshake_port", "private_key",
  "private_key_enc", "public_key", "short_id", "short_ids", "fingerprint",
];

const handshakeKeys = ["server", "server_port"];

const formKeys = [
  "flow", ...realityKeys,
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
  const reality = { ...asSettings(result.reality) };
  const realityHandshake = { ...asSettings(reality.handshake) };
  for (const key of handshakeKeys) {
    delete realityHandshake[key];
  }
  if (Object.keys(realityHandshake).length) {
    reality.handshake = realityHandshake;
  } else {
    delete reality.handshake;
  }
  result.reality = reality;

  for (const [key, owned] of [
    ["obfs", ["type", "password"]],
    ["handshake", handshakeKeys],
    ["reality", realityKeys],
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
