const LDH_LABEL = "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?";
const ORIGIN = new RegExp(`^(https?)://(${LDH_LABEL}(?:\\.${LDH_LABEL})*)(?::([0-9]+))?$`, "i");

export function parseRelayerOrigin(value, { allowHttp = false } = {}) {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed === "") {
    return undefined;
  }
  const match = ORIGIN.exec(trimmed);
  if (match === null) {
    return undefined;
  }
  const protocol = match[1].toLowerCase();
  if (protocol !== "https" && !(allowHttp && protocol === "http")) {
    return undefined;
  }
  const host = match[2].toLowerCase();
  const portRaw = match[3];
  if (portRaw === undefined) {
    return `${protocol}://${host}`;
  }
  const port = Number(portRaw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return undefined;
  }
  const defaultPort = protocol === "https" ? 443 : 80;
  if (port === defaultPort) {
    return `${protocol}://${host}`;
  }
  return `${protocol}://${host}:${port}`;
}

export function httpsRelayerOrigin(value) {
  return parseRelayerOrigin(value);
}
