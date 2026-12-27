import { destinationArg, type Chain } from "./bridge.ts";

const MAX_BODY_BYTES = 1024;
const DEFAULT_RETRY_MS = 60_000;
const HINT_TIMEOUT_MS = 15_000;

export type HintResult =
  | { kind: "ok" }
  | { kind: "retry"; afterMs: number }
  | { kind: "stop" };

export function parseRelayerOrigin(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed === "") {
    return undefined;
  }
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return undefined;
    }
    return url.origin;
  } catch {
    return undefined;
  }
}

export function configuredRelayerOrigin(): string | undefined {
  return parseRelayerOrigin(import.meta.env?.VITE_RELAYER_ORIGIN);
}

function retryAfterMs(response: Response): number {
  const raw = response.headers.get("Retry-After");
  const seconds = raw === null ? Number.NaN : Number(raw);
  return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : DEFAULT_RETRY_MS;
}

export async function sendDestinationHint(
  origin: string,
  chain: Chain,
  address: string,
): Promise<HintResult> {
  const body = JSON.stringify(destinationArg(chain, address));
  if (new TextEncoder().encode(body).length > MAX_BODY_BYTES) {
    return { kind: "stop" };
  }
  let response: Response;
  try {
    response = await fetch(new URL("/destinations", `${origin}/`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      signal: AbortSignal.timeout(HINT_TIMEOUT_MS),
    });
  } catch {
    return { kind: "retry", afterMs: 0 };
  }
  if (response.status === 200) {
    return { kind: "ok" };
  }
  if (response.status === 503) {
    return { kind: "retry", afterMs: retryAfterMs(response) };
  }
  if (response.status === 502) {
    return { kind: "retry", afterMs: 0 };
  }
  return { kind: "stop" };
}
