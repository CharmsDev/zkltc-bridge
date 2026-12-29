import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig, loadEnv } from "vite";

function relayerOrigin(value: string | undefined): string | undefined {
  if (value === undefined) {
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

function httpsRelayerOrigin(value: string | undefined): string | undefined {
  const origin = relayerOrigin(value);
  if (origin === undefined || !origin.startsWith("https://")) {
    return undefined;
  }
  return origin;
}

export default defineConfig(({ mode }) => {
  const raw = loadEnv(mode, process.cwd(), "VITE_").VITE_RELAYER_ORIGIN;
  const origin = mode === "production" ? httpsRelayerOrigin(raw) : relayerOrigin(raw);
  if (mode === "production" && origin === undefined) {
    throw new Error(
      "VITE_RELAYER_ORIGIN must be an https origin for production builds. For a local build without a relayer, run vite build --mode development.",
    );
  }
  if (origin !== undefined) {
    process.env.VITE_RELAYER_ORIGIN = origin;
  }
  return {
    ...(origin === undefined
      ? {}
      : { define: { "import.meta.env.VITE_RELAYER_ORIGIN": JSON.stringify(origin) } }),
    plugins: [
      {
        name: "relayer-connect-src",
        closeBundle() {
          if (origin === undefined) {
            return;
          }
          const path = resolve("dist/_headers");
          const headers = readFileSync(path, "utf8");
          writeFileSync(path, headers.replace("connect-src 'self'", `connect-src 'self' ${origin}`));
        },
      },
    ],
  };
});
