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

export default defineConfig(({ mode }) => {
  const origin = relayerOrigin(loadEnv(mode, process.cwd(), "VITE_").VITE_RELAYER_ORIGIN);
  return {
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
