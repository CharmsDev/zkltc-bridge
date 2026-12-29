import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { loadEnv } from "vite";

function httpsOrigin(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed === "") {
    return undefined;
  }
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "https:") {
      return undefined;
    }
    return url.origin;
  } catch {
    return undefined;
  }
}

const origin = httpsOrigin(loadEnv("production", process.cwd(), "VITE_").VITE_RELAYER_ORIGIN);
if (origin === undefined) {
  console.error("VITE_RELAYER_ORIGIN must be an https origin");
  process.exit(1);
}

const assetsDir = resolve("dist/assets");
let jsFiles;
try {
  jsFiles = (await readdir(assetsDir)).filter((name) => name.endsWith(".js"));
} catch (error) {
  if (error instanceof Error && "code" in error && error.code === "ENOENT") {
    console.error(`missing ${assetsDir}`);
    process.exit(1);
  }
  throw error;
}

if (jsFiles.length === 0) {
  console.error(`no JavaScript in ${assetsDir}`);
  process.exit(1);
}

let foundInJs = false;
for (const name of jsFiles) {
  const source = await readFile(resolve(assetsDir, name), "utf8");
  if (source.includes(origin)) {
    foundInJs = true;
    break;
  }
}
if (!foundInJs) {
  console.error(`built JS does not contain ${origin}`);
  process.exit(1);
}

const headersPath = resolve("dist/_headers");
let headers;
try {
  headers = await readFile(headersPath, "utf8");
} catch (error) {
  if (error instanceof Error && "code" in error && error.code === "ENOENT") {
    console.error(`missing ${headersPath}`);
    process.exit(1);
  }
  throw error;
}

const connectSrc = headers.match(/connect-src[^;]*/);
if (connectSrc === null || !connectSrc[0].split(/\s+/).includes(origin)) {
  console.error(`dist/_headers connect-src does not include ${origin}`);
  process.exit(1);
}
