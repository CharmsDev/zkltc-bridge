import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseRelayerOrigin } from "./relayer-origin.mjs";

const uiRoot = dirname(fileURLToPath(import.meta.url));
const liveOrigin = "https://bridge-relayer.charms.dev";

function run(args, origin) {
  const env = { ...process.env };
  delete env.VITE_RELAYER_ORIGIN;
  if (origin !== undefined) {
    env.VITE_RELAYER_ORIGIN = origin;
  }
  return spawnSync("npm", args, { cwd: uiRoot, env, encoding: "utf8" });
}

function assertFailed(result) {
  assert.notEqual(result.status, 0, result.stdout + result.stderr);
}

async function builtJs() {
  const assets = resolve(uiRoot, "dist/assets");
  const name = (await readdir(assets)).find((file) => file.endsWith(".js"));
  assert.ok(name);
  return resolve(assets, name);
}

async function headersText() {
  return readFile(resolve(uiRoot, "dist/_headers"), "utf8");
}

async function assertRejectedBeforeWrite(origin) {
  const built = run(["run", "build"], liveOrigin);
  assert.equal(built.status, 0, built.stdout + built.stderr);
  const before = await headersText();
  const result = run(["run", "build"], origin);
  assertFailed(result);
  assert.match(
    result.stdout + result.stderr,
    /VITE_RELAYER_ORIGIN must be an https origin for production builds/,
  );
  assert.equal(await headersText(), before);
}

test("production build fails without VITE_RELAYER_ORIGIN", () => {
  assertFailed(run(["run", "build"]));
});

test("production build fails for an http origin", () => {
  assertFailed(run(["run", "build"], "http://127.0.0.1:8787"));
});

test("production build fails for a malformed origin", () => {
  assertFailed(run(["run", "build"], "not-a-url"));
});

test("local http shorthand IPv4 normalizes to the URL origin", () => {
  assert.equal(
    parseRelayerOrigin("http://127.1:8787", { allowHttp: true }),
    "http://127.0.0.1:8787",
  );
});

test("production build fails for a semicolon in the host", async () => {
  await assertRejectedBeforeWrite("https://a;b.com");
});

test("production build fails for a percent-encoded semicolon in the host", async () => {
  await assertRejectedBeforeWrite("https://a%3Bb.com");
});

test("postbuild check fails for a semicolon in the host", () => {
  const check = spawnSync("node", ["check-relayer-origin.mjs"], {
    cwd: uiRoot,
    env: { ...process.env, VITE_RELAYER_ORIGIN: "https://a;b.com" },
    encoding: "utf8",
  });
  assertFailed(check);
  assert.match(check.stdout + check.stderr, /VITE_RELAYER_ORIGIN must be an https origin/);
});

test("postbuild check fails for a percent-encoded semicolon in the host", () => {
  const check = spawnSync("node", ["check-relayer-origin.mjs"], {
    cwd: uiRoot,
    env: { ...process.env, VITE_RELAYER_ORIGIN: "https://a%3Bb.com" },
    encoding: "utf8",
  });
  assertFailed(check);
  assert.match(check.stdout + check.stderr, /VITE_RELAYER_ORIGIN must be an https origin/);
});

test("production build embeds a mixed-case https origin", async () => {
  const result = run(["run", "build"], "https://Bridge-Relayer.charms.dev");
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const js = await readFile(await builtJs(), "utf8");
  const headers = await readFile(resolve(uiRoot, "dist/_headers"), "utf8");
  assert.equal(js.includes(liveOrigin), true);
  assert.equal(headers.includes(liveOrigin), true);
});

test("build:dev succeeds without VITE_RELAYER_ORIGIN", () => {
  const result = run(["run", "build:dev"]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

test("postbuild check fails when the JS origin is removed", async () => {
  const built = run(["run", "build"], liveOrigin);
  assert.equal(built.status, 0, built.stdout + built.stderr);
  const path = await builtJs();
  const source = await readFile(path, "utf8");
  await writeFile(path, source.replaceAll(liveOrigin, "https://example.invalid"));
  const check = spawnSync("node", ["check-relayer-origin.mjs"], {
    cwd: uiRoot,
    env: { ...process.env, VITE_RELAYER_ORIGIN: liveOrigin },
    encoding: "utf8",
  });
  assertFailed(check);
});

test("postbuild check fails when connect-src omits the origin", async () => {
  const built = run(["run", "build"], liveOrigin);
  assert.equal(built.status, 0, built.stdout + built.stderr);
  const path = resolve(uiRoot, "dist/_headers");
  const headers = await readFile(path, "utf8");
  await writeFile(path, headers.replace(` ${liveOrigin}`, ""));
  const check = spawnSync("node", ["check-relayer-origin.mjs"], {
    cwd: uiRoot,
    env: { ...process.env, VITE_RELAYER_ORIGIN: liveOrigin },
    encoding: "utf8",
  });
  assertFailed(check);
});

after(() => {
  const rebuilt = run(["run", "build"], liveOrigin);
  assert.equal(rebuilt.status, 0, rebuilt.stdout + rebuilt.stderr);
});
