import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { inflateSync } from "node:zlib";

const html = await readFile(new URL("../index.html", import.meta.url), "utf8");
const description =
  "Bridge Litecoin to Ethereum as zkLTC, and zkLTC back to Litecoin. Powered by Charms.";
const image = "https://ltc-eth.charms.dev/og.png";

function pngSize(bytes: Buffer): { width: number; height: number } {
  assert.equal(bytes.subarray(0, 8).toString("binary"), "\x89PNG\r\n\x1a\n");
  return { width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20) };
}

function pngFirstRgb(bytes: Buffer): [number, number, number] {
  assert.equal(bytes[24], 8);
  assert.equal(bytes[25], 2);
  const idat: Buffer[] = [];
  let offset = 8;
  while (offset < bytes.length) {
    const length = bytes.readUInt32BE(offset);
    const type = bytes.subarray(offset + 4, offset + 8).toString("ascii");
    if (type === "IDAT") idat.push(bytes.subarray(offset + 8, offset + 8 + length));
    if (type === "IEND") break;
    offset += 12 + length;
  }
  const raw = inflateSync(Buffer.concat(idat));
  return [raw[1] ?? 0, raw[2] ?? 0, raw[3] ?? 0];
}

test("the page exposes Open Graph and Twitter preview tags for the custom domain", () => {
  assert.match(html, new RegExp(`name="description"[\\s\\S]*content="${description}"`));
  assert.match(html, /property="og:title" content="zkLTC Bridge"/);
  assert.match(html, new RegExp(`property="og:description"[\\s\\S]*content="${description}"`));
  assert.match(html, /property="og:url" content="https:\/\/ltc-eth\.charms\.dev"/);
  assert.match(html, /property="og:type" content="website"/);
  assert.match(html, new RegExp(`property="og:image" content="${image}"`));
  assert.match(html, /property="og:image:width" content="1200"/);
  assert.match(html, /property="og:image:height" content="630"/);
  assert.match(html, /property="og:image:alt"/);
  assert.match(html, /content="zkLTC Bridge card with the LitVM logo\. Litecoin to Ethereum bridge powered by Charms\."/);
  assert.match(html, /name="twitter:card" content="summary_large_image"/);
  assert.match(html, /name="twitter:title" content="zkLTC Bridge"/);
  assert.match(html, new RegExp(`name="twitter:description"[\\s\\S]*content="${description}"`));
  assert.match(html, new RegExp(`name="twitter:image" content="${image}"`));
});

test("the preview image is a 1200 by 630 dark PNG", async () => {
  const png = await readFile(new URL("../public/og.png", import.meta.url));
  assert.deepEqual(pngSize(png), { width: 1200, height: 630 });
  assert.ok(png.length < 300_000);
  const [r, g, b] = pngFirstRgb(png);
  assert.ok(r < 40 && g < 40 && b < 40);
});

test("the page links the LitVM favicon set", async () => {
  assert.match(html, /href="\/favicon\.ico"/);
  assert.match(html, /href="\/favicon-32\.png"/);
  assert.match(html, /type="image\/png"/);
  assert.match(html, /sizes="32x32"/);
  assert.match(html, /href="\/litvm-icon\.svg"/);
  assert.match(html, /href="\/litvm-icon-light\.svg"/);
  assert.match(html, /type="image\/svg\+xml"/);
  assert.match(html, /href="\/apple-touch-icon\.png"/);
  assert.match(html, /sizes="180x180"/);

  const png32 = await readFile(new URL("../public/favicon-32.png", import.meta.url));
  assert.deepEqual(pngSize(png32), { width: 32, height: 32 });

  const apple = await readFile(new URL("../public/apple-touch-icon.png", import.meta.url));
  assert.deepEqual(pngSize(apple), { width: 180, height: 180 });

  const ico = await readFile(new URL("../public/favicon.ico", import.meta.url));
  assert.equal(ico.readUInt16LE(0), 0);
  assert.equal(ico.readUInt16LE(2), 1);
  assert.ok(ico.readUInt16LE(4) >= 1);

  const icon = await readFile(new URL("../public/litvm-icon.svg", import.meta.url), "utf8");
  const iconLight = await readFile(new URL("../public/litvm-icon-light.svg", import.meta.url), "utf8");
  assert.match(icon, /viewBox="0 0 195 192"/);
  assert.match(iconLight, /viewBox="0 0 195 192"/);
  assert.match(icon, /fill="black"/);
  assert.match(iconLight, /fill="white"/);
});
