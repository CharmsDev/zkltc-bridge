import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const html = await readFile(new URL("../index.html", import.meta.url), "utf8");
const headers = await readFile(new URL("../public/_headers", import.meta.url), "utf8");
const official = await readFile(new URL("../public/litvm-logo.svg", import.meta.url), "utf8");
const mark = await readFile(new URL("../public/litvm-mark.svg", import.meta.url), "utf8");

function pathData(svg: string): string[] {
  return [...svg.matchAll(/ d="([^"]+)"/g)].flatMap((match) => (match[1] === undefined ? [] : [match[1]]));
}

test("the page uses the local LitVM lockup and mark, with no remote logo URL", () => {
  const officialPaths = pathData(official);
  const [markA, markB, wordmark] = officialPaths;
  assert.equal(officialPaths.length, 3);
  assert.ok(markA && markB && wordmark);
  assert.match(html, /rel="icon" href="\/litvm-mark\.svg"/);
  assert.match(html, /viewBox="0 0 166 49"/);
  assert.match(html, /fill="currentColor"/);
  assert.ok(html.includes(markA) && html.includes(markB) && html.includes(wordmark));
  assert.match(mark, /viewBox="0 0 50 49"/);
  assert.ok(mark.includes(markA) && mark.includes(markB));
  assert.equal(mark.includes(wordmark), false);
  assert.doesNotMatch(html, /litvm\.com/);
  assert.doesNotMatch(official, /litvm\.com/);
  assert.match(headers, /img-src 'self' data:/);
  assert.match(headers, /default-src 'self'/);
});

test("the LitVM logo and zkLTC Bridge title are one home link", () => {
  assert.match(
    html,
    /<header class="brand">\s*<a class="brand-home" href="\/">[\s\S]*class="litvm-logo"[\s\S]*<h1>zkLTC Bridge<\/h1>\s*<\/a>\s*<\/header>/,
  );
});
