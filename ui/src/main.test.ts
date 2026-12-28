import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { afterEach, beforeEach, mock, test } from "node:test";
import { Window } from "happy-dom";
import * as bridge from "./bridge.ts";
import type { Bridge, Route } from "./bridge.ts";
import * as hint from "./hint.ts";
import type { HintResult } from "./hint.ts";

const ETH = "0x52908400098527886E0F7030069857D2E4169EE7";
const OTHER_ETH = "0x8617E340B3D01FA5F11F306F4090FD50E238070D";
const DEPOSIT = "ltc1qg82e3dzgqwxxe2yf3q5xjyxq8w9k8l5zm9vt8d";
const LINK = `?${new URLSearchParams({ chain: "ethereum", address: ETH })}`;
const POLL_MS = 20_000;
const html = await readFile(new URL("../index.html", import.meta.url), "utf8");

const route = (destination: string): Route => ({
  id: new Uint8Array(32).fill(1),
  destination,
  depositAddress: DEPOSIT,
  quote: {
    totalCost: 2_000n,
    feeFloor: 10_000n,
    tier1Threshold: 2_000_000n,
    tier2Threshold: 4_000_000n,
    minNet: 3_300n,
    expiresAt: Date.now() + 20_000,
  },
});

let failedOpens = 0;
let held = 0n;
const fake: Bridge = {
  openRoute: async (_chain, address) => {
    if (failedOpens > 0) {
      failedOpens--;
      throw new bridge.BridgeError("The bridge is starting up. Try again in a minute.");
    }
    return route(address);
  },
  watch: () => async () => ({ held, orders: [] }),
  isLive: async () => true,
};
mock.module("./bridge.ts", { exports: { ...bridge, connect: () => fake } });

const hinted: { chain: string; address: string }[] = [];
let hintFails = false;
mock.module("./hint.ts", {
  exports: {
    ...hint,
    configuredRelayerOrigin: () => "http://127.0.0.1:8787",
    sendDestinationHint: async (
      _origin: string,
      chain: string,
      address: string,
    ): Promise<HintResult> => {
      hinted.push({ chain, address });
      return hintFails ? { kind: "retry", afterMs: 0 } : { kind: "ok" };
    },
  },
});

const pageGlobals = [
  "document",
  "location",
  "history",
  "FormData",
  "HTMLElement",
  "HTMLAnchorElement",
  "HTMLButtonElement",
  "HTMLDivElement",
  "HTMLFormElement",
  "HTMLInputElement",
  "HTMLLabelElement",
  "HTMLLIElement",
  "HTMLParagraphElement",
  "HTMLUListElement",
] as const;

const windows: Window[] = [];
let loads = 0;

beforeEach(() => {
  failedOpens = 0;
  held = 0n;
  hinted.length = 0;
  hintFails = false;
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
});
afterEach(async () => {
  mock.timers.reset();
  await Promise.all(windows.splice(0).map((window) => window.happyDOM.close()));
});

async function settle(): Promise<void> {
  await new Promise((resolve) => setImmediate(resolve));
}

async function load(search: string): Promise<Window> {
  const window = new Window({
    url: `http://ui.localhost/${search}`,
    settings: { disableJavaScriptEvaluation: true, disableJavaScriptFileLoading: true },
  });
  windows.push(window);
  window.document.write(html);
  for (const name of pageGlobals) {
    Object.defineProperty(globalThis, name, { value: window[name], configurable: true });
  }
  await import(`./main.ts?load=${++loads}`);
  await settle();
  return window;
}

async function wait(ms: number): Promise<void> {
  mock.timers.tick(ms);
  await settle();
}

function byId(window: Window, id: string) {
  const found = window.document.getElementById(id);
  assert.ok(found instanceof window.HTMLElement, `#${id} is on the page`);
  return found;
}

function visible(window: Window, id: string): boolean {
  return byId(window, id).closest("[hidden]") === null;
}

function typeAddress(window: Window, value: string): void {
  const address = byId(window, "address");
  assert.ok(address instanceof window.HTMLInputElement);
  address.value = value;
  address.dispatchEvent(new window.Event("input", { bubbles: true }));
}

async function submit(window: Window): Promise<void> {
  byId(window, "open").click();
  await settle();
}

test("the brand home link points at / from a linked route", async () => {
  const page = await load(LINK);
  const home = page.document.querySelector("a.brand-home");
  assert.ok(home instanceof page.HTMLAnchorElement);
  assert.equal(home.getAttribute("href"), "/");
  assert.equal(new URL(home.href, page.location.href).pathname, "/");
  assert.equal(new URL(home.href, page.location.href).search, "");
  assert.ok(home.querySelector(".litvm-logo"));
  assert.equal(home.querySelector("h1")?.textContent, "zkLTC Bridge");
});

test("a linked route hides the deposit address until the person confirms it", async () => {
  const page = await load(LINK);
  assert.ok(visible(page, "link-cue"));
  assert.match(byId(page, "link-cue-text").textContent, /verify this is your destination address/i);
  assert.equal(page.document.activeElement?.id, "confirm");
  for (let refresh = 0; refresh < 3; refresh++) {
    assert.equal(visible(page, "address-row"), false);
    assert.match(byId(page, "send-to").textContent, /confirm your address in step 1/i);
    await wait(POLL_MS);
  }

  byId(page, "confirm").click();
  assert.equal(visible(page, "link-cue"), false);
  assert.ok(visible(page, "address-row"));
  assert.equal(byId(page, "deposit-address").textContent, DEPOSIT);
  assert.equal(page.document.activeElement?.id, "copy");
  await wait(POLL_MS);
  assert.ok(visible(page, "address-row"));
  assert.equal(page.location.search, LINK);

  const reloaded = await load(page.location.search);
  assert.ok(visible(reloaded, "link-cue"));
  assert.equal(visible(reloaded, "address-row"), false);
});

test("a typed route shows the deposit address without asking", async () => {
  const page = await load("");
  typeAddress(page, ETH);
  await submit(page);
  assert.equal(visible(page, "link-cue"), false);
  assert.ok(visible(page, "address-row"));
  assert.equal(byId(page, "deposit-address").textContent, DEPOSIT);
  assert.equal(page.location.search, LINK);
});

test("retrying a linked route that failed to open still asks", async () => {
  failedOpens = 1;
  const page = await load(LINK);
  assert.ok(visible(page, "choose"));
  assert.match(byId(page, "choose-error").textContent, /starting up/);
  await submit(page);
  assert.ok(visible(page, "link-cue"));
  assert.equal(visible(page, "address-row"), false);
});

test("a failed hint still shows the canister deposit address", async () => {
  hintFails = true;
  const page = await load("");
  typeAddress(page, ETH);
  await submit(page);
  await settle();
  assert.ok(visible(page, "address-row"));
  assert.equal(byId(page, "deposit-address").textContent, DEPOSIT);
  assert.deepEqual(hinted[0], { chain: "ethereum", address: ETH });
});

test("a linked route still asks after the hint, then shows the canister address", async () => {
  const page = await load(LINK);
  await settle();
  assert.ok(visible(page, "link-cue"));
  assert.equal(visible(page, "address-row"), false);
  assert.deepEqual(hinted[0], { chain: "ethereum", address: ETH });
  byId(page, "confirm").click();
  await settle();
  assert.ok(visible(page, "address-row"));
  assert.equal(byId(page, "deposit-address").textContent, DEPOSIT);
});

test("a credited route stops sending hints on quote refresh", async () => {
  const page = await load("");
  typeAddress(page, ETH);
  await submit(page);
  await settle();
  assert.ok(hinted.length >= 1);
  held = 1n;
  await wait(POLL_MS);
  const afterCredit = hinted.length;
  await wait(40_000);
  assert.equal(hinted.length, afterCredit);
});

test("Change keeps asking until the person edits the linked address", async () => {
  const page = await load(LINK);
  byId(page, "change").click();
  await submit(page);
  assert.ok(visible(page, "link-cue"));
  assert.equal(visible(page, "address-row"), false);

  byId(page, "change").click();
  typeAddress(page, OTHER_ETH);
  await submit(page);
  assert.equal(visible(page, "link-cue"), false);
  assert.ok(visible(page, "address-row"));
});
