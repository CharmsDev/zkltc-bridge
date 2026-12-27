import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";
import { parseRelayerOrigin, sendDestinationHint } from "./hint.ts";

const ETH = "0x52908400098527886E0F7030069857D2E4169EE7";
const LTC = "ltc1qg82e3dzgqwxxe2yf3q5xjyxq8w9k8l5zm9vt8d";
const ORIGIN = "http://127.0.0.1:8787";

afterEach(() => {
  mock.restoreAll();
});

test("parseRelayerOrigin keeps an http(s) origin and drops the rest", () => {
  assert.equal(parseRelayerOrigin(" https://relayer.example/path "), "https://relayer.example");
  assert.equal(parseRelayerOrigin("http://127.0.0.1:8787"), ORIGIN);
  assert.equal(parseRelayerOrigin(""), undefined);
  assert.equal(parseRelayerOrigin("relayer.example"), undefined);
  assert.equal(parseRelayerOrigin("javascript:alert(1)"), undefined);
});

test("posts the same DestinationArg open_route uses", async () => {
  const calls: { url: string; init: RequestInit }[] = [];
  mock.method(globalThis, "fetch", async (url: string | URL, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return new Response(JSON.stringify({ deposit_address: "wrong", destination: ETH }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  });
  assert.deepEqual(await sendDestinationHint(ORIGIN, "ethereum", `  ${ETH}  `), { kind: "ok" });
  assert.deepEqual(await sendDestinationHint(ORIGIN, "litecoin", LTC), { kind: "ok" });
  assert.equal(calls[0]?.url, `${ORIGIN}/destinations`);
  assert.equal(calls[0]?.init.method, "POST");
  assert.equal((calls[0]?.init.headers as Record<string, string>)["Content-Type"], "application/json");
  assert.equal(calls[0]?.init.body, JSON.stringify({ Ethereum: ETH }));
  assert.equal(calls[1]?.init.body, JSON.stringify({ Litecoin: LTC }));
  assert.ok(calls[0]?.init.signal);
});

test("retries 502 immediately and 503 after Retry-After", async () => {
  mock.method(globalThis, "fetch", async () => new Response("{}", { status: 502 }));
  assert.deepEqual(await sendDestinationHint(ORIGIN, "ethereum", ETH), {
    kind: "retry",
    afterMs: 0,
  });
  mock.restoreAll();
  mock.method(
    globalThis,
    "fetch",
    async () => new Response("{}", { status: 503, headers: { "Retry-After": "60" } }),
  );
  assert.deepEqual(await sendDestinationHint(ORIGIN, "ethereum", ETH), {
    kind: "retry",
    afterMs: 60_000,
  });
});

test("retries when the request times out", async () => {
  mock.method(globalThis, "fetch", async (_url: string | URL, init?: RequestInit) => {
    assert.ok(init?.signal);
    throw new DOMException("The operation was aborted.", "TimeoutError");
  });
  assert.deepEqual(await sendDestinationHint(ORIGIN, "ethereum", ETH), {
    kind: "retry",
    afterMs: 0,
  });
});

test("retries a network failure and stops on a 400", async () => {
  mock.method(globalThis, "fetch", async () => {
    throw new TypeError("Failed to fetch");
  });
  assert.deepEqual(await sendDestinationHint(ORIGIN, "ethereum", ETH), {
    kind: "retry",
    afterMs: 0,
  });
  mock.restoreAll();
  mock.method(globalThis, "fetch", async () => new Response("{}", { status: 400 }));
  assert.deepEqual(await sendDestinationHint(ORIGIN, "ethereum", ETH), { kind: "stop" });
});
