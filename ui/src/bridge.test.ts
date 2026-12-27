import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Principal } from "@icp-sdk/core/principal";
import {
  BridgeError,
  createBridge,
  formatLtc,
  quoteIsLive,
  shortfall,
  type BridgeActor,
  type Quote,
  type Route,
} from "./bridge.ts";
import type {
  DestinationArg,
  Error as CanisterError,
  FeeInputs,
  InitArgs,
  LtcFinal,
  OrderView,
  RouteView,
  Step,
} from "./declarations/zkltc_bridge.did.ts";

const ROUTE = new Uint8Array(32).fill(1);
const OTHER = new Uint8Array(32).fill(2);
const ETH = "0x52908400098527886E0F7030069857D2E4169EE7";
const bytes = (n: number) => new Uint8Array(n);

const inputs: FeeInputs = {
  eth_priority_fee_per_gas: 0n,
  litoshis_per_eth: 0n,
  eth_max_fee_per_gas: 0n,
  ltc_feerate_kvb: 0n,
  proving: 0n,
};
const ltcFinal: LtcFinal = { signature: bytes(64), txid: bytes(32), block_height: 0n };
const ethUtxo = { tx_id: bytes(32), index: 0 };
const outpoint = { txid: bytes(32), vout: 0 };

const steps = {
  placeholder: { ToEth: { Placeholder: { tx_id: bytes(32), salt: bytes(32), nonce: [] } } },
  lock: { ToEth: { Lock: { proven_at: 0n, variants: [], placeholder: ethUtxo } } },
  claim: {
    ToEth: {
      Claim: { lock: ltcFinal, proven_at: 0n, nonce: [], placeholder: ethUtxo, proof: [] },
    },
  },
  toEthDelivered: { ToEth: { Delivered: { claim: ethUtxo, spent_at: 0n } } },
  beamOut: { ToLtc: { BeamOut: { tx_id: bytes(32), anchor: outpoint, nonce: [], spend_sig: [] } } },
  unlock: { ToLtc: { Unlock: { beam: { signature: bytes(64) }, anchor: outpoint, variants: [] } } },
  toLtcDelivered: { ToLtc: { Delivered: { unlock: ltcFinal } } },
} satisfies Record<string, Step>;

function orderView(id: bigint, route: Uint8Array, step: Step = steps.placeholder): OrderView {
  return {
    id,
    order: {
      fee: 500_000n,
      net: 99_500_000n,
      gross: 100_000_000n,
      opened_at: 0n,
      step,
      authorized: { ltc_miner: 0n, dust: 0n, eth_litoshis: 0n },
      signs: { last_signed_at: 0n, variants: 0 },
      inputs,
      deposits: [],
      route,
    },
    deposits: [],
  };
}

function routeView(quote: RouteView["quote"]): RouteView {
  return {
    id: ROUTE,
    destination: ETH,
    deposit_address: "rltc1qdeposit",
    route: {
      dest: { Ethereum: bytes(20) },
      deposit: { Litecoin: bytes(22) },
      deposit_key: bytes(33),
    },
    quote,
  };
}

const quote = {
  pricing: {
    fee_floor: 100_000n,
    tier1_threshold: 20_000_000n,
    tier2_threshold: 40_000_000n,
    total_cost: 20_000n,
  },
  inputs,
  expires_at: 1_800_000_000n,
};

const config: InitArgs = {
  ecdsa_key_name: "dfx_test_key",
  scrolls_ethereum: Principal.anonymous(),
  litecoin_network: { Regtest: null },
  implementation: [],
  eth_verifier_pubkey: [],
  charms_proxy: "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0",
  zkltc_identity: [bytes(32)],
  v16_falcon_pubkey: [bytes(1793)],
  finality_litecoin: Principal.anonymous(),
  spell_vk: [bytes(32)],
  ethereum_chain_id: 1n,
  zkltc_vk: bytes(32),
};

interface Canister {
  orders: OrderView[];
  held: bigint[];
  config: InitArgs;
  openRoute: (dest: DestinationArg) => RouteView | CanisterError;
  ordersStarts: bigint[];
  orderReads: bigint[];
  sent: DestinationArg[];
}

function fakeCanister(init: Partial<Canister> = {}): Canister & { actor: BridgeActor } {
  const canister: Canister = {
    orders: [],
    held: [],
    config,
    openRoute: () => routeView([quote]),
    ordersStarts: [],
    orderReads: [],
    sent: [],
    ...init,
  };
  const actor: BridgeActor = {
    async open_route(dest) {
      canister.sent.push(dest);
      const reply = canister.openRoute(dest);
      return "id" in reply ? { Ok: reply } : { Err: reply };
    },
    async orders(start, limit) {
      canister.ordersStarts.push(start);
      return canister.orders.filter((view) => view.id >= start).slice(0, Number(limit));
    },
    async order(id) {
      canister.orderReads.push(id);
      const view = canister.orders.find((view) => view.id === id);
      return view ? [view] : [];
    },
    async held(route, [start], limit) {
      assert.deepEqual(route, ROUTE);
      const deposits = canister.held
        .map((amount, vout) => ({ id: { Ltc: { txid: bytes(32), vout } }, amount }))
        .sort((a, b) => Number(b.amount - a.amount));
      const from = start ? deposits.findIndex(({ amount }) => amount <= start.amount) : 0;
      return from < 0 ? [] : deposits.slice(from, from + Number(limit));
    },
    async config() {
      return canister.config;
    },
  };
  return Object.assign(canister, { actor });
}

const route: Route = {
  id: ROUTE,
  destination: ETH,
  depositAddress: "rltc1qdeposit",
  quote: undefined,
};

describe("openRoute", () => {
  test("sends the trimmed address for the chosen chain", async () => {
    const canister = fakeCanister();
    const bridge = createBridge(canister.actor);
    await bridge.openRoute("ethereum", `  ${ETH}\n`);
    await bridge.openRoute("litecoin", "rltc1qdestination");
    assert.deepEqual(canister.sent, [
      { Ethereum: ETH },
      { Litecoin: "rltc1qdestination" },
    ]);
  });

  test("returns the deposit address and the quote in litoshis and milliseconds", async () => {
    const bridge = createBridge(fakeCanister().actor);
    assert.deepEqual(await bridge.openRoute("ethereum", ETH), {
      id: ROUTE,
      destination: ETH,
      depositAddress: "rltc1qdeposit",
      quote: {
        totalCost: 20_000n,
        feeFloor: 100_000n,
        tier1Threshold: 20_000_000n,
        tier2Threshold: 40_000_000n,
        minNet: 3_300n,
        expiresAt: 1_800_000_000_000,
      },
    });
  });

  test("uses the Litecoin payout dust of the destination script", async () => {
    const bridge = createBridge(
      fakeCanister({
        openRoute: () => ({
          ...routeView([quote]),
          destination: "LhK2kQwiaAvhjWY799cZvMyYwnQAcxkarr",
          route: {
            dest: { Litecoin: bytes(25) },
            deposit: { Ethereum: bytes(20) },
            deposit_key: bytes(33),
          },
        }),
      }).actor,
    );
    assert.equal((await bridge.openRoute("litecoin", "LhK2kQwiaAvhjWY799cZvMyYwnQAcxkarr")).quote?.minNet, 5_460n);
  });

  test("gives no quote when the route has none", async () => {
    const bridge = createBridge(fakeCanister({ openRoute: () => routeView([]) }).actor);
    assert.equal((await bridge.openRoute("ethereum", "0x1")).quote, undefined);
  });

  const rejectsWith = (error: CanisterError, message: string) =>
    assert.rejects(
      createBridge(fakeCanister({ openRoute: () => error }).actor).openRoute("ethereum", "0x1"),
      (thrown) => thrown instanceof BridgeError && thrown.message === message,
    );

  test("throws a BridgeError with the canister's rejection, capitalized", async () => {
    await rejectsWith(
      { Rejected: "an Ethereum address is 0x and 40 hex digits" },
      "An Ethereum address is 0x and 40 hex digits",
    );
  });

  test("says the bridge is busy for a transient error", async () => {
    const transient: CanisterError[] = [
      { Busy: null },
      { Waiting: "fee inputs are stale" },
      { Call: "the signer is unavailable" },
      { Paused: "no fresh implementation proof" },
    ];
    for (const error of transient) {
      await rejectsWith(error, "The bridge is busy. Try again shortly.");
    }
  });

  test("shows the detail of any other error", async () => {
    await rejectsWith({ NotFound: "route" }, "The bridge refused the request: route");
    await rejectsWith({ Unauthorized: null }, "The bridge refused the request.");
  });
});

describe("watch", () => {
  test("finds this route's orders across pages, then reads only what changed", async () => {
    const orders = Array.from({ length: 250 }, (_, i) => orderView(BigInt(i), OTHER));
    orders[5] = orderView(5n, ROUTE);
    orders[120] = orderView(120n, ROUTE, steps.toEthDelivered);
    orders[230] = orderView(230n, ROUTE);
    const canister = fakeCanister({ orders, held: [10_000_000n, 5_000_000n] });
    const poll = createBridge(canister.actor).watch(route);

    const first = await poll();
    assert.deepEqual(canister.ordersStarts, [0n, 100n, 200n]);
    assert.deepEqual(
      first.orders.map((order) => [order.id, order.stage.label]),
      [
        [5n, "Preparing the Ethereum mint"],
        [120n, "Delivered"],
        [230n, "Preparing the Ethereum mint"],
      ],
    );
    assert.deepEqual(first.orders[0], {
      id: 5n,
      gross: 100_000_000n,
      fee: 500_000n,
      net: 99_500_000n,
      stage: { step: 1, of: 4, label: "Preparing the Ethereum mint" },
    });
    assert.equal(first.held, 15_000_000n);

    canister.ordersStarts.length = 0;
    canister.orders[5] = orderView(5n, ROUTE, steps.lock);
    canister.orders.push(orderView(250n, ROUTE), orderView(251n, OTHER));
    canister.held = [];

    const second = await poll();
    assert.deepEqual(canister.ordersStarts, [250n]);
    assert.deepEqual(new Set(canister.orderReads), new Set([5n, 230n]));
    assert.deepEqual(
      second.orders.map((order) => [order.id, order.stage.label]),
      [
        [5n, "Locking your LTC on Litecoin"],
        [120n, "Delivered"],
        [230n, "Preparing the Ethereum mint"],
        [250n, "Preparing the Ethereum mint"],
      ],
    );
    assert.equal(second.held, 0n);
  });

  test("sums every held deposit across pages, counting the page boundary once", async () => {
    const held = Array.from({ length: 250 }, (_, i) => BigInt(1_000 + i));
    const canister = fakeCanister({ held });
    const status = await createBridge(canister.actor).watch(route)();
    assert.equal(status.held, held.reduce((sum, amount) => sum + amount, 0n));
  });

  test("counts the next page in full when the boundary deposit leaves between pages", async () => {
    const held = Array.from({ length: 250 }, (_, i) => BigInt(1_000 + i));
    const canister = fakeCanister({ held });
    const read = canister.actor.held;
    canister.actor.held = async (...args) => {
      const page = await read(...args);
      if (args[1].length === 0) {
        canister.held = canister.held.filter((amount) => amount !== page.at(-1)?.amount);
      }
      return page;
    };
    const status = await createBridge(canister.actor).watch(route)();
    assert.equal(status.held, held.reduce((sum, amount) => sum + amount, 0n));
  });

  test("maps every step of both directions to its stage", async () => {
    const expected = [
      [steps.placeholder, { step: 1, of: 4, label: "Preparing the Ethereum mint" }],
      [steps.lock, { step: 2, of: 4, label: "Locking your LTC on Litecoin" }],
      [steps.claim, { step: 3, of: 4, label: "Minting zkLTC on Ethereum" }],
      [steps.toEthDelivered, { step: 4, of: 4, label: "Delivered" }],
      [steps.beamOut, { step: 1, of: 3, label: "Moving your zkLTC off Ethereum" }],
      [steps.unlock, { step: 2, of: 3, label: "Releasing LTC on Litecoin" }],
      [steps.toLtcDelivered, { step: 3, of: 3, label: "Delivered" }],
    ] as const;
    const canister = fakeCanister({
      orders: expected.map(([step], i) => orderView(BigInt(i), ROUTE, step)),
    });
    const status = await createBridge(canister.actor).watch(route)();
    assert.deepEqual(
      status.orders.map((order) => order.stage),
      expected.map(([, stage]) => stage),
    );
  });
});

describe("isLive", () => {
  test("is true only once the zkLTC identity, spell vk, and Falcon key are all set", async () => {
    assert.equal(await createBridge(fakeCanister().actor).isLive(), true);
    for (const unset of ["zkltc_identity", "spell_vk", "v16_falcon_pubkey"] as const) {
      const canister = fakeCanister({ config: { ...config, [unset]: [] } });
      assert.equal(await createBridge(canister.actor).isLive(), false, unset);
    }
  });
});

describe("helpers", () => {
  test("formatLtc shows 8 decimals", () => {
    assert.equal(formatLtc(0n), "0.00000000");
    assert.equal(formatLtc(1n), "0.00000001");
    assert.equal(formatLtc(20_000_000n), "0.20000000");
    assert.equal(formatLtc(123_456_789_012n), "1234.56789012");
  });

  const live: Quote = {
    totalCost: 20_000n,
    feeFloor: 100_000n,
    tier1Threshold: 20_000_000n,
    tier2Threshold: 40_000_000n,
    minNet: 3_300n,
    expiresAt: 1_000,
  };

  test("shortfall is what the held amount lacks to cover the fee and dust", () => {
    assert.equal(shortfall(50_000n, live), 53_300n);
    assert.equal(shortfall(0n, live), 103_300n);
    assert.equal(shortfall(100_000n, live), 3_300n);
    assert.equal(shortfall(103_299n, live), 1n);
    assert.equal(shortfall(103_300n, live), 0n);
    assert.equal(shortfall(50_000n, undefined), 0n);
  });

  test("shortfall follows the tiered fee when the floor plus dust crosses a breakpoint", () => {
    const tiny: Quote = {
      totalCost: 1n,
      feeFloor: 5n,
      tier1Threshold: 1_000n,
      tier2Threshold: 2_000n,
      minNet: 3_300n,
      expiresAt: 1_000,
    };
    assert.equal(shortfall(3_305n, tiny), 9n);
    assert.equal(shortfall(3_314n, tiny), 0n);
  });

  test("quoteIsLive is true only before the quote expires", () => {
    assert.equal(quoteIsLive(live, 999), true);
    assert.equal(quoteIsLive(live, 1_000), false);
    assert.equal(quoteIsLive(live, 5_000), false);
    assert.equal(quoteIsLive(undefined, 0), false);
  });
});
