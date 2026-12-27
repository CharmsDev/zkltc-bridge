import { Actor, HttpAgent } from "@icp-sdk/core/agent";
import { getCanisterEnv } from "@icp-sdk/core/agent/canister-env";
import { idlFactory } from "./declarations/zkltc_bridge.did.ts";
import type {
  _SERVICE,
  Error as CanisterError,
  DestinationArg,
  HeldDeposit,
  OrderView,
  Quote as CandidQuote,
  RouteView,
  Step,
  ToEthStep,
  ToLtcStep,
} from "./declarations/zkltc_bridge.did.ts";

export type Chain = "ethereum" | "litecoin";
export interface Quote {
  totalCost: bigint;
  feeFloor: bigint;
  tier1Threshold: bigint;
  tier2Threshold: bigint;
  minNet: bigint;
  expiresAt: number;
}
export interface Route {
  id: Uint8Array;
  destination: string;
  depositAddress: string;
  quote: Quote | undefined;
}
export interface Stage {
  step: number;
  of: number;
  label: string;
}
export interface OrderSummary {
  id: bigint;
  gross: bigint;
  fee: bigint;
  net: bigint;
  stage: Stage;
}
export interface RouteStatus {
  held: bigint;
  orders: OrderSummary[];
}
export class BridgeError extends Error {}

type Method<K extends keyof _SERVICE> = (
  ...args: Parameters<_SERVICE[K]>
) => ReturnType<_SERVICE[K]>;

export interface BridgeActor {
  open_route: Method<"open_route">;
  held: Method<"held">;
  orders: Method<"orders">;
  order: Method<"order">;
  config: Method<"config">;
}

export interface Bridge {
  openRoute(chain: Chain, address: string): Promise<Route>;
  watch(route: Route): () => Promise<RouteStatus>;
  isLive(): Promise<boolean>;
}

const PAGE = 100n;

type KeysOfUnion<T> = T extends T ? keyof T : never;

const toEthStages: Record<KeysOfUnion<ToEthStep>, Stage> = {
  Placeholder: { step: 1, of: 4, label: "Preparing the Ethereum mint" },
  Lock: { step: 2, of: 4, label: "Locking your LTC on Litecoin" },
  Claim: { step: 3, of: 4, label: "Minting zkLTC on Ethereum" },
  Delivered: { step: 4, of: 4, label: "Delivered" },
};

const toLtcStages: Record<KeysOfUnion<ToLtcStep>, Stage> = {
  BeamOut: { step: 1, of: 3, label: "Moving your zkLTC off Ethereum" },
  Unlock: { step: 2, of: 3, label: "Releasing LTC on Litecoin" },
  Delivered: { step: 3, of: 3, label: "Delivered" },
};

const busy = () => "The bridge is busy. Try again shortly.";
const refused = (detail: string) =>
  detail ? `The bridge refused the request: ${detail}` : "The bridge refused the request.";

const errorMessages: Record<KeysOfUnion<CanisterError>, (detail: string) => string> = {
  Rejected: (detail) => detail.charAt(0).toUpperCase() + detail.slice(1),
  Busy: busy,
  Waiting: busy,
  Call: busy,
  Paused: busy,
  NotFound: refused,
  Unauthorized: refused,
  WrongStep: refused,
};

const destinations: Record<Chain, (address: string) => DestinationArg> = {
  ethereum: (address) => ({ Ethereum: address }),
  litecoin: (address) => ({ Litecoin: address }),
};

export function destinationArg(chain: Chain, address: string): DestinationArg {
  return destinations[chain](address.trim());
}

function lookup<T extends object, V>(table: Record<KeysOfUnion<T>, V>, variant: T): V {
  const entry = Object.entries<V>(table).find(([key]) => Object.hasOwn(variant, key));
  if (entry === undefined) {
    throw new Error(`unknown variant ${Object.keys(variant).join()}`);
  }
  return entry[1];
}

function errorMessage(error: CanisterError): string {
  const detail = Object.values(error).find((value) => typeof value === "string") ?? "";
  return lookup(errorMessages, error)(detail);
}

function stageOf(step: Step): Stage {
  return "ToEth" in step ? lookup(toEthStages, step.ToEth) : lookup(toLtcStages, step.ToLtc);
}

function parseQuote(quote: CandidQuote | undefined, minNet: bigint): Quote | undefined {
  return (
    quote && {
      totalCost: quote.pricing.total_cost,
      feeFloor: quote.pricing.fee_floor,
      tier1Threshold: quote.pricing.tier1_threshold,
      tier2Threshold: quote.pricing.tier2_threshold,
      minNet,
      expiresAt: Number(quote.expires_at) * 1000,
    }
  );
}

function parseRoute(view: RouteView): Route {
  return {
    id: view.id,
    destination: view.destination,
    depositAddress: view.deposit_address,
    quote: parseQuote(view.quote[0], payoutDust(view)),
  };
}

function payoutDust(view: RouteView): bigint {
  if ("Ethereum" in view.route.dest) {
    return 3_300n;
  }
  const address = view.destination.trim();
  const lower = address.toLowerCase();
  if (lower.startsWith("ltc1p") || lower.startsWith("tltc1p") || lower.startsWith("rltc1p")) {
    return 3_300n;
  }
  if (lower.startsWith("ltc1q") || lower.startsWith("tltc1q") || lower.startsWith("rltc1q")) {
    return address.length <= 45 ? 2_940n : 3_300n;
  }
  if (/^[Lmn]/.test(address)) {
    return 5_460n;
  }
  if (/^[M32Q]/.test(address)) {
    return 5_400n;
  }
  return 5_460n;
}

function summarize({ id, order }: OrderView): OrderSummary {
  return { id, gross: order.gross, fee: order.fee, net: order.net, stage: stageOf(order.step) };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

function sameDeposit(a: HeldDeposit, b: HeldDeposit): boolean {
  if (a.amount !== b.amount) {
    return false;
  }
  if ("Ltc" in a.id && "Ltc" in b.id) {
    return a.id.Ltc.vout === b.id.Ltc.vout && sameBytes(a.id.Ltc.txid, b.id.Ltc.txid);
  }
  if ("Eth" in a.id && "Eth" in b.id) {
    return a.id.Eth.index === b.id.Eth.index && sameBytes(a.id.Eth.tx_id, b.id.Eth.tx_id);
  }
  return false;
}

async function heldTotal(actor: BridgeActor, route: Uint8Array): Promise<bigint> {
  let total = 0n;
  let start: [] | [HeldDeposit] = [];
  for (;;) {
    const page = await actor.held(route, start, PAGE);
    const [cursor] = start;
    const first = page[0];
    const fresh = cursor && first && sameDeposit(first, cursor) ? page.slice(1) : page;
    total += fresh.reduce((sum, deposit) => sum + deposit.amount, 0n);
    const last = page.at(-1);
    if (last === undefined || BigInt(page.length) < PAGE) {
      return total;
    }
    start = [last];
  }
}

export function isDelivered(stage: Stage): boolean {
  return stage.step === stage.of;
}

export function createBridge(actor: BridgeActor): Bridge {
  return {
    async openRoute(chain, address) {
      const result = await actor.open_route(destinationArg(chain, address));
      if ("Err" in result) {
        throw new BridgeError(errorMessage(result.Err));
      }
      return parseRoute(result.Ok);
    },

    watch(route) {
      let cursor = 0n;
      const tracked = new Map<bigint, OrderSummary>();
      return async () => {
        const undelivered = [...tracked.values()].filter((order) => !isDelivered(order.stage));
        const reread = await Promise.all(undelivered.map((order) => actor.order(order.id)));
        for (const [view] of reread) {
          if (view) {
            tracked.set(view.id, summarize(view));
          }
        }
        for (;;) {
          const page = await actor.orders(cursor, PAGE);
          for (const view of page) {
            if (sameBytes(view.order.route, route.id)) {
              tracked.set(view.id, summarize(view));
            }
          }
          const last = page.at(-1);
          if (last) {
            cursor = last.id + 1n;
          }
          if (BigInt(page.length) < PAGE) {
            break;
          }
        }
        return { held: await heldTotal(actor, route.id), orders: [...tracked.values()] };
      };
    },

    async isLive() {
      const config = await actor.config();
      return [config.zkltc_identity, config.spell_vk, config.v16_falcon_pubkey].every(
        (pin) => pin.length > 0,
      );
    },
  };
}

export function connect(): Bridge {
  const env = getCanisterEnv<{ readonly "PUBLIC_CANISTER_ID:bridge": string }>();
  const agent = HttpAgent.createSync({ rootKey: env.IC_ROOT_KEY });
  return createBridge(
    Actor.createActor<_SERVICE>(idlFactory, {
      agent,
      canisterId: env["PUBLIC_CANISTER_ID:bridge"],
    }),
  );
}

const LITOSHIS_PER_LTC = 100_000_000n;

export function formatLtc(litoshis: bigint): string {
  const fraction = (litoshis % LITOSHIS_PER_LTC).toString().padStart(8, "0");
  return `${litoshis / LITOSHIS_PER_LTC}.${fraction}`;
}

export function quoteIsLive(quote: Quote | undefined, nowMs: number): boolean {
  return quote !== undefined && nowMs < quote.expiresAt;
}

export function shortfall(held: bigint, quote: Quote | undefined): bigint {
  if (!quote) {
    return 0n;
  }
  const need = minimumSingle(quote);
  return held < need ? need - held : 0n;
}

export function minimumSingle(quote: Quote): bigint {
  let low = 0n;
  let high = quote.feeFloor + quote.minNet;
  while (!payable(high, quote)) {
    high *= 2n;
  }
  while (low + 1n < high) {
    const mid = (low + high) / 2n;
    if (payable(mid, quote)) {
      high = mid;
    } else {
      low = mid;
    }
  }
  return high;
}

function payable(amount: bigint, quote: Quote): boolean {
  const fee = quotedFee(amount, quote);
  return fee !== undefined && amount - fee >= quote.minNet;
}

function quotedFee(amount: bigint, quote: Quote): bigint | undefined {
  const scheduled =
    amount < quote.tier1Threshold
      ? quote.feeFloor
      : amount <= quote.tier2Threshold
        ? ceilDiv(amount * 5n, 1_000n)
        : quote.feeFloor * 2n + ceilDiv((amount - quote.tier2Threshold) * 25n, 10_000n);
  const fee = scheduled > quote.feeFloor ? scheduled : quote.feeFloor;
  return fee <= amount ? fee : undefined;
}

function ceilDiv(numerator: bigint, denominator: bigint): bigint {
  return (numerator + denominator - 1n) / denominator;
}
