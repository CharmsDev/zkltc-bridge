import {
  BridgeError,
  connect,
  formatLtc,
  isDelivered,
  quoteIsLive,
  shortfall,
  type Bridge,
  type Chain,
  type Quote,
  type Route,
  type RouteStatus,
  type Stage,
} from "./bridge.ts";
import { configuredRelayerOrigin, sendDestinationHint, type HintResult } from "./hint.ts";

interface ChainText {
  destinationChain: string;
  receive: string;
  send: string;
  sourceChain: string;
  placeholder: string;
  howToSend: string;
  creditDelay: string;
  units: string;
}

const chainText: Record<Chain, ChainText> = {
  ethereum: {
    destinationChain: "Ethereum",
    receive: "zkLTC",
    send: "LTC",
    sourceChain: "Litecoin",
    placeholder: "0x…",
    howToSend: "Send LTC from any Litecoin wallet.",
    creditDelay:
      "The bridge credits it after 1 confirmation. Minting still waits for 24 confirmations of the lock, about an hour.",
    units: "",
  },
  litecoin: {
    destinationChain: "Litecoin",
    receive: "LTC",
    send: "zkLTC",
    sourceChain: "Ethereum",
    placeholder: "ltc1…",
    howToSend: "Send zkLTC with an ERC-20 transfer from any Ethereum wallet.",
    creditDelay: "The bridge credits it once Ethereum finalizes it, about 15 minutes.",
    units: "Wallets may show zkLTC with no decimals. One unit is 0.00000001 LTC.",
  },
};

const MIN_REOPEN_MS = 15_000;
const CANISTER_CLOCK_SLACK_MS = 2_000;
const QUOTE_REFRESH_GRACE_MS = 10_000;
const NO_QUOTE_REOPEN_MS = 30_000;
const POLL_MS = 20_000;
const UNREACHABLE = "Couldn't reach the bridge. Try again.";

type OpenView = { kind: "open"; chain: Chain; route: Route; status?: RouteStatus };
type View = { kind: "choose"; error?: string } | { kind: "opening" } | OpenView;

function isChain(value: unknown): value is Chain {
  return typeof value === "string" && Object.hasOwn(chainText, value);
}

function element<T extends HTMLElement>(id: string, type: new () => T): T {
  const found = document.getElementById(id);
  if (!(found instanceof type)) {
    throw new Error(`#${id} is not a ${type.name}`);
  }
  return found;
}

const notice = element("notice", HTMLParagraphElement);
const form = element("choose", HTMLFormElement);
const addressLabel = element("address-label", HTMLLabelElement);
const addressInput = element("address", HTMLInputElement);
const openButton = element("open", HTMLButtonElement);
const chooseError = element("choose-error", HTMLParagraphElement);
const chosen = element("chosen", HTMLDivElement);
const chosenText = element("chosen-text", HTMLParagraphElement);
const changeButton = element("change", HTMLButtonElement);
const linkCue = element("link-cue", HTMLDivElement);
const confirmButton = element("confirm", HTMLButtonElement);
const openSteps = ["deposit-step", "send-step", "delivery-step"].map((id) =>
  element(id, HTMLLIElement),
);
const sendTo = element("send-to", HTMLParagraphElement);
const addressRow = element("address-row", HTMLDivElement);
const depositAddress = element("deposit-address", HTMLElement);
const copyButton = element("copy", HTMLButtonElement);
const quoteList = element("quote", HTMLUListElement);
const minimum = element("minimum", HTMLLIElement);
const fee = element("fee", HTMLLIElement);
const expiry = element("expiry", HTMLLIElement);
const noQuote = element("no-quote", HTMLParagraphElement);
const howToSend = element("how-to-send", HTMLParagraphElement);
const onlyAsset = element("only-asset", HTMLParagraphElement);
const units = element("units", HTMLParagraphElement);
const delivery = element("delivery", HTMLUListElement);

let view: View = { kind: "choose" };
let notLive = false;
let linkUnconfirmed = false;
let session = new AbortController();
let connection: Bridge | undefined;
let nextHintAt = 0;
let hinting = false;
let hintGeneration = 0;
let openedAddress = "";

function bridge(): Bridge {
  return (connection ??= connect());
}

function selectedChain(): Chain {
  const chain = new FormData(form).get("chain");
  if (!isChain(chain)) {
    throw new Error(`unknown chain ${String(chain)}`);
  }
  return chain;
}

function shorten(address: string): string {
  return address.length > 14 ? `${address.slice(0, 6)}…${address.slice(-4)}` : address;
}

function stageText(stage: Stage): string {
  return isDelivered(stage) ? stage.label : `${stage.label} (${stage.step} of ${stage.of})`;
}

function heldLine(held: bigint, quote: Quote | undefined, text: ChainText): string {
  const received = `Received ${formatLtc(held)} ${text.send}`;
  const missing = shortfall(held, quote);
  if (quote && missing > 0n) {
    return [
      `${received}, which does not cover the fee, so the bridge holds it.`,
      `Each extra deposit raises the fee, so topping up by ${formatLtc(missing)} ${text.send} may fall short.`,
      `A single deposit of at least ${formatLtc(quote.feeFloor + quote.minNet)} ${text.send} can start the transfer on its own.`,
    ].join(" ");
  }
  if (notLive) {
    return `${received}. The bridge holds it until launch.`;
  }
  return quote
    ? `${received}. The bridge starts the transfer shortly.`
    : `${received}. The bridge holds it until the fee quote is back.`;
}

function deliveryLines(
  { route, status }: OpenView,
  quote: Quote | undefined,
  text: ChainText,
): string[] {
  if (status === undefined || (status.held === 0n && status.orders.length === 0)) {
    return ["Waiting for your deposit."];
  }
  const to = shorten(route.destination);
  const lines = status.orders.map(
    (order) => `${formatLtc(order.net)} ${text.receive} to ${to}: ${stageText(order.stage)}`,
  );
  if (status.held > 0n) {
    lines.push(heldLine(status.held, quote, text));
  }
  return lines;
}

function setLines(list: HTMLUListElement, lines: string[]): void {
  const current = [...list.children].map((item) => item.textContent);
  if (current.join("\n") === lines.join("\n")) {
    return;
  }
  list.replaceChildren(
    ...lines.map((line) => Object.assign(document.createElement("li"), { textContent: line })),
  );
}

function renderOpen(open: OpenView): void {
  const text = chainText[open.chain];
  const destination = Object.assign(document.createElement("code"), {
    textContent: open.route.destination,
  });
  chosenText.replaceChildren(
    `Receive ${text.receive} on ${text.destinationChain} at `,
    destination,
  );
  sendTo.textContent = linkUnconfirmed
    ? "Confirm your address in step 1 to see the deposit address."
    : `Send ${text.send} on ${text.sourceChain} to`;
  addressRow.hidden = linkUnconfirmed;
  depositAddress.textContent = open.route.depositAddress;
  const live = quoteIsLive(open.route.quote, Date.now() - QUOTE_REFRESH_GRACE_MS);
  const quote = live ? open.route.quote : undefined;
  quoteList.hidden = quote === undefined;
  noQuote.hidden = quote !== undefined;
  if (quote) {
    minimum.textContent = `No minimum. The amount must cover the fee and leave a payable remainder.`;
    fee.textContent = [
      `Fee ${formatLtc(quote.feeFloor)} ${text.send} below ${formatLtc(quote.tier1Threshold)}`,
      `0.5% from ${formatLtc(quote.tier1Threshold)} through ${formatLtc(quote.tier2Threshold)}`,
      `then ${formatLtc(quote.feeFloor * 2n)} plus 0.25% of the amount above ${formatLtc(quote.tier2Threshold)} ${text.send}`,
    ].join(". ");
    const until = new Date(quote.expiresAt).toLocaleTimeString();
    expiry.textContent = `Fees at current network prices. The page checks them again at ${until}.`;
  }
  howToSend.textContent = `${text.howToSend} ${text.creditDelay}`;
  onlyAsset.textContent = `Send only ${text.send} to this address. Other assets are not credited.`;
  units.textContent = text.units;
  units.hidden = text.units === "";
  setLines(delivery, deliveryLines(open, quote, text));
}

function render(): void {
  const text = chainText[view.kind === "open" ? view.chain : selectedChain()];
  notice.hidden = !notLive;
  addressLabel.textContent = `Your ${text.destinationChain} address`;
  addressInput.placeholder = text.placeholder;
  form.inert = view.kind === "opening";
  openButton.textContent =
    view.kind === "opening" ? "Getting deposit address…" : "Get deposit address";
  chooseError.textContent = view.kind === "choose" ? (view.error ?? "") : "";
  form.hidden = view.kind === "open";
  chosen.hidden = view.kind !== "open";
  linkCue.hidden = view.kind !== "open" || !linkUnconfirmed;
  for (const step of openSteps) {
    step.classList.toggle("inactive", view.kind !== "open");
  }
  if (view.kind === "open") {
    renderOpen(view);
  }
}

function begin(): AbortSignal {
  session.abort();
  session = new AbortController();
  return session.signal;
}

function after(signal: AbortSignal, ms: number, run: () => void): void {
  setTimeout(() => {
    if (!signal.aborted) {
      run();
    }
  }, ms);
}

function credited(status: RouteStatus | undefined): boolean {
  return status !== undefined && (status.held > 0n || status.orders.length > 0);
}

function applyHint(result: HintResult): void {
  switch (result.kind) {
    case "ok":
      nextHintAt = 0;
      return;
    case "retry":
      nextHintAt = Date.now() + result.afterMs;
      return;
    case "stop":
      nextHintAt = Number.POSITIVE_INFINITY;
      return;
    default: {
      const exhaustive: never = result;
      throw new Error(String(exhaustive));
    }
  }
}

function hint(chain: Chain, address: string): void {
  const origin = configuredRelayerOrigin();
  if (origin === undefined || hinting || Date.now() < nextHintAt) {
    return;
  }
  hinting = true;
  const generation = hintGeneration;
  void sendDestinationHint(origin, chain, address).then(
    (result) => {
      if (generation !== hintGeneration) {
        return;
      }
      hinting = false;
      applyHint(result);
    },
    () => {
      if (generation !== hintGeneration) {
        return;
      }
      hinting = false;
      nextHintAt = 0;
    },
  );
}

function hintIfShowing(open: OpenView, address: string): void {
  if (!linkUnconfirmed && !credited(open.status)) {
    hint(open.chain, address);
  }
}

function track(signal: AbortSignal, chain: Chain, address: string, route: Route): void {
  let current: OpenView = { kind: "open", chain, route };
  const show = (next: OpenView) => {
    if (!signal.aborted) {
      current = next;
      view = next;
      render();
      hintIfShowing(next, address);
    }
  };
  const scheduleReopen = () => {
    const left = (current.route.quote?.expiresAt ?? 0) - Date.now();
    if (left > 0) {
      after(signal, left + QUOTE_REFRESH_GRACE_MS, () => show(current));
    }
    const wait =
      left > 0 ? Math.max(left + CANISTER_CLOCK_SLACK_MS, MIN_REOPEN_MS) : NO_QUOTE_REOPEN_MS;
    after(signal, wait, reopen);
  };
  const reopen = async () => {
    const next = await bridge().openRoute(chain, address).catch(() => undefined);
    if (next && !signal.aborted) {
      show({ ...current, route: next });
      if (!credited(current.status)) {
        hint(chain, address);
      }
    }
    scheduleReopen();
  };
  const poll = bridge().watch(route);
  const refresh = async () => {
    const status = await poll().catch(() => undefined);
    if (status) {
      show({ ...current, status });
    }
    after(signal, POLL_MS, refresh);
  };
  show(current);
  scheduleReopen();
  void refresh();
}

async function open(chain: Chain, address: string): Promise<void> {
  const signal = begin();
  view = { kind: "opening" };
  render();
  let route: Route;
  try {
    route = await bridge().openRoute(chain, address);
  } catch (error) {
    if (!signal.aborted) {
      view = { kind: "choose", error: error instanceof BridgeError ? error.message : UNREACHABLE };
      render();
      addressInput.focus();
    }
    return;
  }
  if (signal.aborted) {
    return;
  }
  const trimmed = address.trim();
  history.replaceState(null, "", `?${new URLSearchParams({ chain, address: trimmed })}`);
  const focusCopy = form.contains(document.activeElement);
  nextHintAt = 0;
  hinting = false;
  hintGeneration += 1;
  openedAddress = trimmed;
  hint(chain, trimmed);
  track(signal, chain, trimmed, route);
  if (linkUnconfirmed) {
    confirmButton.focus();
  } else if (focusCopy) {
    copyButton.focus();
  }
}

async function watchLaunch(): Promise<void> {
  const live = await bridge()
    .isLive()
    .catch(() => undefined);
  if (live !== undefined) {
    notLive = !live;
    render();
  }
  if (live !== true) {
    setTimeout(watchLaunch, POLL_MS);
  }
}

form.addEventListener("input", () => {
  linkUnconfirmed = false;
});
form.addEventListener("change", render);
form.addEventListener("submit", (event) => {
  event.preventDefault();
  void open(selectedChain(), addressInput.value);
});
changeButton.addEventListener("click", () => {
  session.abort();
  view = { kind: "choose" };
  history.replaceState(null, "", location.pathname);
  render();
  addressInput.focus();
});
confirmButton.addEventListener("click", () => {
  linkUnconfirmed = false;
  render();
  if (view.kind === "open") {
    hintIfShowing(view, openedAddress);
  }
  copyButton.focus();
});
copyButton.addEventListener("click", () => {
  navigator.clipboard.writeText(depositAddress.textContent).then(
    () => {
      copyButton.textContent = "Copied";
      setTimeout(() => (copyButton.textContent = "Copy"), 1500);
    },
    () => getSelection()?.selectAllChildren(depositAddress),
  );
});

const params = new URLSearchParams(location.search);
const linkedChain = params.get("chain");
const linkedAddress = params.get("address");
if (isChain(linkedChain) && linkedAddress) {
  element(`chain-${linkedChain}`, HTMLInputElement).checked = true;
  addressInput.value = linkedAddress;
  linkUnconfirmed = true;
  void open(linkedChain, linkedAddress);
} else {
  render();
}
void watchLaunch();
