const destinations = {
  "ltc-to-zkltc": { label: "Ethereum address", placeholder: "0x…" },
  "zkltc-to-ltc": { label: "Litecoin address", placeholder: "ltc1…" },
} as const;

type Direction = keyof typeof destinations;

function isDirection(value: unknown): value is Direction {
  return typeof value === "string" && Object.hasOwn(destinations, value);
}

function element<T extends HTMLElement>(id: string, type: new () => T): T {
  const found = document.getElementById(id);
  if (!(found instanceof type)) {
    throw new Error(`#${id} is not a ${type.name}`);
  }
  return found;
}

const form = element("bridge", HTMLFormElement);
const destinationLabel = element("destination-label", HTMLLabelElement);
const destinationInput = element("destination", HTMLInputElement);

function render(): void {
  const direction = new FormData(form).get("direction");
  if (!isDirection(direction)) {
    throw new Error(`unknown direction ${String(direction)}`);
  }
  const { label, placeholder } = destinations[direction];
  destinationLabel.textContent = label;
  destinationInput.placeholder = placeholder;
}

form.addEventListener("change", render);
form.addEventListener("submit", (event) => event.preventDefault());
render();
