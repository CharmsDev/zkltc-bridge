import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

const expected = "1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3";
const path = resolve(process.argv[2] ?? "dist/zkltc.wasm");

let bytes;
try {
  bytes = await readFile(path);
} catch (error) {
  if (error instanceof Error && "code" in error && error.code === "ENOENT") {
    console.error(`missing ${path}`);
    process.exit(1);
  }
  throw error;
}

const actual = createHash("sha256").update(bytes).digest("hex");
if (actual !== expected) {
  console.error(`${path} sha256 ${actual} does not match ${expected}`);
  process.exit(1);
}
