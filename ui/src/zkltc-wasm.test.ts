import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const expected = "1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3";

test("ui/public/zkltc.wasm matches the pinned zkLTC vk", async () => {
  const bytes = await readFile(new URL("../public/zkltc.wasm", import.meta.url));
  assert.equal(createHash("sha256").update(bytes).digest("hex"), expected);
});
