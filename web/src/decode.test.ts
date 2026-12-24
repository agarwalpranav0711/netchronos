import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { decodeBuckets, tsUsToSafeNumber } from "./decode.ts";

const here = dirname(fileURLToPath(import.meta.url));
const testdataDir = join(here, "..", "testdata");

function loadFixture(name: string): ArrayBuffer {
  const buf = readFileSync(join(testdataDir, name));
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

test("decodes Rust-generated NCB1 fixtures for empty (0) and odd counts (1, 3, 17)", () => {
  for (const count of [0, 1, 3, 17]) {
    const ab = loadFixture(`ncb1_count_${count}.bin`);
    const decoded = decodeBuckets(ab);
    assert.equal(decoded.count, count);
    assert.equal(decoded.baseTsUs, 1_766_534_400_000_000n);
    assert.equal(decoded.resUs, 1_000_000n);
    assert.equal(decoded.sealedBeforeTsUs, 1_766_534_500_000_000n);
    assert.equal(tsUsToSafeNumber(decoded.baseTsUs), 1_766_534_400_000_000);

    assert.equal(decoded.bytes.length, count);
    assert.equal(decoded.dtTicks.length, count);
    assert.equal(decoded.packets.length, count);
    assert.equal(decoded.synCount.length, count);
    assert.equal(decoded.rstCount.length, count);
    assert.equal(decoded.retxCount.length, count);
    assert.equal(decoded.rttP50Us.length, count);
    assert.equal(decoded.rttP99Us.length, count);
    assert.equal(decoded.dropCount.length, count);
    assert.equal(decoded.peak1msPps.length, count);

    for (let i = 0; i < count; i++) {
      assert.equal(decoded.dtTicks[i], i * 2);
      assert.equal(decoded.bytes[i], BigInt(120_000 + i * 7_777));
      assert.equal(decoded.packets[i], 1_000 + i * 111);
      assert.equal(decoded.synCount[i], i * 5);
      assert.equal(decoded.rstCount[i], (i % 4) * 2);
      assert.equal(decoded.peak1msPps[i], 10_000 + i * 5_000);
    }
  }
});

test("rejects truncated headers, truncated payloads, invalid magic, and unsupported versions", () => {
  const valid = loadFixture("ncb1_count_3.bin");

  assert.throws(() => decodeBuckets(new ArrayBuffer(0)), /truncated/i);
  assert.throws(() => decodeBuckets(valid.slice(0, 39)), /truncated/i);
  assert.throws(() => decodeBuckets(valid.slice(0, valid.byteLength - 4)), /truncated/i);

  const badMagic = valid.slice(0);
  new Uint8Array(badMagic)[0] = 0x58; // 'X'
  assert.throws(() => decodeBuckets(badMagic), /magic/i);

  const badVer = valid.slice(0);
  new DataView(badVer).setUint16(4, 2, true);
  assert.throws(() => decodeBuckets(badVer), /version/i);
});

