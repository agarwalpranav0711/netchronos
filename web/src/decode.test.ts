import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  decodeBuckets,
  decodePackets,
  formatIpv4HostOrder,
  packetTsUs,
  tsUsToSafeNumber,
} from "./decode.ts";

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

test("rejects NCB1 truncated headers, truncated payloads, invalid magic, and unsupported versions", () => {
  const valid = loadFixture("ncb1_count_3.bin");

  assert.throws(() => decodeBuckets(new ArrayBuffer(0)), /truncated/i);
  assert.throws(() => decodeBuckets(valid.slice(0, 39)), /truncated/i);
  assert.throws(() => decodeBuckets(valid.slice(0, valid.byteLength - 4)), /truncated/i);

  const badMagic = valid.slice(0);
  new Uint8Array(badMagic)[0] = 0x58;
  assert.throws(() => decodeBuckets(badMagic), /magic/i);

  const badVer = valid.slice(0);
  new DataView(badVer).setUint16(4, 2, true);
  assert.throws(() => decodeBuckets(badVer), /version/i);
});

test("decodes Rust-generated NCP1 fixtures for empty (0), odd (3), and FLAG_TS_U64 near 2^52", () => {
  const empty = decodePackets(loadFixture("ncp1_count_0.bin"));
  assert.equal(empty.count, 0);
  assert.equal(empty.hasMore, false);
  assert.equal(empty.tsU64Mode, false);
  assert.equal(empty.scannedBlocks, 1n);

  const odd3 = decodePackets(loadFixture("ncp1_count_3.bin"));
  assert.equal(odd3.count, 3);
  assert.equal(odd3.hasMore, true);
  assert.equal(odd3.tsU64Mode, false);
  assert.equal(odd3.nextCursorTsUs, 1_766_534_400_003_000n);
  assert.equal(odd3.nextCursorSeq, 2);
  assert.equal(odd3.flowId[0], 42);
  assert.equal(formatIpv4HostOrder(odd3.srcIp[0] ?? 0), "198.51.100.1");
  assert.equal(formatIpv4HostOrder(odd3.dstIp[0] ?? 0), "203.0.113.2");
  assert.equal(odd3.srcPort[1], 50_001);
  assert.equal(odd3.dstPort[1], 443);
  assert.equal(odd3.seq[2], 10_200);
  assert.equal(odd3.ack[2], 20_100);
  assert.equal(odd3.payloadLen[2], 20);
  assert.equal(odd3.window[0], 64_240);
  assert.equal(odd3.derivedFlags[1], 1);
  assert.equal(packetTsUs(odd3, 2), 1_766_534_400_003_000n);

  const u64 = decodePackets(loadFixture("ncp1_ts64_large_span.bin"));
  assert.equal(u64.count, 3);
  assert.equal(u64.tsU64Mode, true);
  assert.notEqual(u64.tsUs, null);
  assert.equal(u64.dtUs, null);
  assert.equal(packetTsUs(u64, 0), 4_503_599_627_370_496n);
  assert.equal(tsUsToSafeNumber(packetTsUs(u64, 0)), 4_503_599_627_370_496);
  assert.equal(packetTsUs(u64, 2), 4_503_599_627_370_496n + 5_000_000_000n);
});

test("rejects NCP1 truncated headers, truncated payloads, invalid magic, and unsupported versions", () => {
  const valid = loadFixture("ncp1_count_3.bin");
  assert.throws(() => decodePackets(new ArrayBuffer(0)), /truncated/i);
  assert.throws(() => decodePackets(valid.slice(0, 39)), /truncated/i);
  assert.throws(() => decodePackets(valid.slice(0, valid.byteLength - 4)), /truncated/i);

  const badMagic = valid.slice(0);
  new Uint8Array(badMagic)[0] = 0x58;
  assert.throws(() => decodePackets(badMagic), /magic/i);

  const badVer = valid.slice(0);
  new DataView(badVer).setUint16(4, 2, true);
  assert.throws(() => decodePackets(badVer), /version/i);
});
