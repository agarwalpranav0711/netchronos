export const NCB1_HEADER_BYTES = 40;
export const NCB1_COLUMN_COUNT_U32 = 9;

export interface DecodedBuckets {
  flags: number;
  baseTsUs: bigint;
  resUs: bigint;
  sealedBeforeTsUs: bigint;
  count: number;
  bytes: BigUint64Array;
  dtTicks: Uint32Array;
  packets: Uint32Array;
  synCount: Uint32Array;
  rstCount: Uint32Array;
  retxCount: Uint32Array;
  rttP50Us: Uint32Array;
  rttP99Us: Uint32Array;
  dropCount: Uint32Array;
  peak1msPps: Uint32Array;
}

const align8 = (n: number): number => (n + 7) & ~7;

const IS_LITTLE_ENDIAN: boolean = (() => {
  const probe = new ArrayBuffer(2);
  new DataView(probe).setUint16(0, 0x0102, true);
  return new Uint8Array(probe)[0] === 0x02;
})();

/** Converts an epoch microsecond timestamp (`<= 2^53 - 1`, exact until ~2255 CE) to `number`. */
export function tsUsToSafeNumber(tsUs: bigint): number {
  if (tsUs > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error(`Timestamp ${tsUs.toString()} exceeds MAX_SAFE_INTEGER (2^53 - 1)`);
  }
  return Number(tsUs);
}

/**
 * Zero-copy decoder for `NCB1` frames emitted by `/api/v1/buckets`.
 *
 * Every column in `NCB1` starts on an 8-byte boundary (u64 `bytes` first, then
 * nine `u32` columns padded to 8-byte multiples), allowing direct `TypedArray`
 * views without allocating or copying per-bucket JS objects.
 */
export function decodeBuckets(buf: ArrayBuffer): DecodedBuckets {
  if (!IS_LITTLE_ENDIAN) {
    throw new Error("Big-endian hosts are not supported by zero-copy NCB1 TypedArray views");
  }
  if (buf.byteLength < NCB1_HEADER_BYTES) {
    throw new Error(`NCB1 frame truncated: expected >= ${NCB1_HEADER_BYTES} bytes, got ${buf.byteLength}`);
  }

  const dv = new DataView(buf);
  const magic = String.fromCharCode(
    dv.getUint8(0),
    dv.getUint8(1),
    dv.getUint8(2),
    dv.getUint8(3),
  );
  if (magic !== "NCB1") {
    throw new Error(`Invalid NCB1 magic: ${magic}`);
  }

  const version = dv.getUint16(4, true);
  if (version !== 1) {
    throw new Error(`Unsupported NCB1 version: ${version}`);
  }

  const flags = dv.getUint16(6, true);
  const baseTsUs = dv.getBigUint64(8, true);
  const resUs = dv.getBigUint64(16, true);
  const count = dv.getUint32(24, true);
  const sealedBeforeTsUs = dv.getBigUint64(32, true);

  const expectedMinBytes =
    NCB1_HEADER_BYTES + align8(count * 8) + NCB1_COLUMN_COUNT_U32 * align8(count * 4);
  if (buf.byteLength < expectedMinBytes) {
    throw new Error(
      `NCB1 frame truncated for count=${count}: need ${expectedMinBytes} bytes, got ${buf.byteLength}`,
    );
  }

  let off = NCB1_HEADER_BYTES;
  const sliceU64 = (): BigUint64Array => {
    const view = new BigUint64Array(buf, off, count);
    off = align8(off + count * 8);
    return view;
  };
  const sliceU32 = (): Uint32Array => {
    const view = new Uint32Array(buf, off, count);
    off = align8(off + count * 4);
    return view;
  };

  return {
    flags,
    baseTsUs,
    resUs,
    sealedBeforeTsUs,
    count,
    bytes: sliceU64(),
    dtTicks: sliceU32(),
    packets: sliceU32(),
    synCount: sliceU32(),
    rstCount: sliceU32(),
    retxCount: sliceU32(),
    rttP50Us: sliceU32(),
    rttP99Us: sliceU32(),
    dropCount: sliceU32(),
    peak1msPps: sliceU32(),
  };
}

