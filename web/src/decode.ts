export const NCB1_HEADER_BYTES = 40;
export const NCB1_COLUMN_COUNT_U32 = 9;

export const NCP1_HEADER_BYTES = 40;
export const NCP1_FLAG_HAS_MORE = 1 << 0;
export const NCP1_FLAG_TS_U64 = 1 << 1;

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

export interface DecodedPackets {
  flags: number;
  hasMore: boolean;
  tsU64Mode: boolean;
  baseTsUs: bigint;
  nextCursorTsUs: bigint;
  count: number;
  nextCursorSeq: number;
  scannedBlocks: bigint;
  tsUs: BigUint64Array | null;
  dtUs: Uint32Array | null;
  flowId: Uint32Array;
  srcIp: Uint32Array;
  dstIp: Uint32Array;
  seq: Uint32Array;
  ack: Uint32Array;
  payloadLen: Uint32Array;
  srcPort: Uint16Array;
  dstPort: Uint16Array;
  wireLen: Uint16Array;
  capLen: Uint16Array;
  window: Uint16Array;
  proto: Uint8Array;
  tcpFlags: Uint8Array;
  derivedFlags: Uint8Array;
  metaFlags: Uint8Array;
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

/** Zero-copy decoder for `NCB1` frames emitted by `/api/v1/buckets`. */
export function decodeBuckets(buf: ArrayBuffer): DecodedBuckets {
  if (!IS_LITTLE_ENDIAN) {
    throw new Error("Big-endian hosts are not supported by zero-copy NCB1 TypedArray views");
  }
  if (buf.byteLength < NCB1_HEADER_BYTES) {
    throw new Error(
      `NCB1 frame truncated: expected >= ${NCB1_HEADER_BYTES} bytes, got ${buf.byteLength}`,
    );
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

/** Zero-copy decoder for `NCP1` packet frames emitted by `/api/v1/packets` and `/flows/{id}/packets`. */
export function decodePackets(buf: ArrayBuffer): DecodedPackets {
  if (!IS_LITTLE_ENDIAN) {
    throw new Error("Big-endian hosts are not supported by zero-copy NCP1 TypedArray views");
  }
  if (buf.byteLength < NCP1_HEADER_BYTES) {
    throw new Error(
      `NCP1 frame truncated: expected >= ${NCP1_HEADER_BYTES} bytes, got ${buf.byteLength}`,
    );
  }

  const dv = new DataView(buf);
  const magic = String.fromCharCode(
    dv.getUint8(0),
    dv.getUint8(1),
    dv.getUint8(2),
    dv.getUint8(3),
  );
  if (magic !== "NCP1") {
    throw new Error(`Invalid NCP1 magic: ${magic}`);
  }

  const version = dv.getUint16(4, true);
  if (version !== 1) {
    throw new Error(`Unsupported NCP1 version: ${version}`);
  }

  const flags = dv.getUint16(6, true);
  const hasMore = (flags & NCP1_FLAG_HAS_MORE) !== 0;
  const tsU64Mode = (flags & NCP1_FLAG_TS_U64) !== 0;
  const baseTsUs = dv.getBigUint64(8, true);
  const nextCursorTsUs = dv.getBigUint64(16, true);
  const count = dv.getUint32(24, true);
  const nextCursorSeq = dv.getUint32(28, true);
  const scannedBlocks = dv.getBigUint64(32, true);

  const tsBytes = tsU64Mode ? align8(count * 8) : align8(count * 4);
  const expectedMinBytes =
    NCP1_HEADER_BYTES +
    tsBytes +
    6 * align8(count * 4) +
    5 * align8(count * 2) +
    4 * align8(count);

  if (buf.byteLength < expectedMinBytes) {
    throw new Error(
      `NCP1 frame truncated for count=${count}: need ${expectedMinBytes} bytes, got ${buf.byteLength}`,
    );
  }

  let off = NCP1_HEADER_BYTES;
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
  const sliceU16 = (): Uint16Array => {
    const view = new Uint16Array(buf, off, count);
    off = align8(off + count * 2);
    return view;
  };
  const sliceU8 = (): Uint8Array => {
    const view = new Uint8Array(buf, off, count);
    off = align8(off + count);
    return view;
  };

  const tsUs = tsU64Mode ? sliceU64() : null;
  const dtUs = tsU64Mode ? null : sliceU32();

  return {
    flags,
    hasMore,
    tsU64Mode,
    baseTsUs,
    nextCursorTsUs,
    count,
    nextCursorSeq,
    scannedBlocks,
    tsUs,
    dtUs,
    flowId: sliceU32(),
    srcIp: sliceU32(),
    dstIp: sliceU32(),
    seq: sliceU32(),
    ack: sliceU32(),
    payloadLen: sliceU32(),
    srcPort: sliceU16(),
    dstPort: sliceU16(),
    wireLen: sliceU16(),
    capLen: sliceU16(),
    window: sliceU16(),
    proto: sliceU8(),
    tcpFlags: sliceU8(),
    derivedFlags: sliceU8(),
    metaFlags: sliceU8(),
  };
}

export function packetTsUs(pkts: DecodedPackets, idx: number): bigint {
  if (pkts.tsUs !== null) {
    return pkts.tsUs[idx] ?? 0n;
  }
  const dt = pkts.dtUs?.[idx] ?? 0;
  return pkts.baseTsUs + BigInt(dt);
}

export function formatIpv4HostOrder(ipBits: number): string {
  return `${(ipBits >>> 24) & 0xff}.${(ipBits >>> 16) & 0xff}.${(ipBits >>> 8) & 0xff}.${ipBits & 0xff}`;
}
