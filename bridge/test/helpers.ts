import zlib from 'node:zlib';

/**
 * Generates a valid minimal PNG image of arbitrary WxH (pure Node, 0 deps).
 */
export function makeSolidPng(width: number, height: number, r = 220, g = 30, b = 30): Buffer {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crcTable[n] = c >>> 0;
  }
  const crc32 = (buf: Buffer): number => {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type: string, data: Buffer): Buffer => {
    const typeBuf = Buffer.from(type, 'ascii');
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(data.length, 0);
    const crcBuf = Buffer.alloc(4);
    crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
    return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
  };

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  // Keep payload tiny when creating oversized-dimension header tests
  const rawW = Math.min(width, 64);
  const rawH = Math.min(height, 64);
  const rows: Buffer[] = [];
  for (let y = 0; y < rawH; y++) {
    const row = Buffer.alloc(1 + rawW * 3);
    row[0] = 0;
    for (let x = 0; x < rawW; x++) {
      row[1 + x * 3] = r;
      row[2 + x * 3] = g;
      row[3 + x * 3] = b;
    }
    rows.push(row);
  }
  const idat = zlib.deflateSync(Buffer.concat(rows));
  return Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', idat), chunk('IEND', Buffer.alloc(0))]);
}

export function makeSolidWebp(w = 16, h = 16): Buffer {
  let bitBuf = 0n;
  let bitCount = 0n;
  const pushBits = (val: number, n: number) => {
    bitBuf |= (BigInt(val) & ((1n << BigInt(n)) - 1n)) << bitCount;
    bitCount += BigInt(n);
  };
  pushBits(0, 1);
  pushBits(0, 1);
  pushBits(0, 1);
  for (const sym of [68, 0, 255, 255]) {
    pushBits(1, 1);
    pushBits(0, 1);
    pushBits(1, 1);
    pushBits(sym, 8);
  }
  pushBits(1, 1);
  pushBits(0, 1);
  pushBits(0, 1);
  pushBits(0, 1);
  const byteLen = Number((bitCount + 7n) / 8n);
  const streamBytes = Buffer.alloc(byteLen);
  for (let i = 0; i < byteLen; i++) {
    streamBytes[i] = Number((bitBuf >> BigInt(i * 8)) & 0xffn);
  }
  const hdr = Buffer.alloc(5);
  hdr[0] = 0x2f;
  const wh = ((w - 1) & 0x3fff) | (((h - 1) & 0x3fff) << 14);
  hdr.writeUInt32LE(wh >>> 0, 1);
  const vp8l = Buffer.concat([hdr, streamBytes]);
  const pad = vp8l.length % 2 === 1 ? Buffer.from([0]) : Buffer.alloc(0);
  const chunkHdr = Buffer.alloc(8);
  chunkHdr.write('VP8L', 0, 'ascii');
  chunkHdr.writeUInt32LE(vp8l.length, 4);
  const body = Buffer.concat([Buffer.from('WEBP', 'ascii'), chunkHdr, vp8l, pad]);
  const riff = Buffer.alloc(8);
  riff.write('RIFF', 0, 'ascii');
  riff.writeUInt32LE(body.length, 4);
  return Buffer.concat([riff, body]);
}
