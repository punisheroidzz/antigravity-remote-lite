import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type http from 'node:http';
import type { AttachmentRecord } from './types.js';

export const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024; // 5 MB hard streaming cap (RT-03)
export const MAX_TOTAL_STORAGE_BYTES = 50 * 1024 * 1024; // 50 MB LRU quota (RT-03)
export const MAX_IMAGE_DIMENSION = 4096; // anti-decompression bomb cap (RT-03)
export const ATTACHMENT_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const MAX_UPLOADS_PER_WINDOW = 60;
export const MAX_PROMPT_ATTACHMENTS = 8;
export const MAX_ATTACHMENTS_PER_PROMPT = MAX_PROMPT_ATTACHMENTS;
export const UPLOAD_RATE_WINDOW_MS = 10 * 60 * 1000; // 10 minutes
export const ATTACHMENT_ID_REGEX = /^[0-9a-f]{32}$/;

export class AttachmentError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'AttachmentError';
  }
}

export interface DetectedImageInfo {
  mimeType: 'image/jpeg' | 'image/png' | 'image/webp';
  ext: 'jpg' | 'png' | 'webp';
  width: number;
  height: number;
}

/**
 * Inspects magic bytes and parses image header dimensions strictly for JPEG, PNG, and WebP.
 * Rejects SVG, HTML, scripts, executables, and images > 4096x4096 (RT-03).
 */
export function detectAndValidateImage(buf: Buffer): DetectedImageInfo {
  if (buf.length < 16) {
    throw new AttachmentError(415, 'INVALID_IMAGE', 'Uploaded file is too small to be a valid image.');
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A + IHDR
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    if (buf.length < 24 || buf.toString('ascii', 12, 16) !== 'IHDR') {
      throw new AttachmentError(415, 'INVALID_PNG', 'Malformed PNG header.');
    }
    const width = buf.readUInt32BE(16);
    const height = buf.readUInt32BE(20);
    assertDimensions(width, height);
    return { mimeType: 'image/png', ext: 'png', width, height };
  }

  // JPEG: FF D8 FF ... scan SOF0/SOF1/SOF2/SOF3 markers for width/height
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    let offset = 2;
    while (offset + 4 < buf.length) {
      if (buf[offset] !== 0xff) break;
      while (offset < buf.length && buf[offset] === 0xff) offset++;
      if (offset >= buf.length) break;
      const marker = buf[offset++];
      if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue; // standalone marker (TEM, RST0..7, SOI)
      if (offset + 2 > buf.length) break;
      const segLen = buf.readUInt16BE(offset);
      if (segLen < 2 || offset + segLen > buf.length) break;

      const isSof =
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf);
      if (isSof && segLen >= 7) {
        const height = buf.readUInt16BE(offset + 3);
        const width = buf.readUInt16BE(offset + 5);
        assertDimensions(width, height);
        return { mimeType: 'image/jpeg', ext: 'jpg', width, height };
      }
      offset += segLen;
    }
    throw new AttachmentError(415, 'INVALID_JPEG', 'Unable to parse JPEG frame dimensions.');
  }

  // WebP: RIFF .... WEBP (VP8, VP8L, or VP8X)
  if (buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') {
    if (buf.length < 30) {
      throw new AttachmentError(415, 'INVALID_WEBP', 'Malformed WebP header.');
    }
    const chunk = buf.toString('ascii', 12, 16);
    let width = 0;
    let height = 0;
    if (chunk === 'VP8X') {
      width = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
      height = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
    } else if (chunk === 'VP8L') {
      if (buf[20] !== 0x2f) {
        throw new AttachmentError(415, 'INVALID_WEBP', 'Invalid VP8L signature.');
      }
      const bits = buf.readUInt32LE(21);
      width = (bits & 0x3fff) + 1;
      height = ((bits >> 14) & 0x3fff) + 1;
    } else if (chunk === 'VP8 ') {
      if (buf[23] !== 0x9d || buf[24] !== 0x01 || buf[25] !== 0x2a) {
        throw new AttachmentError(415, 'INVALID_WEBP', 'Invalid VP8 keyframe sync code.');
      }
      width = buf.readUInt16LE(26) & 0x3fff;
      height = buf.readUInt16LE(28) & 0x3fff;
    } else {
      throw new AttachmentError(415, 'INVALID_WEBP', 'Unsupported WebP chunk type.');
    }
    assertDimensions(width, height);
    return { mimeType: 'image/webp', ext: 'webp', width, height };
  }

  throw new AttachmentError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Only JPEG, PNG, and WebP images are permitted.');
}

function assertDimensions(width: number, height: number): void {
  if (width <= 0 || height <= 0 || width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION) {
    throw new AttachmentError(
      413,
      'IMAGE_DIMENSIONS_EXCEEDED',
      `Image dimensions (${width}x${height}) exceed maximum allowed ${MAX_IMAGE_DIMENSION}x${MAX_IMAGE_DIMENSION}.`
    );
  }
}

/**
 * Streaming multipart/form-data extractor for field "file" with hard byte cap.
 * Destroys the incoming stream immediately upon overflow before full buffering.
 */
export async function readMultipartFileUpload(
  req: http.IncomingMessage,
  maxBytes = MAX_ATTACHMENT_BYTES
): Promise<Buffer> {
  const ct = String(req.headers['content-type'] || '');
  if (!/^multipart\/form-data\b/i.test(ct.trim())) {
    throw new AttachmentError(400, 'INVALID_MULTIPART', 'Expected multipart/form-data with boundary.');
  }
  const match = ct.match(/;\s*boundary=(?:"([^"]+)"|([^\s;]+))/i);
  if (!match) {
    throw new AttachmentError(400, 'INVALID_MULTIPART', 'Expected multipart/form-data with boundary.');
  }
  const boundary = (match[1] || match[2] || '').trim();
  if (!boundary) {
    throw new AttachmentError(400, 'INVALID_MULTIPART', 'Empty multipart boundary.');
  }
  const maxBodyBytes = maxBytes + 64 * 1024; // allow small multipart framing overhead

  const chunks: Buffer[] = [];
  let total = 0;

  await new Promise<void>((resolve, reject) => {
    let aborted = false;
    req.on('data', (chunk: Buffer) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBodyBytes) {
        aborted = true;
        reject(new AttachmentError(413, 'PAYLOAD_TOO_LARGE', `Attachment exceeds ${maxBytes} byte limit.`));
        // RT-CODE-8: terminate oversize upload stream immediately instead of draining gigabytes
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!aborted) resolve();
    });
    req.on('error', (err) => {
      if (!aborted) reject(err);
    });
  });

  const body = Buffer.concat(chunks);
  const boundaryBuf = Buffer.from(`--${boundary}`, 'latin1');
  const crlfBoundaryBuf = Buffer.from(`\r\n--${boundary}`, 'latin1');
  const lfBoundaryBuf = Buffer.from(`\n--${boundary}`, 'latin1');
  const crlfHeaderSep = Buffer.from('\r\n\r\n', 'latin1');
  const lfHeaderSep = Buffer.from('\n\n', 'latin1');

  let pos = body.indexOf(boundaryBuf);
  while (pos !== -1) {
    let partStart = pos + boundaryBuf.length;
    if (body.subarray(partStart, partStart + 2).toString('ascii') === '--') break;
    if (body[partStart] === 0x0d && body[partStart + 1] === 0x0a) {
      partStart += 2;
    } else if (body[partStart] === 0x0a) {
      partStart += 1;
    }

    // Search strictly for CRLF--boundary (or LF--boundary) per RFC 7578 so binary payload bytes are never mis-sliced
    let nextDelimIdx = body.indexOf(crlfBoundaryBuf, partStart);
    let nextPos = nextDelimIdx !== -1 ? nextDelimIdx + 2 : -1;
    if (nextDelimIdx === -1) {
      nextDelimIdx = body.indexOf(lfBoundaryBuf, partStart);
      nextPos = nextDelimIdx !== -1 ? nextDelimIdx + 1 : -1;
    }
    if (nextDelimIdx === -1) break;

    const part = body.subarray(partStart, nextDelimIdx);
    let sepIdx = part.indexOf(crlfHeaderSep);
    let sepLen = 4;
    if (sepIdx === -1) {
      sepIdx = part.indexOf(lfHeaderSep);
      sepLen = 2;
    }
    if (sepIdx !== -1) {
      const headersText = part.subarray(0, sepIdx).toString('utf8');
      if (/content-disposition:[^\r\n]*\bname=(?:"file"|'file'|file\b)/i.test(headersText)) {
        const fileData = part.subarray(sepIdx + sepLen);
        if (fileData.length > maxBytes) {
          throw new AttachmentError(413, 'PAYLOAD_TOO_LARGE', `Attachment exceeds ${maxBytes} byte limit.`);
        }
        return Buffer.from(fileData);
      }
    }
    pos = nextPos;
  }

  throw new AttachmentError(400, 'MISSING_FILE_FIELD', 'Multipart request must include form field "file".');
}

export class AttachmentStore {
  private readonly dir: string;
  private readonly records = new Map<string, AttachmentRecord>();
  private readonly insertOrder = new Map<string, number>();
  private nextInsertSeq = 1;
  private readonly deviceUploadTimestamps = new Map<string, number[]>();
  private readonly maxTotalBytes: number;

  constructor(baseDataDir: string, options?: { maxTotalBytes?: number }) {
    this.dir = path.join(baseDataDir, 'attachments');
    this.maxTotalBytes = options?.maxTotalBytes ?? MAX_TOTAL_STORAGE_BYTES;
    fs.mkdirSync(this.dir, { recursive: true });
    this.purgeExpiredOnDisk();
    this.enforceDiskQuotaOnStartup();
  }

  saveBuffer(deviceId: string, rawBytes: Buffer): AttachmentRecord {
    this.checkRateLimit(deviceId);
    if (rawBytes.length > MAX_ATTACHMENT_BYTES) {
      throw new AttachmentError(413, 'PAYLOAD_TOO_LARGE', `Attachment exceeds ${MAX_ATTACHMENT_BYTES} bytes.`);
    }

    const info = detectAndValidateImage(rawBytes);
    this.evictIfNeeded(rawBytes.length);

    const attachmentId = crypto.randomBytes(16).toString('hex');
    const filePath = path.join(this.dir, `${attachmentId}.${info.ext}`);
    fs.writeFileSync(filePath, rawBytes);

    const rec: AttachmentRecord = {
      attachmentId,
      filePath,
      mimeType: info.mimeType,
      sizeBytes: rawBytes.length,
      width: info.width,
      height: info.height,
      createdAt: Date.now(),
      deviceId,
    };
    this.records.set(attachmentId, rec);
    this.insertOrder.set(attachmentId, this.nextInsertSeq++);
    return rec;
  }

  get(attachmentId: string, expectedDeviceId?: string): AttachmentRecord | null {
    if (!ATTACHMENT_ID_REGEX.test(attachmentId)) {
      return null;
    }
    const rec = this.records.get(attachmentId);
    if (!rec) return null;
    if (expectedDeviceId && rec.deviceId !== expectedDeviceId) {
      return null;
    }
    if (Date.now() - rec.createdAt > ATTACHMENT_TTL_MS || !fs.existsSync(rec.filePath)) {
      this.delete(attachmentId);
      return null;
    }
    return rec;
  }

  readBase64(
    attachmentId: string,
    expectedDeviceId?: string
  ): { mimeType: AttachmentRecord['mimeType']; data: string; filePath: string } | null {
    const rec = this.get(attachmentId, expectedDeviceId);
    if (!rec) return null;
    try {
      // RT-V5-01: Reject symlinks and tampered non-image files on in-memory fast path
      const st = fs.lstatSync(rec.filePath);
      if (st.isSymbolicLink() || !st.isFile() || st.size <= 0 || st.size > MAX_ATTACHMENT_BYTES) {
        return null;
      }
      const bytes = fs.readFileSync(rec.filePath);
      const info = detectAndValidateImage(bytes);
      return {
        mimeType: info.mimeType,
        data: bytes.toString('base64'),
        filePath: rec.filePath,
      };
    } catch {
      return null;
    }
  }

  /**
   * Reads raw validated image bytes by attachmentId without deviceId mismatch blocking
   * so any paired ARL2 phone on the user's account can view chat photos across reconnects
   * and Bridge restarts within ATTACHMENT_TTL_MS.
   */
  readRaw(
    attachmentId: string
  ): { mimeType: AttachmentRecord['mimeType']; data: Buffer } | null {
    if (!ATTACHMENT_ID_REGEX.test(attachmentId)) {
      return null;
    }

    const rec = this.records.get(attachmentId);
    if (rec) {
      if (Date.now() - rec.createdAt > ATTACHMENT_TTL_MS || !fs.existsSync(rec.filePath)) {
        this.delete(attachmentId);
        return null;
      }
      try {
        // RT-V5-01: Enforce lstatSync symlink rejection + image magic-byte re-validation on in-memory fast path
        const st = fs.lstatSync(rec.filePath);
        if (st.isSymbolicLink() || !st.isFile() || st.size <= 0 || st.size > MAX_ATTACHMENT_BYTES) {
          return null;
        }
        const data = fs.readFileSync(rec.filePath);
        if (data.length === 0 || data.length > MAX_ATTACHMENT_BYTES) return null;
        const info = detectAndValidateImage(data);
        return { mimeType: info.mimeType, data };
      } catch {
        return null;
      }
    }

    // Disk fallback across Bridge restarts: attachmentId is strictly /^[0-9a-f]{32}$/
    for (const ext of ['jpg', 'png', 'webp'] as const) {
      const candidatePath = path.join(this.dir, `${attachmentId}.${ext}`);
      try {
        if (!fs.existsSync(candidatePath)) continue;
        const st = fs.lstatSync(candidatePath);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        if (Date.now() - st.mtimeMs > ATTACHMENT_TTL_MS) {
          try {
            fs.unlinkSync(candidatePath);
          } catch {}
          return null;
        }
        if (st.size <= 0 || st.size > MAX_ATTACHMENT_BYTES) return null;
        const data = fs.readFileSync(candidatePath);
        const info = detectAndValidateImage(data);
        return { mimeType: info.mimeType, data };
      } catch {
        return null;
      }
    }

    return null;
  }

  delete(attachmentId: string): void {
    const rec = this.records.get(attachmentId);
    if (rec) {
      this.records.delete(attachmentId);
      this.insertOrder.delete(attachmentId);
      try {
        if (fs.existsSync(rec.filePath)) fs.unlinkSync(rec.filePath);
      } catch {}
    }
  }

  private checkRateLimit(deviceId: string): void {
    const now = Date.now();
    const list = (this.deviceUploadTimestamps.get(deviceId) ?? []).filter(
      (ts) => now - ts < UPLOAD_RATE_WINDOW_MS
    );
    if (list.length >= MAX_UPLOADS_PER_WINDOW) {
      throw new AttachmentError(429, 'UPLOAD_RATE_LIMIT', 'Too many screenshot uploads; try again shortly.');
    }
    list.push(now);
    this.deviceUploadTimestamps.set(deviceId, list);
  }

  private evictIfNeeded(incomingBytes: number): void {
    this.purgeExpiredOnDisk();
    // Enforce quota across ALL files on disk (including leftovers from previous Bridge runs, RT-CODE-8)
    const diskEntries: Array<{
      filePath: string;
      id: string | null;
      size: number;
      mtimeMs: number;
      order: number;
    }> = [];
    let total = 0;
    try {
      for (const name of fs.readdirSync(this.dir)) {
        const fp = path.join(this.dir, name);
        const st = fs.statSync(fp);
        if (!st.isFile()) continue;
        const baseId = name.split('.')[0];
        const knownId = this.records.has(baseId) ? baseId : null;
        diskEntries.push({
          filePath: fp,
          id: knownId,
          size: st.size,
          mtimeMs: st.mtimeMs,
          order: knownId ? (this.insertOrder.get(knownId) ?? Number.MAX_SAFE_INTEGER) : 0,
        });
        total += st.size;
      }
    } catch {}

    // Tie-break equal NTFS mtimeMs (15.6ms granularity on Windows) deterministically by insertion order
    diskEntries.sort((a, b) => (a.mtimeMs !== b.mtimeMs ? a.mtimeMs - b.mtimeMs : a.order - b.order));
    while (total + incomingBytes > this.maxTotalBytes && diskEntries.length > 0) {
      const oldest = diskEntries.shift()!;
      total -= oldest.size;
      if (oldest.id) {
        this.delete(oldest.id);
      } else {
        try {
          if (fs.existsSync(oldest.filePath)) fs.unlinkSync(oldest.filePath);
        } catch {}
      }
    }
  }

  private enforceDiskQuotaOnStartup(): void {
    this.evictIfNeeded(0);
  }

  private purgeExpiredOnDisk(): void {
    const now = Date.now();
    for (const [id, rec] of this.records) {
      if (now - rec.createdAt > ATTACHMENT_TTL_MS) {
        this.delete(id);
      }
    }
    try {
      for (const name of fs.readdirSync(this.dir)) {
        const fp = path.join(this.dir, name);
        const st = fs.statSync(fp);
        if (st.isFile() && now - st.mtimeMs > ATTACHMENT_TTL_MS) {
          fs.unlinkSync(fp);
        }
      }
    } catch {}
  }
}
