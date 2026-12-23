import { fromBase64Url, toBase64Url } from "./encoding.js";
import { deriveChunkIv } from "./streaming.js";

/**
 * Direct P2P (WebRTC) end-to-end encryption helpers.
 *
 * A fresh 256-bit master key stays strictly in the URL fragment (`/p/<roomId>#key=...`).
 * HKDF-SHA-256 derives independent keys for:
 *  - `joinToken`: bearer token presented to the ephemeral signaling room (only its SHA-256 hash is sent on room init)
 *  - `signalKey`: AES-256-GCM key encrypting SDP offers/answers & ICE candidates so the signaling server never sees peer IPs
 *  - `dataKey`:   AES-256-GCM key double-encrypting DataChannel control frames & 48 KiB file chunks (128-bit PQ Grover security even over classical WebRTC DTLS)
 */
export const P2P_CHUNK_SIZE_BYTES = 49_152; // 48 KiB — leaves room for 5 B header + 16 B GCM tag under 64 KiB SCTP max-message-size
export const P2P_MASTER_KEY_BYTES = 32;
export const P2P_FRAME_TYPE_CONTROL = 0x01;
export const P2P_FRAME_TYPE_CHUNK = 0x02;

const IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
const FRAME_HEADER_BYTES = 5; // 1-byte type + 4-byte uint32 BE index/seq
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

export type P2PRole = "host" | "peer";

export interface P2PEncryptedSignal {
  seq: number;
  iv: string;
  ct: string;
}

function exactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function requireRoomId(roomId: string): void {
  if (!roomId || roomId.length > 128) {
    throw new Error("invalid roomId");
  }
}

function requireNonNegativeUint32(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`${label} must be a uint32`);
  }
}

export function generateP2PMasterKey(): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(P2P_MASTER_KEY_BYTES) as Uint8Array<ArrayBuffer>);
}

export async function deriveP2PJoinToken(
  masterKey: Uint8Array<ArrayBuffer>,
): Promise<{ joinToken: string; joinTokenHash: string }> {
  if (masterKey.byteLength !== P2P_MASTER_KEY_BYTES) {
    throw new Error("invalid P2P master key length");
  }
  const hkdfKey = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(32),
      info: utf8Encoder.encode("sealdrop-p2p-join-v1"),
    },
    hkdfKey,
    256,
  );
  const joinToken = toBase64Url(bits);
  const hashBytes = await crypto.subtle.digest("SHA-256", utf8Encoder.encode(joinToken));
  return {
    joinToken,
    joinTokenHash: toBase64Url(hashBytes),
  };
}

export async function deriveP2PRoomKeys(
  masterKey: Uint8Array<ArrayBuffer>,
  roomId: string,
): Promise<{ signalKey: CryptoKey; dataKey: CryptoKey }> {
  if (masterKey.byteLength !== P2P_MASTER_KEY_BYTES) {
    throw new Error("invalid P2P master key length");
  }
  requireRoomId(roomId);
  const salt = utf8Encoder.encode(`sealdrop-p2p-v1:${roomId}`);
  const hkdfKey = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, ["deriveKey"]);
  const [signalKey, dataKey] = await Promise.all([
    crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: utf8Encoder.encode("sealdrop-p2p-signal-v1") },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    ),
    crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: utf8Encoder.encode("sealdrop-p2p-data-v1") },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    ),
  ]);
  return { signalKey, dataKey };
}

export async function encryptP2PSignal(
  payload: unknown,
  signalKey: CryptoKey,
  roomId: string,
  role: P2PRole,
  seq: number,
): Promise<P2PEncryptedSignal> {
  requireRoomId(roomId);
  requireNonNegativeUint32(seq, "signal seq");
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES) as Uint8Array<ArrayBuffer>);
  const aad = utf8Encoder.encode(`sealdrop-p2p-signal-v1:${roomId}:${role}:${seq}`);
  const pt = utf8Encoder.encode(JSON.stringify(payload));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    signalKey,
    pt,
  );
  return {
    seq,
    iv: toBase64Url(exactArrayBuffer(iv)),
    ct: toBase64Url(ct),
  };
}

export async function decryptP2PSignal<T>(
  envelope: P2PEncryptedSignal,
  signalKey: CryptoKey,
  roomId: string,
  expectedRole: P2PRole,
): Promise<T> {
  requireRoomId(roomId);
  requireNonNegativeUint32(envelope.seq, "signal seq");
  if (
    !BASE64URL_PATTERN.test(envelope.iv) ||
    !BASE64URL_PATTERN.test(envelope.ct)
  ) {
    throw new Error("invalid signal envelope encoding");
  }
  const iv = new Uint8Array(fromBase64Url(envelope.iv)) as Uint8Array<ArrayBuffer>;
  if (iv.byteLength !== IV_BYTES) {
    throw new Error("invalid signal IV length");
  }
  const ct = fromBase64Url(envelope.ct);
  if (ct.byteLength < GCM_TAG_BYTES) {
    throw new Error("invalid signal ciphertext");
  }
  const aad = utf8Encoder.encode(`sealdrop-p2p-signal-v1:${roomId}:${expectedRole}:${envelope.seq}`);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    signalKey,
    ct,
  );
  return JSON.parse(utf8Decoder.decode(pt)) as T;
}

export async function encryptP2PControlFrame(
  payload: unknown,
  dataKey: CryptoKey,
  roomId: string,
  seq: number,
): Promise<Uint8Array<ArrayBuffer>> {
  requireRoomId(roomId);
  requireNonNegativeUint32(seq, "control seq");
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES) as Uint8Array<ArrayBuffer>);
  const aad = utf8Encoder.encode(`sealdrop-p2p-ctrl-v1:${roomId}:${seq}`);
  const pt = utf8Encoder.encode(JSON.stringify(payload));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, dataKey, pt),
  );
  const frame = new Uint8Array(FRAME_HEADER_BYTES + IV_BYTES + ct.byteLength) as Uint8Array<ArrayBuffer>;
  frame[0] = P2P_FRAME_TYPE_CONTROL;
  new DataView(frame.buffer).setUint32(1, seq, false);
  frame.set(iv, FRAME_HEADER_BYTES);
  frame.set(ct, FRAME_HEADER_BYTES + IV_BYTES);
  return frame;
}

export async function decryptP2PControlFrame<T>(
  frame: Uint8Array,
  dataKey: CryptoKey,
  roomId: string,
  expectedSeq?: number,
): Promise<{ seq: number; payload: T }> {
  requireRoomId(roomId);
  if (frame.byteLength < FRAME_HEADER_BYTES + IV_BYTES + GCM_TAG_BYTES) {
    throw new Error("truncated P2P control frame");
  }
  if (frame[0] !== P2P_FRAME_TYPE_CONTROL) {
    throw new Error("unexpected P2P frame type");
  }
  const seq = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(1, false);
  if (expectedSeq !== undefined && seq !== expectedSeq) {
    throw new Error("unexpected P2P control sequence number");
  }
  const iv = new Uint8Array(frame.subarray(FRAME_HEADER_BYTES, FRAME_HEADER_BYTES + IV_BYTES)) as Uint8Array<ArrayBuffer>;
  const ct = exactArrayBuffer(frame.subarray(FRAME_HEADER_BYTES + IV_BYTES));
  const aad = utf8Encoder.encode(`sealdrop-p2p-ctrl-v1:${roomId}:${seq}`);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    dataKey,
    ct,
  );
  return { seq, payload: JSON.parse(utf8Decoder.decode(pt)) as T };
}

export async function encryptP2PChunk(
  plaintext: Uint8Array,
  dataKey: CryptoKey,
  baseIv: Uint8Array<ArrayBuffer>,
  roomId: string,
  chunkIndex: number,
): Promise<Uint8Array<ArrayBuffer>> {
  requireRoomId(roomId);
  requireNonNegativeUint32(chunkIndex, "chunkIndex");
  if (baseIv.byteLength !== IV_BYTES) {
    throw new Error("invalid P2P base IV length");
  }
  const iv = deriveChunkIv(baseIv, chunkIndex);
  const aad = utf8Encoder.encode(`sealdrop-p2p-chunk-v1:${roomId}:${chunkIndex}`);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      dataKey,
      exactArrayBuffer(plaintext),
    ),
  );
  const frame = new Uint8Array(FRAME_HEADER_BYTES + ct.byteLength) as Uint8Array<ArrayBuffer>;
  frame[0] = P2P_FRAME_TYPE_CHUNK;
  new DataView(frame.buffer).setUint32(1, chunkIndex, false);
  frame.set(ct, FRAME_HEADER_BYTES);
  return frame;
}

export async function decryptP2PChunk(
  frame: Uint8Array,
  dataKey: CryptoKey,
  baseIv: Uint8Array<ArrayBuffer>,
  roomId: string,
  expectedChunkIndex: number,
): Promise<Uint8Array<ArrayBuffer>> {
  requireRoomId(roomId);
  requireNonNegativeUint32(expectedChunkIndex, "expectedChunkIndex");
  if (baseIv.byteLength !== IV_BYTES) {
    throw new Error("invalid P2P base IV length");
  }
  if (frame.byteLength < FRAME_HEADER_BYTES + GCM_TAG_BYTES) {
    throw new Error("truncated P2P chunk frame");
  }
  if (frame[0] !== P2P_FRAME_TYPE_CHUNK) {
    throw new Error("unexpected P2P frame type");
  }
  const chunkIndex = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(1, false);
  if (chunkIndex !== expectedChunkIndex) {
    throw new Error("unexpected P2P chunk index");
  }
  const iv = deriveChunkIv(baseIv, chunkIndex);
  const aad = utf8Encoder.encode(`sealdrop-p2p-chunk-v1:${roomId}:${chunkIndex}`);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    dataKey,
    exactArrayBuffer(frame.subarray(FRAME_HEADER_BYTES)),
  );
  return new Uint8Array(pt) as Uint8Array<ArrayBuffer>;
}

export function buildP2PLink(
  roomId: string,
  masterKey: Uint8Array<ArrayBuffer>,
  explicitOrigin?: string,
): string {
  requireRoomId(roomId);
  if (masterKey.byteLength !== P2P_MASTER_KEY_BYTES) {
    throw new Error("invalid P2P master key length");
  }
  const origin = explicitOrigin ?? (typeof window !== "undefined" ? window.location.origin : "");
  return `${origin}/p/${roomId}#key=${toBase64Url(exactArrayBuffer(masterKey))}`;
}

export function parseP2PFragment(hash: string): Uint8Array<ArrayBuffer> | null {
  const match = /[#&]key=([^&]+)/.exec(hash);
  const value = match?.[1];
  if (!value || value.length !== 43 || !BASE64URL_PATTERN.test(value)) {
    return null;
  }
  try {
    const bytes = new Uint8Array(fromBase64Url(value)) as Uint8Array<ArrayBuffer>;
    return bytes.byteLength === P2P_MASTER_KEY_BYTES ? bytes : null;
  } catch {
    return null;
  }
}
