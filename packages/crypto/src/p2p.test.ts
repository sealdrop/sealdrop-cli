import { describe, expect, it } from "vitest";
import {
  P2P_CHUNK_SIZE_BYTES,
  buildP2PLink,
  decryptP2PChunk,
  decryptP2PControlFrame,
  decryptP2PSignal,
  deriveP2PJoinToken,
  deriveP2PRoomKeys,
  encryptP2PChunk,
  encryptP2PControlFrame,
  encryptP2PSignal,
  generateP2PMasterKey,
  parseP2PFragment,
} from "./p2p.js";
import { generateIV } from "./symmetric.js";

describe("P2P crypto", () => {
  const roomA = "a".repeat(32);
  const roomB = "b".repeat(32);

  it("derives deterministic join token + SHA-256 hash and builds/parses #key= links", async () => {
    const masterKey = generateP2PMasterKey();
    expect(masterKey.byteLength).toBe(32);
    expect(P2P_CHUNK_SIZE_BYTES).toBe(49_152);

    const j1 = await deriveP2PJoinToken(masterKey);
    const j2 = await deriveP2PJoinToken(masterKey);
    expect(j1).toEqual(j2);
    expect(j1.joinTokenHash).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const link = buildP2PLink(roomA, masterKey, "https://sealdrop.io");
    expect(link.startsWith(`https://sealdrop.io/p/${roomA}#key=`)).toBe(true);
    const parsed = parseP2PFragment(new URL(link).hash);
    expect(parsed).not.toBeNull();
    expect(Array.from(parsed!)).toEqual(Array.from(masterKey));

    expect(parseP2PFragment("#key=short")).toBeNull();
    expect(parseP2PFragment("#other=1")).toBeNull();
  });

  it("encrypts signaling envelopes with roomId and role AAD binding", async () => {
    const masterKey = generateP2PMasterKey();
    const { signalKey } = await deriveP2PRoomKeys(masterKey, roomA);
    const otherRoom = await deriveP2PRoomKeys(masterKey, roomB);

    const env = await encryptP2PSignal({ type: "offer", sdp: "v=0..." }, signalKey, roomA, "host", 1);
    const decoded = await decryptP2PSignal<{ type: string; sdp: string }>(env, signalKey, roomA, "host");
    expect(decoded).toEqual({ type: "offer", sdp: "v=0..." });

    // Role confusion must fail
    await expect(decryptP2PSignal(env, signalKey, roomA, "peer")).rejects.toThrow();
    // Cross-room replay must fail
    await expect(decryptP2PSignal(env, otherRoom.signalKey, roomB, "host")).rejects.toThrow();
    await expect(decryptP2PSignal(env, signalKey, roomB, "host")).rejects.toThrow();
    // Seq tampering must fail
    await expect(decryptP2PSignal({ ...env, seq: 2 }, signalKey, roomA, "host")).rejects.toThrow();
  });

  it("encrypts control frames and binds sequence number and roomId", async () => {
    const masterKey = generateP2PMasterKey();
    const { dataKey } = await deriveP2PRoomKeys(masterKey, roomA);
    const otherRoom = await deriveP2PRoomKeys(masterKey, roomB);

    const frame = await encryptP2PControlFrame({ type: "manifest", filename: "secret.zip" }, dataKey, roomA, 0);
    const decoded = await decryptP2PControlFrame<{ type: string; filename: string }>(frame, dataKey, roomA, 0);
    expect(decoded).toEqual({ seq: 0, payload: { type: "manifest", filename: "secret.zip" } });

    await expect(decryptP2PControlFrame(frame, dataKey, roomA, 1)).rejects.toThrow();
    await expect(decryptP2PControlFrame(frame, otherRoom.dataKey, roomB, 0)).rejects.toThrow();

    const tampered = frame.slice();
    tampered[tampered.byteLength - 1] = (tampered[tampered.byteLength - 1]! ^ 0xff);
    await expect(decryptP2PControlFrame(tampered, dataKey, roomA, 0)).rejects.toThrow();
  });

  it("encrypts DataChannel chunks with deriveChunkIv and rejects reordering or room mismatch", async () => {
    const masterKey = generateP2PMasterKey();
    const { dataKey } = await deriveP2PRoomKeys(masterKey, roomA);
    const otherRoom = await deriveP2PRoomKeys(masterKey, roomB);
    const baseIv = generateIV();
    const payload = crypto.getRandomValues(new Uint8Array(1024));

    const chunk0 = await encryptP2PChunk(payload, dataKey, baseIv, roomA, 0);
    const chunk1 = await encryptP2PChunk(payload, dataKey, baseIv, roomA, 1);
    expect(Array.from(chunk0)).not.toEqual(Array.from(chunk1));

    const dec0 = await decryptP2PChunk(chunk0, dataKey, baseIv, roomA, 0);
    const dec1 = await decryptP2PChunk(chunk1, dataKey, baseIv, roomA, 1);
    expect(Array.from(dec0)).toEqual(Array.from(payload));
    expect(Array.from(dec1)).toEqual(Array.from(payload));

    await expect(decryptP2PChunk(chunk0, dataKey, baseIv, roomA, 1)).rejects.toThrow();
    await expect(decryptP2PChunk(chunk0, otherRoom.dataKey, baseIv, roomB, 0)).rejects.toThrow();
    await expect(decryptP2PChunk(chunk0, dataKey, baseIv, roomB, 0)).rejects.toThrow();
  });

  it("supports epoch control sequences (0, 1, 4, 5, 6, 7) and fresh baseIv chunk re-encryption on resume", async () => {
    const masterKey = generateP2PMasterKey();
    const { dataKey } = await deriveP2PRoomKeys(masterKey, roomA);

    const epoch0Manifest = await encryptP2PControlFrame({ type: "manifest", epoch: 0 }, dataKey, roomA, 0);
    const epoch0Accept = await encryptP2PControlFrame({ type: "accept" }, dataKey, roomA, 1);
    const epoch1Manifest = await encryptP2PControlFrame({ type: "manifest", epoch: 1 }, dataKey, roomA, 4);
    const epoch1Accept = await encryptP2PControlFrame({ type: "accept", resumeFromChunk: 2 }, dataKey, roomA, 5);
    const epoch1Eof = await encryptP2PControlFrame({ type: "eof", sha256: "abc" }, dataKey, roomA, 6);
    const epoch1Ack = await encryptP2PControlFrame({ type: "ack", ok: true }, dataKey, roomA, 7);

    expect((await decryptP2PControlFrame<{ type: string; epoch: number }>(epoch0Manifest, dataKey, roomA, 0)).seq).toBe(0);
    expect((await decryptP2PControlFrame<{ type: string }>(epoch0Accept, dataKey, roomA, 1)).seq).toBe(1);
    expect((await decryptP2PControlFrame<{ type: string; epoch: number }>(epoch1Manifest, dataKey, roomA, 4)).seq).toBe(4);
    expect((await decryptP2PControlFrame<{ type: string; resumeFromChunk: number }>(epoch1Accept, dataKey, roomA, 5)).payload.resumeFromChunk).toBe(2);
    expect((await decryptP2PControlFrame<{ type: string; sha256: string }>(epoch1Eof, dataKey, roomA, 6)).seq).toBe(6);
    expect((await decryptP2PControlFrame<{ type: string; ok: boolean }>(epoch1Ack, dataKey, roomA, 7)).payload.ok).toBe(true);

    // Re-encrypting the same chunk index with a fresh epoch baseIv produces distinct ciphertext that verifies cleanly
    const baseIv0 = generateIV();
    const baseIv1 = generateIV();
    const payload = crypto.getRandomValues(new Uint8Array(2048));
    const enc0 = await encryptP2PChunk(payload, dataKey, baseIv0, roomA, 2);
    const enc1 = await encryptP2PChunk(payload, dataKey, baseIv1, roomA, 2);
    expect(Array.from(enc0)).not.toEqual(Array.from(enc1));
    expect(Array.from(await decryptP2PChunk(enc1, dataKey, baseIv1, roomA, 2))).toEqual(Array.from(payload));
    await expect(decryptP2PChunk(enc1, dataKey, baseIv0, roomA, 2)).rejects.toThrow();
  });
});
