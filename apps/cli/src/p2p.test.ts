import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { RTCPeerConnection } from "werift";
import {
  P2P_CHUNK_SIZE_BYTES,
  P2P_FRAME_TYPE_CHUNK,
  P2P_FRAME_TYPE_CONTROL,
  createChainedHasher,
  decryptP2PChunk,
  decryptP2PControlFrame,
  decryptP2PSignal,
  deriveP2PJoinToken,
  deriveP2PRoomKeys,
  encryptP2PChunk,
  encryptP2PControlFrame,
  encryptP2PSignal,
  fromBase64Url,
  generateIV,
  toBase64Url,
  type P2PEncryptedSignal,
} from "@sealdrop/crypto";
import { ApiClient } from "./api.js";
import { sendCommand } from "./send.js";
import {
  downloadP2PFile,
  flattenIceServers,
  isP2PUrl,
  parseP2PLink,
  sanitizeP2PFilename,
  sendP2PFile,
  type MinimalWebSocket,
  type P2PFileManifest,
  type WebSocketFactory,
} from "./p2p.js";

function sha256Base64Url(value: string): string {
  return createHash("sha256").update(value).digest("base64url");
}

/**
 * In-memory mock implementing the exact P2PSignalingRoom protocol so we can
 * verify real `werift` WebRTC DataChannel interoperability without network access.
 */
function createMockSignalingHub() {
  const rooms = new Map<string, {
    hostTokenHash: string;
    joinTokenHash: string;
    peerReconnectTokenHash?: string;
    host?: MockSocket;
    peer?: MockSocket;
  }>();
  const observedSignals: Array<Record<string, unknown>> = [];

  class MockSocket implements MinimalWebSocket {
    readyState = 1;
    role?: "host" | "peer" | undefined;
    private readonly roomId: string;
    private readonly listeners = new Map<string, Array<(event: { data: unknown; code?: number; reason?: string }) => void>>();

    constructor(url: string) {
      const match = /\/api\/p2p\/rooms\/([a-f0-9]{32})\/ws$/.exec(new URL(url).pathname);
      if (!match?.[1]) throw new Error(`bad ws url: ${url}`);
      this.roomId = match[1];
      queueMicrotask(() => this.emit("open", { data: null }));
    }

    addEventListener(type: string, listener: (event: { data: unknown; code?: number; reason?: string }) => void): void {
      const list = this.listeners.get(type) ?? [];
      list.push(listener);
      this.listeners.set(type, list);
    }

    private emit(type: string, event: { data: unknown; code?: number; reason?: string }): void {
      for (const fn of this.listeners.get(type) ?? []) fn(event);
    }

    private deliver(payload: Record<string, unknown>): void {
      if (this.readyState !== 1) return;
      queueMicrotask(() => this.emit("message", { data: JSON.stringify(payload) }));
    }

    send(data: string): void {
      const room = rooms.get(this.roomId);
      if (!room) { this.close(4004, "missing"); return; }
      const msg = JSON.parse(data) as Record<string, unknown>;
      if (msg.type === "auth") {
        const role = msg.role as "host" | "peer";
        const hash = sha256Base64Url(String(msg.token));
        const expected = role === "host" ? room.hostTokenHash : room.joinTokenHash;
        if (hash !== expected) { this.close(4003, "unauthorized"); return; }
        const reconnectHash = typeof msg.reconnect_token === "string" ? sha256Base64Url(msg.reconnect_token) : null;
        if (role === "host") {
          if (room.host && room.host !== this) room.host.close(4002, "replaced");
        } else if (room.peerReconnectTokenHash) {
          if (!reconnectHash || reconnectHash !== room.peerReconnectTokenHash) {
            this.close(4009, "room_full");
            return;
          }
          if (room.peer && room.peer !== this) room.peer.close(4002, "replaced");
        } else {
          if (room.peer && room.peer !== this) {
            this.close(4009, "room_full");
            return;
          }
          if (reconnectHash) room.peerReconnectTokenHash = reconnectHash;
        }
        this.role = role;
        room[role] = this;
        this.deliver({ type: "authed", role, ice_servers: [] });
        const otherRole = role === "host" ? "peer" : "host";
        if (room[otherRole]) {
          room.host?.deliver({ type: "peer_ready" });
          room.peer?.deliver({ type: "host_ready" });
        }
        return;
      }
      if (msg.type === "ping") {
        this.deliver({ type: "pong" });
        return;
      }
      if (msg.type === "signal" && this.role) {
        observedSignals.push(msg);
        const otherRole = this.role === "host" ? "peer" : "host";
        room[otherRole]?.deliver({
          type: "signal",
          from: this.role,
          seq: msg.seq,
          iv: msg.iv,
          ct: msg.ct,
        });
      }
    }

    close(code = 1000, reason = ""): void {
      if (this.readyState === 3) return;
      this.readyState = 3;
      const room = rooms.get(this.roomId);
      const role = this.role;
      this.role = undefined;
      if (room && role && room[role] === this) {
        delete room[role];
        const other = room[role === "host" ? "peer" : "host"];
        if (code === 1000 && reason !== "done" && reason !== "connected") {
          other?.deliver({ type: "peer_left" });
        } else if (code !== 1000 && code !== 4002) {
          other?.deliver({ type: "peer_disconnected" });
        }
      }
      this.emit("close", { data: null, code, reason });
    }
  }

  return {
    observedSignals,
    createApi(): ApiClient {
      return {
        origin: "https://sealdrop.io",
        createP2PRoom: async (body: { join_token_hash: string }) => {
          const room_id = randomBytes(16).toString("hex");
          const host_token = randomBytes(32).toString("base64url");
          rooms.set(room_id, {
            hostTokenHash: sha256Base64Url(host_token),
            joinTokenHash: body.join_token_hash,
          });
          return {
            room_id,
            host_token,
            expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
            ice_servers: [],
          };
        },
      } as unknown as ApiClient;
    },
    wsFactory: ((url: string) => new MockSocket(url)) as WebSocketFactory,
  };
}

describe("CLI Direct P2P (werift)", () => {
  it("parses P2P links, flattens ICE servers, and sanitizes traversal filenames", () => {
    const roomId = "a".repeat(32);
    const key = randomBytes(32).toString("base64url");
    expect(isP2PUrl(`https://sealdrop.io/p/${roomId}#key=${key}`)).toBe(true);
    expect(isP2PUrl(`https://sealdrop.io/s/${roomId}#key=${key}`)).toBe(false);
    expect(parseP2PLink(`https://sealdrop.io/p/${roomId}#key=${key}`).roomId).toBe(roomId);
    expect(() => parseP2PLink(`https://sealdrop.io/p/${roomId}`)).toThrow(/#key=/);

    expect(flattenIceServers([
      { urls: ["stun:stun.cloudflare.com:3478", "turn:turn.cloudflare.com:3478"], username: "u", credential: "c" },
    ])).toEqual([
      { urls: "stun:stun.cloudflare.com:3478", username: "u", credential: "c" },
      { urls: "turn:turn.cloudflare.com:3478", username: "u", credential: "c" },
    ]);

    expect(sanitizeP2PFilename("../../etc/passwd")).toBe("passwd");
    expect(sanitizeP2PFilename("dir\\nested\\evil.bin")).toBe("evil.bin");
    expect(() => sanitizeP2PFilename("..")).toThrow(/invalid filename/);
  });

  it("rejects incompatible relay flags when --p2p is passed to sendCommand", async () => {
    await expect(sendCommand("file.bin", {
      positionals: ["file.bin"],
      options: { p2p: true, passphrase: true },
    })).rejects.toThrow(/--p2p cannot be combined/);

    await expect(sendCommand("file.bin", {
      positionals: ["file.bin"],
      options: { p2p: true, expires: "7d" },
    })).rejects.toThrow(/--p2p cannot be combined/);
  });

  it("refuses receiver connection without --yes / consent BEFORE creating any WebSocket", async () => {
    const roomId = "b".repeat(32);
    const key = randomBytes(32).toString("base64url");
    const wsSpy = vi.fn();
    await expect(downloadP2PFile({
      shareUrl: `https://sealdrop.io/p/${roomId}#key=${key}`,
      json: true,
      yes: false,
      wsFactory: wsSpy as unknown as WebSocketFactory,
    })).rejects.toThrow(/--yes/);
    expect(wsSpy).not.toHaveBeenCalled();
  });

  it("transfers a multi-chunk file end-to-end over real werift DataChannels with encrypted signaling", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-cli-p2p-"));
    try {
      const srcPath = join(dir, "sample.bin");
      const outDir = join(dir, "received");
      const payload = randomBytes(150 * 1024); // 4 chunks (48 KiB * 3 + 6 KiB)
      await writeFile(srcPath, payload);
      const { mkdir } = await import("node:fs/promises");
      await mkdir(outDir);

      const hub = createMockSignalingHub();
      let shareUrlResolve!: (url: string) => void;
      const shareUrlPromise = new Promise<string>((res) => { shareUrlResolve = res; });

      const sendPromise = sendP2PFile({
        api: hub.createApi(),
        filePath: srcPath,
        note: "hello p2p",
        json: true,
        wsFactory: hub.wsFactory,
        iceServersOverride: [],
        waitTimeoutMs: 15_000,
        onLinkReady: (url) => shareUrlResolve(url),
      });

      const shareUrl = await shareUrlPromise;
      const dlPromise = downloadP2PFile({
        shareUrl,
        outputDir: outDir,
        yes: true,
        json: true,
        wsFactory: hub.wsFactory,
        iceServersOverride: [],
        waitTimeoutMs: 15_000,
      });

      const [sendResult, dlResult] = await Promise.all([sendPromise, dlPromise]);
      expect(sendResult.integrity).toBe("verified");
      expect(dlResult.integrity).toBe("verified");
      expect(dlResult.note).toBe("hello p2p");
      expect(dlResult.path).toBe(join(outDir, "sample.bin"));
      const receivedBytes = await readFile(dlResult.path);
      expect(receivedBytes.equals(payload)).toBe(true);

      // Verify signaling relay never saw plaintext SDP or IP metadata
      expect(hub.observedSignals.length).toBeGreaterThanOrEqual(2);
      for (const sig of hub.observedSignals) {
        const serialized = JSON.stringify(sig);
        expect(serialized).not.toContain("v=0");
        expect(serialized).not.toContain("candidate:");
        expect(serialized).toContain("\"iv\"");
        expect(serialized).toContain("\"ct\"");
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 20_000);

  it("forwards X-SealDrop-Plus-Token when creating a P2P room with ApiClient", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({
        room_id: "c".repeat(32),
        host_token: "h".repeat(43),
        expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
        ice_servers: [],
      }), { status: 201, headers: { "Content-Type": "application/json" } }),
    );
    try {
      const api = new ApiClient("https://example.test", "sdp_v1.payload.sig");
      await api.createP2PRoom({ join_token_hash: sha256Base64Url("join") });
      expect(fetchSpy).toHaveBeenCalledWith(
        "https://example.test/api/p2p/rooms",
        expect.objectContaining({
          method: "POST",
          headers: expect.objectContaining({
            "Content-Type": "application/json",
            "X-SealDrop-Plus-Token": "sdp_v1.payload.sig",
          }),
        }),
      );
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("resumes sendP2PFile over real werift after peer drops PC #1 and requests pc_reset_request", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-cli-p2p-resume-send-"));
    try {
      const srcPath = join(dir, "resume.bin");
      const payload = randomBytes(4 * P2P_CHUNK_SIZE_BYTES + 1234); // 5 chunks
      await writeFile(srcPath, payload);

      const hub = createMockSignalingHub();
      let shareUrlResolve!: (url: string) => void;
      const shareUrlPromise = new Promise<string>((res) => { shareUrlResolve = res; });

      const sendPromise = sendP2PFile({
        api: hub.createApi(),
        filePath: srcPath,
        json: true,
        wsFactory: hub.wsFactory,
        iceServersOverride: [],
        waitTimeoutMs: 20_000,
        onLinkReady: (url) => shareUrlResolve(url),
      });

      const shareUrl = await shareUrlPromise;
      const { roomId, masterKey } = parseP2PLink(shareUrl);
      const { joinToken } = await deriveP2PJoinToken(masterKey);
      const { signalKey, dataKey } = await deriveP2PRoomKeys(masterKey, roomId);
      const ws = hub.wsFactory(`wss://sealdrop.io/api/p2p/rooms/${roomId}/ws`);

      let outSeq = 0;
      let lastHostSeq = -1;
      let currentGen = 0;
      let pc: RTCPeerConnection | null = null;
      let remoteDescSet = false;
      const pendingIce: Array<{ candidate?: string; sdpMid?: string | null; sdpMLineIndex?: number | null }> = [];
      let baseIv: Uint8Array<ArrayBuffer> | null = null;
      let manifest: P2PFileManifest | null = null;
      let expectedChunk = 0;
      let didDrop = false;
      const receivedChunks: Uint8Array[] = [];
      const hasher = createChainedHasher();
      let recvChain = Promise.resolve();
      let signalChain = Promise.resolve();
      const observedControlSeqs: number[] = [];
      const baseIvs: string[] = [];

      let outSignalChain: Promise<void> = Promise.resolve();
      const sendSig = (sigPayload: Record<string, unknown>): Promise<void> => {
        const task = outSignalChain.then(async () => {
          const env = await encryptP2PSignal(sigPayload, signalKey, roomId, "peer", outSeq++);
          ws.send(JSON.stringify({ type: "signal", ...env }));
        });
        outSignalChain = task.catch(() => {});
        return task;
      };

      const attachPc = (gen: number) => {
        const peerConn = new RTCPeerConnection({ iceServers: [] });
        pc = peerConn;
        remoteDescSet = false;
        pendingIce.length = 0;
        peerConn.onIceCandidate.subscribe((cand) => {
          if (cand && gen === currentGen) {
            void sendSig({
              kind: "ice",
              candidate: { candidate: cand.candidate, sdpMid: cand.sdpMid ?? null, sdpMLineIndex: cand.sdpMLineIndex ?? null },
              ...(gen > 0 ? { generation: gen } : {}),
            });
          }
        });
        peerConn.onDataChannel.subscribe((ch) => {
          ch.onMessage.subscribe((raw) => {
            if (gen !== currentGen) return;
            const bytes = raw instanceof ArrayBuffer ? new Uint8Array(raw) : new Uint8Array(raw as Buffer);
            recvChain = recvChain.then(async () => {
              if (gen !== currentGen) return;
              if (bytes[0] === P2P_FRAME_TYPE_CONTROL) {
                const decoded = await decryptP2PControlFrame<Record<string, unknown>>(bytes, dataKey, roomId);
                observedControlSeqs.push(decoded.seq);
                if (decoded.payload.type === "manifest") {
                  manifest = decoded.payload.manifest as P2PFileManifest;
                  baseIvs.push(manifest.baseIv);
                  baseIv = new Uint8Array(fromBase64Url(manifest.baseIv)) as Uint8Array<ArrayBuffer>;
                  const acceptPayload = expectedChunk > 0 ? { type: "accept", resumeFromChunk: expectedChunk } : { type: "accept" };
                  const acceptFrame = await encryptP2PControlFrame(acceptPayload, dataKey, roomId, gen * 4 + 1);
                  ch.send(Buffer.from(acceptFrame));
                } else if (decoded.payload.type === "eof") {
                  const ok = toBase64Url(hasher.digest()!) === decoded.payload.sha256;
                  const ackFrame = await encryptP2PControlFrame({ type: "ack", ok }, dataKey, roomId, gen * 4 + 3);
                  ch.send(Buffer.from(ackFrame));
                }
              } else if (bytes[0] === P2P_FRAME_TYPE_CHUNK && baseIv && manifest) {
                if (expectedChunk === 2 && !didDrop) {
                  didDrop = true;
                  const oldPc = pc;
                  pc = null;
                  void oldPc?.close();
                  await sendSig({ kind: "pc_reset_request", generation: gen });
                  return;
                }
                const pt = await decryptP2PChunk(bytes, dataKey, baseIv, roomId, expectedChunk);
                expectedChunk += 1;
                receivedChunks.push(pt);
                await hasher.update(pt);
              }
            });
          });
        });
        return peerConn;
      };

      ws.addEventListener("open", () => {
        ws.send(JSON.stringify({ type: "auth", role: "peer", token: joinToken, reconnect_token: "r".repeat(32) }));
      });
      ws.addEventListener("message", (event) => {
        const msg = JSON.parse(String(event?.data)) as Record<string, unknown>;
        if (msg.type === "authed" && !pc) {
          attachPc(0);
          return;
        }
        if (msg.type === "signal" && msg.from === "host") {
          const env: P2PEncryptedSignal = { seq: msg.seq as number, iv: msg.iv as string, ct: msg.ct as string };
          signalChain = signalChain.then(async () => {
            if (env.seq <= lastHostSeq) return;
            const p = await decryptP2PSignal<Record<string, unknown>>(env, signalKey, roomId, "host");
            lastHostSeq = env.seq;
            if (p.kind === "pc_reset") {
              currentGen = p.generation as number;
              const oldPc = pc;
              pc = null;
              void oldPc?.close();
              attachPc(currentGen);
              return;
            }
            const peerConn = pc;
            if (!peerConn) return;
            if (p.kind === "sdp") {
              await peerConn.setRemoteDescription(p.description as { type: "offer"; sdp: string });
              remoteDescSet = true;
              for (const cand of pendingIce.splice(0)) {
                await peerConn.addIceCandidate(cand).catch(() => {});
              }
              const ans = await peerConn.createAnswer();
              await peerConn.setLocalDescription(ans);
              await sendSig({
                kind: "sdp",
                description: { type: peerConn.localDescription!.type, sdp: peerConn.localDescription!.sdp },
                ...(currentGen > 0 ? { generation: currentGen } : {}),
              });
            } else if (p.kind === "ice") {
              if (remoteDescSet) await peerConn.addIceCandidate(p.candidate as { candidate?: string }).catch(() => {});
              else pendingIce.push(p.candidate as { candidate?: string });
            }
          });
        }
      });

      const sendResult = await sendPromise;
      ws.close(1000, "done");
      void (pc as RTCPeerConnection | null)?.close();

      expect(sendResult.integrity).toBe("verified");
      expect(didDrop).toBe(true);
      expect(currentGen).toBe(1);
      expect(baseIvs.length).toBe(2);
      expect(baseIvs[1]).not.toBe(baseIvs[0]);
      expect(observedControlSeqs).toEqual([0, 4, 6]);
      expect(Buffer.concat(receivedChunks).equals(payload)).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 25_000);

  it("resumes downloadP2PFile into its open .part file over real werift after sender closes PC #1 and sends pc_reset", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-cli-p2p-resume-dl-"));
    try {
      const outDir = join(dir, "received");
      await mkdir(outDir);
      const payload = randomBytes(3 * P2P_CHUNK_SIZE_BYTES + 2048); // 4 chunks
      const chunkCount = Math.ceil(payload.byteLength / P2P_CHUNK_SIZE_BYTES);

      const hub = createMockSignalingHub();
      const api = hub.createApi();
      const masterKey = randomBytes(32) as Uint8Array<ArrayBuffer>;
      const { joinTokenHash } = await deriveP2PJoinToken(masterKey);
      const room = await api.createP2PRoom({ join_token_hash: joinTokenHash });
      const { signalKey, dataKey } = await deriveP2PRoomKeys(masterKey, room.room_id);
      const shareUrl = `https://sealdrop.io/p/${room.room_id}#key=${toBase64Url(masterKey.buffer.slice(masterKey.byteOffset, masterKey.byteOffset + masterKey.byteLength) as ArrayBuffer)}`;

      const ws = hub.wsFactory(`wss://sealdrop.io/api/p2p/rooms/${room.room_id}/ws`);
      let outSeq = 0;
      let lastPeerSeq = -1;
      let generation = 0;
      let pc: RTCPeerConnection | null = null;
      let remoteDescSet = false;
      const pendingIce: Array<{ candidate?: string; sdpMid?: string | null; sdpMLineIndex?: number | null }> = [];
      let signalChain = Promise.resolve();
      const hasher = createChainedHasher();
      let nextChunkToHash = 0;
      const resumeFromValues: Array<number | undefined> = [];
      const baseIvs: string[] = [];

      let outSignalChain: Promise<void> = Promise.resolve();
      const sendSig = (sigPayload: Record<string, unknown>): Promise<void> => {
        const task = outSignalChain.then(async () => {
          const env = await encryptP2PSignal(sigPayload, signalKey, room.room_id, "host", outSeq++);
          ws.send(JSON.stringify({ type: "signal", ...env }));
        });
        outSignalChain = task.catch(() => {});
        return task;
      };

      const startSenderPc = async (gen: number) => {
        generation = gen;
        remoteDescSet = false;
        pendingIce.length = 0;
        const peerConn = new RTCPeerConnection({ iceServers: [] });
        pc = peerConn;
        const dc = peerConn.createDataChannel("sealdrop-p2p", { ordered: true });
        const epochIv = generateIV();
        const epochIvB64 = toBase64Url(epochIv.buffer.slice(epochIv.byteOffset, epochIv.byteOffset + epochIv.byteLength) as ArrayBuffer);
        baseIvs.push(epochIvB64);

        peerConn.onIceCandidate.subscribe((cand) => {
          if (cand && gen === generation) {
            void sendSig({
              kind: "ice",
              candidate: { candidate: cand.candidate, sdpMid: cand.sdpMid ?? null, sdpMLineIndex: cand.sdpMLineIndex ?? null },
              ...(gen > 0 ? { generation: gen } : {}),
            });
          }
        });

        dc.stateChanged.subscribe((state) => {
          if (state === "open" && gen === generation) {
            void (async () => {
              const manifest: P2PFileManifest = {
                filename: "dl-resume.bin",
                mimeType: "application/octet-stream",
                sizeBytes: payload.byteLength,
                chunkSizeBytes: P2P_CHUNK_SIZE_BYTES,
                chunkCount,
                baseIv: epochIvB64,
              };
              const mFrame = await encryptP2PControlFrame({ type: "manifest", manifest }, dataKey, room.room_id, gen * 4);
              dc.send(Buffer.from(mFrame));
            })();
          }
        });

        dc.onMessage.subscribe((raw) => {
          if (gen !== generation) return;
          void (async () => {
            const bytes = raw instanceof ArrayBuffer ? new Uint8Array(raw) : new Uint8Array(raw as Buffer);
            if (bytes[0] !== P2P_FRAME_TYPE_CONTROL) return;
            const decoded = await decryptP2PControlFrame<{ type: string; resumeFromChunk?: number; ok?: boolean }>(bytes, dataKey, room.room_id);
            if (decoded.payload.type === "accept") {
              resumeFromValues.push(decoded.payload.resumeFromChunk);
              const startChunk = decoded.payload.resumeFromChunk ?? 0;
              const endChunk = gen === 0 ? 2 : chunkCount;
              for (let i = startChunk; i < endChunk; i++) {
                const s = i * P2P_CHUNK_SIZE_BYTES;
                const slice = payload.subarray(s, Math.min(s + P2P_CHUNK_SIZE_BYTES, payload.byteLength));
                if (i === nextChunkToHash) {
                  await hasher.update(slice);
                  nextChunkToHash = i + 1;
                }
                const cFrame = await encryptP2PChunk(slice, dataKey, epochIv, room.room_id, i);
                dc.send(Buffer.from(cFrame));
              }
              if (gen === 0) {
                setTimeout(() => {
                  const oldPc = pc;
                  pc = null;
                  dc.close();
                  void oldPc?.close();
                  void sendSig({ kind: "pc_reset", generation: 1 }).then(() => startSenderPc(1));
                }, 150);
              } else {
                const eofFrame = await encryptP2PControlFrame(
                  { type: "eof", sha256: toBase64Url(hasher.digest()!) },
                  dataKey,
                  room.room_id,
                  gen * 4 + 2,
                );
                dc.send(Buffer.from(eofFrame));
              }
            }
          })();
        });

        const offer = await peerConn.createOffer();
        await peerConn.setLocalDescription(offer);
        await sendSig({
          kind: "sdp",
          description: { type: peerConn.localDescription!.type, sdp: peerConn.localDescription!.sdp },
          ...(gen > 0 ? { generation: gen } : {}),
        });
      };

      ws.addEventListener("open", () => {
        ws.send(JSON.stringify({ type: "auth", role: "host", token: room.host_token }));
      });
      ws.addEventListener("message", (event) => {
        const msg = JSON.parse(String(event?.data)) as Record<string, unknown>;
        if (msg.type === "peer_ready" && !pc && generation === 0) {
          void startSenderPc(0);
          return;
        }
        if (msg.type === "signal" && msg.from === "peer") {
          const env: P2PEncryptedSignal = { seq: msg.seq as number, iv: msg.iv as string, ct: msg.ct as string };
          signalChain = signalChain.then(async () => {
            if (env.seq <= lastPeerSeq) return;
            const p = await decryptP2PSignal<Record<string, unknown>>(env, signalKey, room.room_id, "peer");
            lastPeerSeq = env.seq;
            if (p.kind === "pc_reset_request") return;
            const peerConn = pc;
            if (!peerConn) return;
            if (p.kind === "sdp") {
              await peerConn.setRemoteDescription(p.description as { type: "answer"; sdp: string });
              remoteDescSet = true;
              for (const cand of pendingIce.splice(0)) {
                await peerConn.addIceCandidate(cand).catch(() => {});
              }
            } else if (p.kind === "ice") {
              if (remoteDescSet) await peerConn.addIceCandidate(p.candidate as { candidate?: string }).catch(() => {});
              else pendingIce.push(p.candidate as { candidate?: string });
            }
          });
        }
      });

      const dlResult = await downloadP2PFile({
        shareUrl,
        outputDir: outDir,
        yes: true,
        json: true,
        wsFactory: hub.wsFactory,
        iceServersOverride: [],
        waitTimeoutMs: 20_000,
      });

      ws.close(1000, "done");
      void (pc as RTCPeerConnection | null)?.close();

      expect(dlResult.integrity).toBe("verified");
      expect(baseIvs.length).toBe(2);
      expect(baseIvs[1]).not.toBe(baseIvs[0]);
      expect(resumeFromValues).toHaveLength(2);
      expect(resumeFromValues[0]).toBeUndefined();
      expect(resumeFromValues[1]).toBeGreaterThanOrEqual(1);
      expect(resumeFromValues[1]).toBeLessThanOrEqual(2);
      expect((await readFile(dlResult.path)).equals(payload)).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 25_000);
});
