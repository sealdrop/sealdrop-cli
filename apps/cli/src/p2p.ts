import { open, rename, rm, stat } from "node:fs/promises";
import { basename, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { stdin, stderr } from "node:process";
import { RTCPeerConnection, type RTCDataChannel } from "werift";
import {
  P2P_CHUNK_SIZE_BYTES,
  P2P_FRAME_TYPE_CHUNK,
  P2P_FRAME_TYPE_CONTROL,
  buildP2PLink,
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
  generateP2PMasterKey,
  parseP2PFragment,
  toBase64Url,
  type P2PEncryptedSignal,
} from "@sealdrop/crypto";
import { P2P_ROOM_ID_PATTERN, type P2PIceServer } from "@sealdrop/shared";
import type { ApiClient } from "./api.js";
import { IntegrityError, UsageError } from "./errors.js";
import { ProgressBar, progress } from "./io.js";

const DEFAULT_ICE_SERVERS: P2PIceServer[] = [
  { urls: ["stun:stun.cloudflare.com:3478"] },
];

const HIGH_WATER_BYTES = 1_048_576; // 1 MiB
const LOW_WATER_BYTES = 262_144; // 256 KiB
const DEFAULT_WAIT_TIMEOUT_MS = 15 * 60 * 1000; // 15 minutes
const ACK_TIMEOUT_MS = 30_000;

export interface P2PFileManifest {
  filename: string;
  mimeType: string;
  sizeBytes: number;
  chunkSizeBytes: number;
  chunkCount: number;
  baseIv: string;
  note?: string;
}

type SignalPayload =
  | { kind: "sdp"; description: { type: "offer" | "answer" | "pranswer" | "rollback"; sdp?: string } }
  | { kind: "ice"; candidate: { candidate?: string; sdpMid?: string | null; sdpMLineIndex?: number | null } };

type ControlPayload =
  | { type: "manifest"; manifest: P2PFileManifest }
  | { type: "accept" }
  | { type: "eof"; sha256: string }
  | { type: "ack"; ok: boolean }
  | { type: "cancel" };

interface ServerSignalMessage {
  type: string;
  from?: "host" | "peer";
  seq?: number;
  iv?: string;
  ct?: string;
  role?: "host" | "peer";
  ice_servers?: P2PIceServer[];
}

export interface MinimalWebSocket {
  readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
  addEventListener(type: "error", listener: () => void): void;
  addEventListener(type: "close", listener: () => void): void;
}

export type WebSocketFactory = (url: string) => MinimalWebSocket;

function defaultWebSocketFactory(url: string): MinimalWebSocket {
  return new WebSocket(url) as unknown as MinimalWebSocket;
}

function exactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function toUint8Array(data: string | Buffer | ArrayBuffer): Uint8Array {
  if (typeof data === "string") {
    throw new Error("unexpected text frame on P2P data channel");
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
}

export function flattenIceServers(servers: P2PIceServer[]): Array<{ urls: string; username?: string; credential?: string }> {
  const out: Array<{ urls: string; username?: string; credential?: string }> = [];
  for (const server of servers) {
    const urls = Array.isArray(server.urls) ? server.urls : [server.urls];
    for (const url of urls) {
      const trimmed = url.trim();
      if (!trimmed) continue;
      out.push({
        urls: trimmed,
        ...(server.username ? { username: server.username } : {}),
        ...(server.credential ? { credential: server.credential } : {}),
      });
    }
  }
  return out;
}

export function buildP2PWebSocketUrl(origin: string, roomId: string): string {
  const url = new URL(origin);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.pathname = `/api/p2p/rooms/${encodeURIComponent(roomId)}/ws`;
  url.search = "";
  url.hash = "";
  return url.href;
}

export function parseP2PLink(value: string): { url: URL; roomId: string; masterKey: Uint8Array<ArrayBuffer> } {
  let url: URL;
  try { url = new URL(value); } catch { throw new UsageError("not a SealDrop P2P URL"); }
  const match = /^\/p\/([a-f0-9]{32})$/.exec(url.pathname);
  if (!match?.[1] || !P2P_ROOM_ID_PATTERN.test(match[1])) {
    throw new UsageError("not a SealDrop P2P URL");
  }
  const masterKey = parseP2PFragment(url.hash);
  if (!masterKey) {
    throw new UsageError("P2P URL has a missing or invalid #key= fragment");
  }
  return { url, roomId: match[1], masterKey };
}

export function isP2PUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return /^\/p\/[a-f0-9]{32}$/.test(url.pathname);
  } catch {
    return false;
  }
}

export function sanitizeP2PFilename(raw: string): string {
  const safe = basename(raw.replace(/\\/g, "/")).trim();
  if (!safe || safe === "." || safe === "..") {
    throw new IntegrityError("sender provided an invalid filename");
  }
  return safe;
}

async function readRange(
  handle: Awaited<ReturnType<typeof open>>,
  start: number,
  length: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const out = new Uint8Array(length) as Uint8Array<ArrayBuffer>;
  let offset = 0;
  while (offset < length) {
    const { bytesRead } = await handle.read(out, offset, length - offset, start + offset);
    if (bytesRead === 0) break;
    offset += bytesRead;
  }
  return offset === length ? out : (out.slice(0, offset) as Uint8Array<ArrayBuffer>);
}

async function waitForBufferedAmountLow(dc: RTCDataChannel): Promise<void> {
  if (dc.bufferedAmount <= HIGH_WATER_BYTES || dc.readyState !== "open") return;
  await new Promise<void>((resolvePromise, reject) => {
    const sub = dc.bufferedAmountLow.subscribe(() => {
      cleanup();
      resolvePromise();
    });
    const closeSub = dc.stateChanged.subscribe((state) => {
      if (state === "closed" || state === "closing") {
        cleanup();
        reject(new Error("P2P data channel closed during transfer"));
      }
    });
    const cleanup = () => {
      sub.unSubscribe();
      closeSub.unSubscribe();
    };
  });
}

async function confirmPeerIpConsent(json: boolean): Promise<boolean> {
  if (json || !stdin.isTTY) return false;
  const rl = createInterface({ input: stdin, output: stderr });
  try {
    const answer = await rl.question(
      "Direct P2P connects directly via WebRTC and may reveal your IP address to the peer.\nContinue? [y/N] ",
    );
    return /^(y|yes)$/i.test(answer.trim());
  } finally {
    rl.close();
  }
}

function validateManifest(m: P2PFileManifest): void {
  sanitizeP2PFilename(m.filename);
  if (!Number.isSafeInteger(m.sizeBytes) || m.sizeBytes <= 0) {
    throw new IntegrityError("invalid P2P manifest sizeBytes");
  }
  if (m.chunkSizeBytes !== P2P_CHUNK_SIZE_BYTES) {
    throw new IntegrityError("unsupported P2P chunkSizeBytes");
  }
  const expectedChunks = Math.max(1, Math.ceil(m.sizeBytes / P2P_CHUNK_SIZE_BYTES));
  if (m.chunkCount !== expectedChunks) {
    throw new IntegrityError("P2P manifest chunkCount mismatch");
  }
  const baseIv = fromBase64Url(m.baseIv);
  if (baseIv.byteLength !== 12) {
    throw new IntegrityError("invalid P2P manifest baseIv");
  }
}

export interface SendP2PFileOptions {
  api: ApiClient;
  filePath: string;
  note?: string;
  grant?: { id: string; secret: string };
  json?: boolean;
  onLinkReady?: (link: string, expiresAt: string) => void | Promise<void>;
  wsFactory?: WebSocketFactory;
  iceServersOverride?: P2PIceServer[];
  waitTimeoutMs?: number;
}

export interface SendP2PFileResult {
  roomId: string;
  shareUrl: string;
  expiresAt: string;
  sizeBytes: number;
  integrity: "verified" | "failed";
}

export async function sendP2PFile(options: SendP2PFileOptions): Promise<SendP2PFileResult> {
  const info = await stat(options.filePath);
  if (!info.isFile() || info.size <= 0) {
    throw new Error("input must be a non-empty regular file");
  }

  const masterKey = generateP2PMasterKey();
  const { joinTokenHash } = await deriveP2PJoinToken(masterKey);
  const room = await options.api.createP2PRoom({ join_token_hash: joinTokenHash }, options.grant);
  const { signalKey, dataKey } = await deriveP2PRoomKeys(masterKey, room.room_id);
  const shareUrl = buildP2PLink(room.room_id, masterKey, options.api.origin);
  await options.onLinkReady?.(shareUrl, room.expires_at);

  const iceServers = flattenIceServers(
    options.iceServersOverride ?? (room.ice_servers?.length ? room.ice_servers : DEFAULT_ICE_SERVERS),
  );
  const ws = (options.wsFactory ?? defaultWebSocketFactory)(
    buildP2PWebSocketUrl(options.api.origin, room.room_id),
  );

  let pc: RTCPeerConnection | null = null;
  let dc: RTCDataChannel | null = null;
  let channelOpened = false;
  let settled = false;
  let waitTimer: ReturnType<typeof setTimeout> | null = null;
  let ackTimer: ReturnType<typeof setTimeout> | null = null;
  const bar = new ProgressBar();

  const cleanup = () => {
    if (waitTimer) { clearTimeout(waitTimer); waitTimer = null; }
    if (ackTimer) { clearTimeout(ackTimer); ackTimer = null; }
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    try { dc?.close(); } catch { /* ignore */ }
    try { void pc?.close(); } catch { /* ignore */ }
    try { ws.close(1000, "done"); } catch { /* ignore */ }
  };

  let rejectDone!: (err: unknown) => void;
  let resolveDone!: (result: SendP2PFileResult) => void;
  const donePromise = new Promise<SendP2PFileResult>((res, rej) => {
    resolveDone = res;
    rejectDone = rej;
  });

  const fail = (err: unknown) => {
    if (settled) return;
    settled = true;
    if (!options.json) bar.stop();
    cleanup();
    rejectDone(err instanceof Error ? err : new Error(String(err)));
  };

  const onSignal = () => fail(new Error("Direct P2P transfer cancelled"));
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  waitTimer = setTimeout(() => {
    fail(new Error("Direct P2P room timed out waiting for recipient"));
  }, options.waitTimeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS);

  let outSeq = 0;
  let lastPeerSeq = -1;
  const pendingIce: Array<{ candidate?: string; sdpMid?: string | null; sdpMLineIndex?: number | null }> = [];
  let remoteDescSet = false;
  let signalChain = Promise.resolve();
  let acceptReceived = false;
  let eofSent = false;

  const sendSignal = async (payload: SignalPayload) => {
    if (settled || ws.readyState !== 1) return;
    const seq = outSeq++;
    const envelope = await encryptP2PSignal(payload, signalKey, room.room_id, "host", seq);
    if (ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "signal", ...envelope }));
    }
  };

  const startPeerConnection = async () => {
    if (!options.json) progress("Recipient connected — establishing encrypted P2P channel…", false);
    const peerConn = new RTCPeerConnection({ iceServers });
    pc = peerConn;
    const channel = peerConn.createDataChannel("sealdrop-p2p", { ordered: true });
    channel.bufferedAmountLowThreshold = LOW_WATER_BYTES;
    dc = channel;

    peerConn.onIceCandidate.subscribe((candidate) => {
      if (candidate) {
        void sendSignal({
          kind: "ice",
          candidate: {
            candidate: candidate.candidate,
            sdpMid: candidate.sdpMid ?? null,
            sdpMLineIndex: candidate.sdpMLineIndex ?? null,
          },
        });
      }
    });
    peerConn.connectionStateChange.subscribe((state) => {
      if ((state === "failed" || state === "disconnected") && !settled) {
        fail(new Error("Direct P2P connection failed"));
      }
    });

    const baseIv = generateIV();
    const chunkCount = Math.max(1, Math.ceil(info.size / P2P_CHUNK_SIZE_BYTES));

    channel.stateChanged.subscribe((state) => {
      if (state === "open" && !channelOpened && !settled) {
        channelOpened = true;
        try { ws.close(1000, "connected"); } catch { /* ignore */ }
        void (async () => {
          const manifest: P2PFileManifest = {
            filename: basename(options.filePath),
            mimeType: "application/octet-stream",
            sizeBytes: info.size,
            chunkSizeBytes: P2P_CHUNK_SIZE_BYTES,
            chunkCount,
            baseIv: toBase64Url(exactArrayBuffer(baseIv)),
            ...(options.note ? { note: options.note } : {}),
          };
          const frame = await encryptP2PControlFrame(
            { type: "manifest", manifest } satisfies ControlPayload,
            dataKey,
            room.room_id,
            0,
          );
          channel.send(Buffer.from(frame));
          if (!options.json) progress("Waiting for recipient to accept transfer…", false);
        })().catch(fail);
      } else if (state === "closed" && !settled) {
        fail(new Error("Recipient disconnected before transfer completed"));
      }
    });

    channel.onMessage.subscribe((raw) => {
      if (settled) return;
      void (async () => {
        const bytes = toUint8Array(raw);
        if (bytes[0] !== P2P_FRAME_TYPE_CONTROL) return;

        if (!acceptReceived) {
          const { payload } = await decryptP2PControlFrame<ControlPayload>(bytes, dataKey, room.room_id, 1);
          if (payload.type === "cancel") {
            fail(new Error("Recipient cancelled the P2P transfer"));
            return;
          }
          if (payload.type !== "accept") throw new Error("unexpected P2P control frame");
          acceptReceived = true;
          if (waitTimer) { clearTimeout(waitTimer); waitTimer = null; }

          const handle = await open(options.filePath, "r");
          try {
            if (!options.json) bar.start(info.size, "Sending (P2P)");
            const hasher = createChainedHasher();
            let sent = 0;
            for (let i = 0; i < chunkCount; i++) {
              if (settled) return;
              const start = i * P2P_CHUNK_SIZE_BYTES;
              const length = Math.min(P2P_CHUNK_SIZE_BYTES, info.size - start);
              const slice = await readRange(handle, start, length);
              await hasher.update(slice);
              const frame = await encryptP2PChunk(slice, dataKey, baseIv, room.room_id, i);
              await waitForBufferedAmountLow(channel);
              if (settled) return;
              channel.send(Buffer.from(frame));
              sent += slice.byteLength;
              if (!options.json) bar.update(sent);
            }
            if (!options.json) bar.stop();
            const digest = hasher.digest();
            const sha256 = digest ? toBase64Url(digest) : "";
            const eofFrame = await encryptP2PControlFrame(
              { type: "eof", sha256 } satisfies ControlPayload,
              dataKey,
              room.room_id,
              2,
            );
            channel.send(Buffer.from(eofFrame));
            eofSent = true;
            ackTimer = setTimeout(() => fail(new Error("Timed out waiting for recipient acknowledgement")), ACK_TIMEOUT_MS);
          } finally {
            await handle.close();
          }
        } else if (eofSent) {
          const { payload } = await decryptP2PControlFrame<ControlPayload>(bytes, dataKey, room.room_id, 3);
          if (payload.type !== "ack") throw new Error("unexpected P2P control frame");
          settled = true;
          cleanup();
          resolveDone({
            roomId: room.room_id,
            shareUrl,
            expiresAt: room.expires_at,
            sizeBytes: info.size,
            integrity: payload.ok ? "verified" : "failed",
          });
        }
      })().catch(fail);
    });

    const offer = await peerConn.createOffer();
    await peerConn.setLocalDescription(offer);
    if (peerConn.localDescription) {
      await sendSignal({
        kind: "sdp",
        description: { type: peerConn.localDescription.type, sdp: peerConn.localDescription.sdp },
      });
    }
  };

  ws.addEventListener("open", () => {
    if (settled) return;
    ws.send(JSON.stringify({ type: "auth", role: "host", token: room.host_token }));
  });

  ws.addEventListener("message", (event) => {
    if (settled) return;
    let msg: ServerSignalMessage;
    try { msg = JSON.parse(String(event.data)) as ServerSignalMessage; }
    catch { fail(new Error("invalid signaling message")); return; }

    if (msg.type === "peer_ready") {
      void startPeerConnection().catch(fail);
      return;
    }
    if (msg.type === "peer_left" && !channelOpened) {
      fail(new Error("Recipient disconnected before connecting"));
      return;
    }
    if (msg.type === "signal" && msg.from === "peer" && typeof msg.seq === "number" && msg.iv && msg.ct) {
      const envelope: P2PEncryptedSignal = { seq: msg.seq, iv: msg.iv, ct: msg.ct };
      signalChain = signalChain.then(async () => {
        if (envelope.seq <= lastPeerSeq) throw new Error("replayed signaling message");
        const payload = await decryptP2PSignal<SignalPayload>(envelope, signalKey, room.room_id, "peer");
        lastPeerSeq = envelope.seq;
        if (!pc) return;
        if (payload.kind === "sdp") {
          await pc.setRemoteDescription(payload.description);
          remoteDescSet = true;
          for (const cand of pendingIce.splice(0)) {
            await pc.addIceCandidate(cand);
          }
        } else if (payload.kind === "ice") {
          if (remoteDescSet) await pc.addIceCandidate(payload.candidate);
          else pendingIce.push(payload.candidate);
        }
      }).catch(fail);
    }
  });

  ws.addEventListener("error", () => {
    if (!channelOpened) fail(new Error("P2P signaling connection failed"));
  });
  ws.addEventListener("close", () => {
    if (!channelOpened && !settled) fail(new Error("P2P signaling room closed before connecting"));
  });

  return donePromise;
}

export interface DownloadP2PFileOptions {
  shareUrl: string;
  serverOverride?: string;
  output?: string;
  outputDir?: string;
  force?: boolean;
  yes?: boolean;
  json?: boolean;
  confirmFn?: () => Promise<boolean>;
  wsFactory?: WebSocketFactory;
  iceServersOverride?: P2PIceServer[];
  waitTimeoutMs?: number;
}

export interface DownloadP2PFileResult {
  path: string;
  filename: string;
  sizeBytes: number;
  integrity: "verified";
  note?: string;
}

export async function downloadP2PFile(options: DownloadP2PFileOptions): Promise<DownloadP2PFileResult> {
  const { url, roomId, masterKey } = parseP2PLink(options.shareUrl);
  const origin = options.serverOverride ? new URL(options.serverOverride).origin : url.origin;

  // Explicit privacy consent gate BEFORE opening any WebSocket or WebRTC socket.
  if (!options.yes) {
    const allowed = options.confirmFn
      ? await options.confirmFn()
      : await confirmPeerIpConsent(options.json === true);
    if (!allowed) {
      throw new UsageError(
        "Direct P2P connects directly via WebRTC and may reveal IP addresses to the peer. Re-run with --yes to confirm.",
      );
    }
  }

  const { joinToken } = await deriveP2PJoinToken(masterKey);
  const { signalKey, dataKey } = await deriveP2PRoomKeys(masterKey, roomId);
  const ws = (options.wsFactory ?? defaultWebSocketFactory)(buildP2PWebSocketUrl(origin, roomId));

  let pc: RTCPeerConnection | null = null;
  let dc: RTCDataChannel | null = null;
  let channelOpened = false;
  let settled = false;
  let tempPath: string | null = null;
  let outputHandle: Awaited<ReturnType<typeof open>> | null = null;
  let waitTimer: ReturnType<typeof setTimeout> | null = null;
  const bar = new ProgressBar();

  const cleanup = async () => {
    if (waitTimer) { clearTimeout(waitTimer); waitTimer = null; }
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    try { dc?.close(); } catch { /* ignore */ }
    try { void pc?.close(); } catch { /* ignore */ }
    try { ws.close(1000, "done"); } catch { /* ignore */ }
    if (outputHandle) {
      await outputHandle.close().catch(() => {});
      outputHandle = null;
    }
    if (tempPath) {
      await rm(tempPath, { force: true }).catch(() => {});
      tempPath = null;
    }
  };

  let resolveDone!: (result: DownloadP2PFileResult) => void;
  let rejectDone!: (err: unknown) => void;
  const donePromise = new Promise<DownloadP2PFileResult>((res, rej) => {
    resolveDone = res;
    rejectDone = rej;
  });

  const fail = (err: unknown) => {
    if (settled) return;
    settled = true;
    if (!options.json) bar.stop();
    void cleanup().finally(() => rejectDone(err instanceof Error ? err : new Error(String(err))));
  };

  const onSignal = () => fail(new Error("Direct P2P download cancelled"));
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  waitTimer = setTimeout(() => {
    fail(new Error("Timed out waiting for P2P sender"));
  }, options.waitTimeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS);

  let outSeq = 0;
  let lastHostSeq = -1;
  const pendingIce: Array<{ candidate?: string; sdpMid?: string | null; sdpMLineIndex?: number | null }> = [];
  let remoteDescSet = false;
  let signalChain = Promise.resolve();

  const sendSignal = async (payload: SignalPayload) => {
    if (settled || ws.readyState !== 1) return;
    const seq = outSeq++;
    const envelope = await encryptP2PSignal(payload, signalKey, roomId, "peer", seq);
    if (ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "signal", ...envelope }));
    }
  };

  const ensurePeerConnection = (serverIce?: P2PIceServer[]): RTCPeerConnection => {
    if (pc) return pc;
    const effective = options.iceServersOverride ?? (serverIce?.length ? serverIce : DEFAULT_ICE_SERVERS);
    const peerConn = new RTCPeerConnection({ iceServers: flattenIceServers(effective) });
    pc = peerConn;

    peerConn.onIceCandidate.subscribe((candidate) => {
      if (candidate) {
        void sendSignal({
          kind: "ice",
          candidate: {
            candidate: candidate.candidate,
            sdpMid: candidate.sdpMid ?? null,
            sdpMLineIndex: candidate.sdpMLineIndex ?? null,
          },
        });
      }
    });
    peerConn.connectionStateChange.subscribe((state) => {
      if ((state === "failed" || state === "disconnected") && !settled) {
        fail(new Error("Direct P2P connection failed"));
      }
    });

    peerConn.onDataChannel.subscribe((channel) => {
      dc = channel;
      let manifest: P2PFileManifest | null = null;
      let baseIv: Uint8Array<ArrayBuffer> | null = null;
      let targetPath = "";
      let written = 0;
      let expectedChunk = 0;
      let recvChain = Promise.resolve();
      const hasher = createChainedHasher();

      channel.stateChanged.subscribe((state) => {
        if (state === "open" && !channelOpened && !settled) {
          channelOpened = true;
          try { ws.close(1000, "connected"); } catch { /* ignore */ }
        } else if (state === "closed" && !settled) {
          fail(new Error("Sender disconnected before transfer completed"));
        }
      });

      channel.onMessage.subscribe((raw) => {
        if (settled) return;
        recvChain = recvChain.then(async () => {
          if (settled) return;
          const bytes = toUint8Array(raw);
          const frameType = bytes[0];

          if (!manifest) {
            if (frameType !== P2P_FRAME_TYPE_CONTROL) throw new Error("expected manifest frame");
            const { payload } = await decryptP2PControlFrame<ControlPayload>(bytes, dataKey, roomId, 0);
            if (payload.type !== "manifest") throw new Error("invalid manifest control frame");
            validateManifest(payload.manifest);
            manifest = payload.manifest;
            baseIv = new Uint8Array(fromBase64Url(manifest.baseIv)) as Uint8Array<ArrayBuffer>;
            const safeName = sanitizeP2PFilename(manifest.filename);
            targetPath = options.output
              ? resolve(options.output)
              : resolve(options.outputDir ?? process.cwd(), safeName);
            if (!options.force) {
              await stat(targetPath).then(() => {
                throw new Error(`output already exists: ${targetPath}`);
              }).catch((err: NodeJS.ErrnoException) => {
                if (err.code !== "ENOENT") throw err;
              });
            }
            const nextTemp = `${targetPath}.part`;
            await rm(nextTemp, { force: true });
            outputHandle = await open(nextTemp, "wx");
            tempPath = nextTemp;
            if (waitTimer) { clearTimeout(waitTimer); waitTimer = null; }
            if (!options.json) bar.start(manifest.sizeBytes, "Receiving (P2P)");
            const acceptFrame = await encryptP2PControlFrame(
              { type: "accept" } satisfies ControlPayload,
              dataKey,
              roomId,
              1,
            );
            channel.send(Buffer.from(acceptFrame));
            return;
          }

          if (!baseIv || !outputHandle || !tempPath) {
            throw new Error("P2P receiver state not initialized");
          }

          if (frameType === P2P_FRAME_TYPE_CHUNK) {
            const plaintext = await decryptP2PChunk(bytes, dataKey, baseIv, roomId, expectedChunk);
            expectedChunk += 1;
            if (written + plaintext.byteLength > manifest.sizeBytes) {
              throw new IntegrityError("received more bytes than declared in manifest");
            }
            await outputHandle.write(plaintext);
            await hasher.update(plaintext);
            written += plaintext.byteLength;
            if (!options.json) bar.update(written);
            return;
          }

          if (frameType === P2P_FRAME_TYPE_CONTROL) {
            const { payload } = await decryptP2PControlFrame<ControlPayload>(bytes, dataKey, roomId, 2);
            if (payload.type !== "eof") throw new Error("unexpected control frame");
            if (!options.json) bar.stop();
            if (expectedChunk !== manifest.chunkCount || written !== manifest.sizeBytes) {
              throw new IntegrityError("P2P transfer ended before the declared file size");
            }
            const digest = hasher.digest();
            const verified = digest !== null && toBase64Url(digest) === payload.sha256;
            const ackFrame = await encryptP2PControlFrame(
              { type: "ack", ok: verified } satisfies ControlPayload,
              dataKey,
              roomId,
              3,
            );
            if (!verified) {
              if (channel.readyState === "open") {
                channel.send(Buffer.from(ackFrame));
              }
              throw new IntegrityError("file integrity verification failed");
            }
            await outputHandle.sync();
            await outputHandle.close();
            outputHandle = null;
            if (options.force) await rm(targetPath, { force: true });
            await rename(tempPath, targetPath);
            tempPath = null;
            settled = true;
            if (channel.readyState === "open") {
              await new Promise<void>((resolveAck) => {
                let done = false;
                const finish = () => {
                  if (done) return;
                  done = true;
                  clearTimeout(timer);
                  sub.unSubscribe();
                  resolveAck();
                };
                const sub = channel.stateChanged.subscribe((state) => {
                  if (state === "closed") finish();
                });
                const timer = setTimeout(finish, 150);
                try {
                  channel.send(Buffer.from(ackFrame));
                } catch {
                  finish();
                }
                if (channel.readyState === "closed") {
                  finish();
                }
              });
            }
            const note = manifest.note?.trim() || undefined;
            const result: DownloadP2PFileResult = {
              path: targetPath,
              filename: manifest.filename,
              sizeBytes: manifest.sizeBytes,
              integrity: "verified",
              ...(note ? { note } : {}),
            };
            await cleanup();
            resolveDone(result);
            return;
          }

          throw new Error("unknown P2P frame type");
        }).catch(fail);
      });
    });

    return peerConn;
  };

  ws.addEventListener("open", () => {
    if (settled) return;
    ws.send(JSON.stringify({ type: "auth", role: "peer", token: joinToken }));
  });

  ws.addEventListener("message", (event) => {
    if (settled) return;
    let msg: ServerSignalMessage;
    try { msg = JSON.parse(String(event.data)) as ServerSignalMessage; }
    catch { fail(new Error("invalid signaling message")); return; }

    if (msg.type === "authed") {
      ensurePeerConnection(msg.ice_servers);
      return;
    }
    if (msg.type === "peer_left" && !channelOpened) {
      fail(new Error("Sender disconnected before connecting"));
      return;
    }
    if (msg.type === "signal" && msg.from === "host" && typeof msg.seq === "number" && msg.iv && msg.ct) {
      const envelope: P2PEncryptedSignal = { seq: msg.seq, iv: msg.iv, ct: msg.ct };
      signalChain = signalChain.then(async () => {
        if (envelope.seq <= lastHostSeq) throw new Error("replayed signaling message");
        const payload = await decryptP2PSignal<SignalPayload>(envelope, signalKey, roomId, "host");
        lastHostSeq = envelope.seq;
        const peerConn = ensurePeerConnection();
        if (payload.kind === "sdp") {
          await peerConn.setRemoteDescription(payload.description);
          remoteDescSet = true;
          for (const cand of pendingIce.splice(0)) {
            await peerConn.addIceCandidate(cand);
          }
          const answer = await peerConn.createAnswer();
          await peerConn.setLocalDescription(answer);
          if (peerConn.localDescription) {
            await sendSignal({
              kind: "sdp",
              description: { type: peerConn.localDescription.type, sdp: peerConn.localDescription.sdp },
            });
          }
        } else if (payload.kind === "ice") {
          if (remoteDescSet) await peerConn.addIceCandidate(payload.candidate);
          else pendingIce.push(payload.candidate);
        }
      }).catch(fail);
    }
  });

  ws.addEventListener("error", () => {
    if (!channelOpened) fail(new Error("P2P signaling connection failed"));
  });
  ws.addEventListener("close", () => {
    if (!channelOpened && !settled) fail(new Error("P2P signaling room closed before connecting"));
  });

  return donePromise;
}
