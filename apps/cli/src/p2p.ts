import { randomBytes } from "node:crypto";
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

const WS_OPEN = 1;
const WS_CLOSING = 2;
const WS_CLOSED = 3;
const HIGH_WATER_BYTES = 1_048_576; // 1 MiB
const LOW_WATER_BYTES = 262_144; // 256 KiB
const DEFAULT_WAIT_TIMEOUT_MS = 15 * 60 * 1000; // 15 minutes
const ACK_TIMEOUT_MS = 30_000;
const KEEPALIVE_PING_MS = 25_000;
const PONG_TIMEOUT_MS = 3_000;
const MAX_RECONNECT_BACKOFF_MS = 10_000;
const ICE_DISCONNECTED_GRACE_MS = 2_500;
const ICE_RESTART_FALLBACK_MS = 12_000;
const RECOVERY_DEADLINE_MS = 60_000;
const MAX_RESUME_ATTEMPTS = 5;
const RECEIVER_ACK_FLUSH_MS = 250;
const TERMINAL_WS_CLOSE_CODES = new Set([4003, 4008, 4009]);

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
  | { kind: "sdp"; description: { type: "offer" | "answer" | "pranswer" | "rollback"; sdp?: string }; generation?: number }
  | { kind: "ice"; candidate: { candidate?: string; sdpMid?: string | null; sdpMLineIndex?: number | null }; generation?: number }
  | { kind: "ice_restart_request" }
  | { kind: "pc_reset"; generation: number }
  | { kind: "pc_reset_request"; generation?: number };

type ControlPayload =
  | { type: "manifest"; manifest: P2PFileManifest }
  | { type: "accept"; resumeFromChunk?: number }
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
  addEventListener(type: "close", listener: (event?: { code?: number; reason?: string }) => void): void;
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

function randomReconnectToken(): string {
  return randomBytes(32).toString("base64url");
}

function manifestsMatchImmutable(a: P2PFileManifest, b: P2PFileManifest): boolean {
  return (
    a.filename === b.filename &&
    a.mimeType === b.mimeType &&
    a.sizeBytes === b.sizeBytes &&
    a.chunkSizeBytes === b.chunkSizeBytes &&
    a.chunkCount === b.chunkCount &&
    (a.note ?? "") === (b.note ?? "")
  );
}

function isConnectionHealthy(pc: RTCPeerConnection | null): boolean {
  if (!pc) return false;
  if (pc.connectionState === "connected") return true;
  if (
    pc.connectionState !== "failed" &&
    pc.connectionState !== "closed" &&
    pc.connectionState !== "disconnected" &&
    (pc.iceConnectionState === "connected" || pc.iceConnectionState === "completed")
  ) {
    return true;
  }
  return false;
}

function isChannelHealthy(dc: RTCDataChannel | null, pc: RTCPeerConnection | null): boolean {
  return dc?.readyState === "open" && isConnectionHealthy(pc);
}

interface Unsubscribable {
  unSubscribe(): void;
}

function unsubscribeAll(subs: Unsubscribable[]): void {
  for (const sub of subs.splice(0)) {
    try { sub.unSubscribe(); } catch { /* ignore */ }
  }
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
  const wsUrl = buildP2PWebSocketUrl(options.api.origin, room.room_id);
  const wsFactory = options.wsFactory ?? defaultWebSocketFactory;
  const roomExpiresAtMs = Date.parse(room.expires_at);
  const chunkCount = Math.max(1, Math.ceil(info.size / P2P_CHUNK_SIZE_BYTES));

  let ws: MinimalWebSocket | null = null;
  let pc: RTCPeerConnection | null = null;
  let dc: RTCDataChannel | null = null;
  let pcSubs: Unsubscribable[] = [];
  let dcSubs: Unsubscribable[] = [];
  let channelOpened = false;
  let permanentlyClosed = false;
  let settled = false;
  let waitTimer: ReturnType<typeof setTimeout> | null = null;
  let ackTimer: ReturnType<typeof setTimeout> | null = null;
  let pingTimer: ReturnType<typeof setInterval> | null = null;
  let pongTimer: ReturnType<typeof setTimeout> | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let iceGraceTimer: ReturnType<typeof setTimeout> | null = null;
  let iceRestartFallbackTimer: ReturnType<typeof setTimeout> | null = null;
  let recoveryDeadlineTimer: ReturnType<typeof setTimeout> | null = null;
  const bar = new ProgressBar();
  let barStarted = false;

  const clearTimer = (timer: ReturnType<typeof setTimeout> | null): null => {
    if (timer) clearTimeout(timer);
    return null;
  };

  const clearKeepalive = () => {
    if (pingTimer) {
      clearInterval(pingTimer);
      pingTimer = null;
    }
    pongTimer = clearTimer(pongTimer);
  };

  const clearIceTimers = () => {
    iceGraceTimer = clearTimer(iceGraceTimer);
    iceRestartFallbackTimer = clearTimer(iceRestartFallbackTimer);
  };

  const detachCurrentPeerConnection = () => {
    unsubscribeAll(dcSubs);
    unsubscribeAll(pcSubs);
    const oldDc = dc;
    const oldPc = pc;
    dc = null;
    pc = null;
    try { oldDc?.close(); } catch { /* ignore */ }
    try { void oldPc?.close(); } catch { /* ignore */ }
  };

  const cleanup = (closeReason = "done") => {
    waitTimer = clearTimer(waitTimer);
    ackTimer = clearTimer(ackTimer);
    reconnectTimer = clearTimer(reconnectTimer);
    recoveryDeadlineTimer = clearTimer(recoveryDeadlineTimer);
    clearIceTimers();
    clearKeepalive();
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    detachCurrentPeerConnection();
    try { ws?.close(1000, closeReason); } catch { /* ignore */ }
    ws = null;
  };

  let rejectDone!: (err: unknown) => void;
  let resolveDone!: (result: SendP2PFileResult) => void;
  const donePromise = new Promise<SendP2PFileResult>((res, rej) => {
    resolveDone = res;
    rejectDone = rej;
  });

  const fail = (err: unknown, closeReason = "done") => {
    if (settled) return;
    settled = true;
    if (!options.json && barStarted) bar.stop();
    cleanup(closeReason);
    rejectDone(err instanceof Error ? err : new Error(String(err)));
  };

  const onSignal = () => fail(new Error("Direct P2P transfer cancelled"), "cancel");
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  waitTimer = setTimeout(() => {
    fail(new Error("Direct P2P room timed out waiting for recipient"), "cancel");
  }, options.waitTimeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS);

  const hasher = createChainedHasher();
  let nextChunkToHash = 0;
  let lastResumeFrom = 0;
  let generation = 0;
  let resumeAttempts = 0;
  let transferStarted = false;
  let acceptReceivedForEpoch = false;
  let eofSentForEpoch = false;
  let outSeq = 0;
  let outSignalChain: Promise<void> = Promise.resolve();
  let lastPeerSeq = -1;
  const pendingIce: Array<{ candidate?: string; sdpMid?: string | null; sdpMLineIndex?: number | null }> = [];
  let remoteDescSet = false;
  let signalChain = Promise.resolve();
  let reconnectAttempt = 0;
  let wsAuthed = false;
  let counterpartPresent = false;
  let iceRestartInFlight = false;
  let iceRestartAttemptedForGen = false;
  let pendingIceRestart = false;
  let pendingRebuild = false;

  const isRoomAlive = () => Number.isNaN(roomExpiresAtMs) || Date.now() < roomExpiresAtMs;
  const canReconnectSocket = () => !settled && !permanentlyClosed && isRoomAlive();

  const startRecoveryDeadline = () => {
    if (recoveryDeadlineTimer || settled) return;
    recoveryDeadlineTimer = setTimeout(() => {
      recoveryDeadlineTimer = null;
      if (!settled) fail(new Error("Direct P2P connection failed"));
    }, RECOVERY_DEADLINE_MS);
  };

  const sendSignal = (payload: SignalPayload): Promise<void> => {
    const task = outSignalChain.then(async () => {
      if (settled || !ws || ws.readyState !== WS_OPEN) return;
      const seq = outSeq++;
      const envelope = await encryptP2PSignal(payload, signalKey, room.room_id, "host", seq);
      if (!settled && ws && ws.readyState === WS_OPEN) {
        ws.send(JSON.stringify({ type: "signal", ...envelope }));
      }
    });
    outSignalChain = task.catch(() => {});
    return task;
  };

  const scheduleReconnect = () => {
    if (!canReconnectSocket() || reconnectTimer) return;
    const delayMs = Math.min(MAX_RECONNECT_BACKOFF_MS, 1000 * 2 ** reconnectAttempt++);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (canReconnectSocket()) connectSocket();
    }, delayMs);
    reconnectTimer.unref?.();
  };

  const probeOrReconnectSocket = () => {
    if (!canReconnectSocket()) return;
    reconnectTimer = clearTimer(reconnectTimer);
    if (!ws || ws.readyState === WS_CLOSED || ws.readyState === WS_CLOSING) {
      connectSocket();
      return;
    }
    if (ws.readyState === WS_OPEN) {
      const probeSock = ws;
      pongTimer = clearTimer(pongTimer);
      pongTimer = setTimeout(() => {
        pongTimer = null;
        if (probeSock === ws && canReconnectSocket()) {
          ws = null;
          wsAuthed = false;
          counterpartPresent = false;
          try { probeSock.close(4000, "stale"); } catch { /* ignore */ }
          connectSocket();
        }
      }, PONG_TIMEOUT_MS);
      pongTimer.unref?.();
      try {
        probeSock.send(JSON.stringify({ type: "ping" }));
      } catch {
        pongTimer = clearTimer(pongTimer);
        ws = null;
        wsAuthed = false;
        counterpartPresent = false;
        connectSocket();
      }
    }
  };

  const triggerIceRestart = async (force = false) => {
    if (settled) return;
    const targetPc = pc;
    if (!targetPc || targetPc.connectionState === "closed") {
      void scheduleOrStartRebuild();
      return;
    }
    if (iceRestartInFlight && !force) return;
    if (!wsAuthed || !counterpartPresent || !ws || ws.readyState !== WS_OPEN) {
      pendingIceRestart = true;
      probeOrReconnectSocket();
      return;
    }
    iceGraceTimer = clearTimer(iceGraceTimer);
    iceRestartInFlight = true;
    iceRestartAttemptedForGen = true;
    pendingIceRestart = false;
    const gen = generation;
    try {
      const offer = await targetPc.createOffer({ iceRestart: true });
      if (settled || targetPc !== pc || gen !== generation) return;
      await targetPc.setLocalDescription(offer);
      if (settled || targetPc !== pc || gen !== generation) return;
      if (targetPc.localDescription) {
        await sendSignal({
          kind: "sdp",
          description: { type: targetPc.localDescription.type, sdp: targetPc.localDescription.sdp },
          ...(gen > 0 ? { generation: gen } : {}),
        });
      }
      iceRestartFallbackTimer = clearTimer(iceRestartFallbackTimer);
      iceRestartFallbackTimer = setTimeout(() => {
        iceRestartFallbackTimer = null;
        if (!settled && targetPc === pc && !isConnectionHealthy(targetPc)) {
          void scheduleOrStartRebuild();
        }
      }, ICE_RESTART_FALLBACK_MS);
      iceRestartFallbackTimer.unref?.();
    } catch {
      if (!settled && targetPc === pc && gen === generation) {
        void scheduleOrStartRebuild();
      }
    }
  };

  const scheduleOrStartRebuild = async () => {
    if (settled) return;
    if (permanentlyClosed || resumeAttempts >= MAX_RESUME_ATTEMPTS || !isRoomAlive()) {
      fail(new Error("Direct P2P connection failed"));
      return;
    }
    ackTimer = clearTimer(ackTimer);
    clearIceTimers();
    startRecoveryDeadline();
    detachCurrentPeerConnection();
    acceptReceivedForEpoch = false;
    eofSentForEpoch = false;
    remoteDescSet = false;
    pendingIce.length = 0;
    iceRestartInFlight = false;
    iceRestartAttemptedForGen = false;

    if (!wsAuthed || !counterpartPresent || !ws || ws.readyState !== WS_OPEN) {
      pendingRebuild = true;
      probeOrReconnectSocket();
      return;
    }

    pendingRebuild = false;
    pendingIceRestart = false;
    resumeAttempts += 1;
    generation += 1;
    const nextGen = generation;
    if (!options.json && !barStarted) progress("Network changed — reconnecting P2P channel…", false);
    await sendSignal({ kind: "pc_reset", generation: nextGen });
    if (settled || nextGen !== generation) return;
    await startPeerConnection(nextGen);
  };

  const handleConnectionState = (peerConn: RTCPeerConnection, channel: RTCDataChannel, gen: number) => {
    if (settled || peerConn !== pc || gen !== generation) return;
    const connState = peerConn.connectionState;
    const iceState = peerConn.iceConnectionState;

    if (isConnectionHealthy(peerConn)) {
      iceRestartInFlight = false;
      pendingIceRestart = false;
      clearIceTimers();
      recoveryDeadlineTimer = clearTimer(recoveryDeadlineTimer);
      return;
    }

    if (connState === "disconnected" || iceState === "disconnected") {
      startRecoveryDeadline();
      probeOrReconnectSocket();
      if (!iceGraceTimer && !iceRestartInFlight) {
        iceGraceTimer = setTimeout(() => {
          iceGraceTimer = null;
          if (!settled && peerConn === pc && !isConnectionHealthy(peerConn)) {
            void triggerIceRestart();
          }
        }, ICE_DISCONNECTED_GRACE_MS);
        iceGraceTimer.unref?.();
      }
      return;
    }

    if (connState === "failed" || connState === "closed" || iceState === "failed" || iceState === "closed") {
      iceGraceTimer = clearTimer(iceGraceTimer);
      startRecoveryDeadline();
      probeOrReconnectSocket();
      if (!iceRestartAttemptedForGen && connState !== "closed" && channel.readyState === "open") {
        void triggerIceRestart();
      } else {
        void scheduleOrStartRebuild();
      }
    }
  };

  const startPeerConnection = async (gen: number) => {
    if (pc || settled || gen !== generation) return;
    if (!options.json && !channelOpened) {
      progress("Recipient connected — establishing encrypted P2P channel…", false);
    }
    const peerConn = new RTCPeerConnection({ iceServers });
    pc = peerConn;
    remoteDescSet = false;
    pendingIce.length = 0;
    acceptReceivedForEpoch = false;
    eofSentForEpoch = false;
    iceRestartInFlight = false;
    iceRestartAttemptedForGen = false;

    const channel = peerConn.createDataChannel("sealdrop-p2p", { ordered: true });
    channel.bufferedAmountLowThreshold = LOW_WATER_BYTES;
    dc = channel;

    pcSubs.push(
      peerConn.onIceCandidate.subscribe((candidate) => {
        if (candidate && peerConn === pc && gen === generation) {
          void sendSignal({
            kind: "ice",
            candidate: {
              candidate: candidate.candidate,
              sdpMid: candidate.sdpMid ?? null,
              sdpMLineIndex: candidate.sdpMLineIndex ?? null,
            },
            ...(gen > 0 ? { generation: gen } : {}),
          });
        }
      }),
      peerConn.connectionStateChange.subscribe(() => handleConnectionState(peerConn, channel, gen)),
      peerConn.iceConnectionStateChange.subscribe(() => handleConnectionState(peerConn, channel, gen)),
    );

    const epochBaseIv = generateIV();

    dcSubs.push(
      channel.stateChanged.subscribe((state) => {
        if (settled || gen !== generation || channel !== dc) return;
        if (state === "open") {
          channelOpened = true;
          void (async () => {
            const manifest: P2PFileManifest = {
              filename: basename(options.filePath),
              mimeType: "application/octet-stream",
              sizeBytes: info.size,
              chunkSizeBytes: P2P_CHUNK_SIZE_BYTES,
              chunkCount,
              baseIv: toBase64Url(exactArrayBuffer(epochBaseIv)),
              ...(options.note ? { note: options.note } : {}),
            };
            const frame = await encryptP2PControlFrame(
              { type: "manifest", manifest } satisfies ControlPayload,
              dataKey,
              room.room_id,
              gen * 4,
            );
            if (!settled && gen === generation && channel.readyState === "open") {
              channel.send(Buffer.from(frame));
              if (!options.json && !transferStarted) {
                progress("Waiting for recipient to accept transfer…", false);
              }
            }
          })().catch((err) => {
            if (!settled && gen === generation && channel.readyState === "open") fail(err);
          });
        } else if (state === "closed") {
          if (permanentlyClosed) {
            fail(new Error("Recipient disconnected before transfer completed"));
            return;
          }
          void scheduleOrStartRebuild();
        }
      }),
      channel.onMessage.subscribe((raw) => {
        if (settled || gen !== generation || channel !== dc) return;
        void (async () => {
          if (settled || gen !== generation || channel !== dc) return;
          const bytes = toUint8Array(raw);
          if (bytes[0] !== P2P_FRAME_TYPE_CONTROL) return;

          if (!acceptReceivedForEpoch) {
            const { payload } = await decryptP2PControlFrame<ControlPayload>(
              bytes,
              dataKey,
              room.room_id,
              gen * 4 + 1,
            );
            if (settled || gen !== generation || channel !== dc) return;
            if (payload.type === "cancel") {
              fail(new Error("Recipient cancelled the P2P transfer"));
              return;
            }
            if (payload.type !== "accept") throw new Error("unexpected P2P control frame");
            const startChunk = payload.resumeFromChunk ?? 0;
            if (
              !Number.isSafeInteger(startChunk) ||
              startChunk < lastResumeFrom ||
              startChunk > nextChunkToHash ||
              startChunk > chunkCount
            ) {
              throw new Error("invalid P2P resumeFromChunk");
            }

            lastResumeFrom = startChunk;
            transferStarted = true;
            acceptReceivedForEpoch = true;
            clearIceTimers();
            recoveryDeadlineTimer = clearTimer(recoveryDeadlineTimer);
            waitTimer = clearTimer(waitTimer);

            const handle = await open(options.filePath, "r");
            try {
              if (!options.json && !barStarted) {
                barStarted = true;
                bar.start(info.size, "Sending (P2P)");
              }
              let sent = Math.min(info.size, startChunk * P2P_CHUNK_SIZE_BYTES);
              for (let i = startChunk; i < chunkCount; i++) {
                if (settled || gen !== generation || channel.readyState !== "open") return;
                const start = i * P2P_CHUNK_SIZE_BYTES;
                const length = Math.min(P2P_CHUNK_SIZE_BYTES, info.size - start);
                const slice = await readRange(handle, start, length);
                if (settled || gen !== generation || channel.readyState !== "open") return;
                if (i === nextChunkToHash) {
                  await hasher.update(slice);
                  nextChunkToHash = i + 1;
                }
                const frame = await encryptP2PChunk(slice, dataKey, epochBaseIv, room.room_id, i);
                try {
                  await waitForBufferedAmountLow(channel);
                } catch {
                  return;
                }
                if (settled || gen !== generation || channel.readyState !== "open") return;
                try {
                  channel.send(Buffer.from(frame));
                } catch {
                  return;
                }
                sent += slice.byteLength;
                if (!options.json) bar.update(sent);
              }

              if (settled || gen !== generation || channel.readyState !== "open") return;
              const digest = hasher.digest();
              const sha256 = digest ? toBase64Url(digest) : "";
              const eofFrame = await encryptP2PControlFrame(
                { type: "eof", sha256 } satisfies ControlPayload,
                dataKey,
                room.room_id,
                gen * 4 + 2,
              );
              if (settled || gen !== generation || channel.readyState !== "open") return;
              try {
                channel.send(Buffer.from(eofFrame));
              } catch {
                return;
              }
              eofSentForEpoch = true;
              ackTimer = clearTimer(ackTimer);
              ackTimer = setTimeout(() => {
                if (!settled && gen === generation) {
                  fail(new Error("Timed out waiting for recipient acknowledgement"));
                }
              }, ACK_TIMEOUT_MS);
            } finally {
              await handle.close();
            }
          } else if (eofSentForEpoch) {
            const { payload } = await decryptP2PControlFrame<ControlPayload>(
              bytes,
              dataKey,
              room.room_id,
              gen * 4 + 3,
            );
            if (settled || gen !== generation || channel !== dc) return;
            if (payload.type !== "ack") throw new Error("unexpected P2P control frame");
            settled = true;
            if (!options.json && barStarted) bar.stop();
            cleanup("done");
            resolveDone({
              roomId: room.room_id,
              shareUrl,
              expiresAt: room.expires_at,
              sizeBytes: info.size,
              integrity: payload.ok ? "verified" : "failed",
            });
          }
        })().catch((err) => {
          if (!settled && gen === generation && channel === dc && channel.readyState === "open") {
            fail(err);
          }
        });
      }),
    );

    const offer = await peerConn.createOffer();
    if (settled || peerConn !== pc || gen !== generation) return;
    await peerConn.setLocalDescription(offer);
    if (settled || peerConn !== pc || gen !== generation) return;
    if (peerConn.localDescription) {
      await sendSignal({
        kind: "sdp",
        description: { type: peerConn.localDescription.type, sdp: peerConn.localDescription.sdp },
        ...(gen > 0 ? { generation: gen } : {}),
      });
    }
  };

  const connectSocket = () => {
    if (!canReconnectSocket()) return;
    clearKeepalive();
    reconnectTimer = clearTimer(reconnectTimer);
    wsAuthed = false;
    counterpartPresent = false;
    const socket = wsFactory(wsUrl);
    ws = socket;

    socket.addEventListener("open", () => {
      if (settled || socket !== ws) return;
      reconnectAttempt = 0;
      socket.send(JSON.stringify({ type: "auth", role: "host", token: room.host_token }));
      pingTimer = setInterval(() => {
        if (!settled && socket === ws && socket.readyState === WS_OPEN) {
          try { socket.send(JSON.stringify({ type: "ping" })); } catch { /* ignore */ }
        }
      }, KEEPALIVE_PING_MS);
      pingTimer.unref?.();
    });

    socket.addEventListener("message", (event) => {
      if (settled || socket !== ws) return;
      let msg: ServerSignalMessage;
      try { msg = JSON.parse(String(event.data)) as ServerSignalMessage; }
      catch { fail(new Error("invalid signaling message")); return; }

      if (msg.type === "pong") {
        pongTimer = clearTimer(pongTimer);
        return;
      }
      if (msg.type === "authed") {
        wsAuthed = true;
        return;
      }
      if (msg.type === "peer_disconnected") {
        counterpartPresent = false;
        return;
      }
      if (msg.type === "peer_ready") {
        counterpartPresent = true;
        if (pendingRebuild) {
          void scheduleOrStartRebuild();
        } else if (pendingIceRestart && pc) {
          void triggerIceRestart(true);
        } else if (!pc && !transferStarted && !channelOpened) {
          void startPeerConnection(generation).catch(fail);
        }
        return;
      }
      if (msg.type === "peer_left") {
        if (eofSentForEpoch && dc?.readyState === "open") return;
        fail(new Error("Recipient disconnected before transfer completed"));
        return;
      }
      if (msg.type === "signal" && msg.from === "peer" && typeof msg.seq === "number" && msg.iv && msg.ct) {
        const envelope: P2PEncryptedSignal = { seq: msg.seq, iv: msg.iv, ct: msg.ct };
        signalChain = signalChain.then(async () => {
          if (settled) return;
          if (envelope.seq <= lastPeerSeq) throw new Error("replayed signaling message");
          const payload = await decryptP2PSignal<SignalPayload>(envelope, signalKey, room.room_id, "peer");
          lastPeerSeq = envelope.seq;

          if (payload.kind === "pc_reset_request") {
            // Ignore stale reset requests emitted by the counterpart for an already-superseded generation.
            if (payload.generation !== undefined && payload.generation !== generation) return;
            await scheduleOrStartRebuild();
            return;
          }
          if (payload.kind === "ice_restart_request") {
            iceGraceTimer = clearTimer(iceGraceTimer);
            if (pc) await triggerIceRestart(true);
            else await scheduleOrStartRebuild();
            return;
          }
          const sigGen = payload.generation ?? 0;
          if (sigGen !== generation || !pc) return;
          if (payload.kind === "sdp") {
            await pc.setRemoteDescription(payload.description);
            remoteDescSet = true;
            for (const cand of pendingIce.splice(0)) {
              await pc.addIceCandidate(cand).catch(() => {});
            }
          } else if (payload.kind === "ice") {
            if (remoteDescSet) await pc.addIceCandidate(payload.candidate).catch(() => {});
            else pendingIce.push(payload.candidate);
          }
        }).catch(fail);
      }
    });

    socket.addEventListener("error", () => {
      if (socket !== ws) return;
      if (!canReconnectSocket() && !isChannelHealthy(dc, pc)) {
        fail(new Error("P2P signaling connection failed"));
      }
    });

    socket.addEventListener("close", (closeEvent) => {
      if (socket !== ws) return;
      clearKeepalive();
      wsAuthed = false;
      counterpartPresent = false;
      const code = closeEvent?.code;
      const reason = closeEvent?.reason;
      if (code === 4001) {
        permanentlyClosed = true;
        if (!settled) fail(new Error("Recipient disconnected before transfer completed"));
        return;
      }
      if (code === 1000 && (reason === "connected" || reason === "done") && channelOpened) {
        permanentlyClosed = true;
        return;
      }
      if (typeof code === "number" && TERMINAL_WS_CLOSE_CODES.has(code)) {
        permanentlyClosed = true;
        if (!settled && !isChannelHealthy(dc, pc)) {
          fail(new Error("P2P signaling room closed before connecting"));
        }
        return;
      }
      if (!settled) {
        if (canReconnectSocket()) {
          scheduleReconnect();
        } else if (!isChannelHealthy(dc, pc)) {
          fail(new Error("P2P signaling room closed before connecting"));
        }
      }
    });
  };

  connectSocket();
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
  const wsUrl = buildP2PWebSocketUrl(origin, roomId);
  const wsFactory = options.wsFactory ?? defaultWebSocketFactory;
  const reconnectToken = randomReconnectToken();

  let ws: MinimalWebSocket | null = null;
  let pc: RTCPeerConnection | null = null;
  let dc: RTCDataChannel | null = null;
  let pcSubs: Unsubscribable[] = [];
  let dcSubs: Unsubscribable[] = [];
  let channelOpened = false;
  let permanentlyClosed = false;
  let settled = false;
  let tempPath: string | null = null;
  let outputHandle: Awaited<ReturnType<typeof open>> | null = null;
  let waitTimer: ReturnType<typeof setTimeout> | null = null;
  let pingTimer: ReturnType<typeof setInterval> | null = null;
  let pongTimer: ReturnType<typeof setTimeout> | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let iceGraceTimer: ReturnType<typeof setTimeout> | null = null;
  let recoveryDeadlineTimer: ReturnType<typeof setTimeout> | null = null;
  const bar = new ProgressBar();
  let barStarted = false;

  const clearTimer = (timer: ReturnType<typeof setTimeout> | null): null => {
    if (timer) clearTimeout(timer);
    return null;
  };

  const clearKeepalive = () => {
    if (pingTimer) {
      clearInterval(pingTimer);
      pingTimer = null;
    }
    pongTimer = clearTimer(pongTimer);
  };

  const detachCurrentPeerConnection = () => {
    unsubscribeAll(dcSubs);
    unsubscribeAll(pcSubs);
    const oldDc = dc;
    const oldPc = pc;
    dc = null;
    pc = null;
    try { oldDc?.close(); } catch { /* ignore */ }
    try { void oldPc?.close(); } catch { /* ignore */ }
  };

  const cleanup = async (closeReason = "done") => {
    waitTimer = clearTimer(waitTimer);
    reconnectTimer = clearTimer(reconnectTimer);
    iceGraceTimer = clearTimer(iceGraceTimer);
    recoveryDeadlineTimer = clearTimer(recoveryDeadlineTimer);
    clearKeepalive();
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    detachCurrentPeerConnection();
    try { ws?.close(1000, closeReason); } catch { /* ignore */ }
    ws = null;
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

  const fail = (err: unknown, closeReason = "done") => {
    if (settled) return;
    settled = true;
    if (!options.json && barStarted) bar.stop();
    void cleanup(closeReason).finally(() => rejectDone(err instanceof Error ? err : new Error(String(err))));
  };

  const onSignal = () => fail(new Error("Direct P2P download cancelled"), "cancel");
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  waitTimer = setTimeout(() => {
    fail(new Error("Timed out waiting for P2P sender"), "cancel");
  }, options.waitTimeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS);

  let effectiveIceServers: P2PIceServer[] = options.iceServersOverride ?? DEFAULT_ICE_SERVERS;
  let outSeq = 0;
  let outSignalChain: Promise<void> = Promise.resolve();
  let lastHostSeq = -1;
  const pendingIce: Array<{ candidate?: string; sdpMid?: string | null; sdpMLineIndex?: number | null }> = [];
  let remoteDescSet = false;
  let signalChain = Promise.resolve();
  let reconnectAttempt = 0;
  let wsAuthed = false;
  let counterpartPresent = false;
  let pendingIceRestartRequest = false;
  let pendingPcResetGeneration: number | null = null;

  // Session-level receive state preserved across RTCPeerConnection replacements
  let manifest: P2PFileManifest | null = null;
  let baseIv: Uint8Array<ArrayBuffer> | null = null;
  let targetPath = "";
  let written = 0;
  let expectedChunk = 0;
  let recvChain = Promise.resolve();
  const hasher = createChainedHasher();
  let currentGeneration = 0;
  let activeEpoch = 0;
  let lastControlSeq = -1;
  let waitingForResumedManifest = false;

  const canReconnectSocket = () => !settled && !permanentlyClosed;

  const startRecoveryDeadline = () => {
    if (recoveryDeadlineTimer || settled) return;
    recoveryDeadlineTimer = setTimeout(() => {
      recoveryDeadlineTimer = null;
      if (!settled) fail(new Error("Direct P2P connection failed"));
    }, RECOVERY_DEADLINE_MS);
  };

  const sendSignal = (payload: SignalPayload): Promise<void> => {
    const task = outSignalChain.then(async () => {
      if (settled || !ws || ws.readyState !== WS_OPEN) return;
      const seq = outSeq++;
      const envelope = await encryptP2PSignal(payload, signalKey, roomId, "peer", seq);
      if (!settled && ws && ws.readyState === WS_OPEN) {
        ws.send(JSON.stringify({ type: "signal", ...envelope }));
      }
    });
    outSignalChain = task.catch(() => {});
    return task;
  };

  const scheduleReconnect = () => {
    if (!canReconnectSocket() || reconnectTimer) return;
    const delayMs = Math.min(MAX_RECONNECT_BACKOFF_MS, 1000 * 2 ** reconnectAttempt++);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (canReconnectSocket()) connectSocket();
    }, delayMs);
    reconnectTimer.unref?.();
  };

  const probeOrReconnectSocket = () => {
    if (!canReconnectSocket()) return;
    reconnectTimer = clearTimer(reconnectTimer);
    if (!ws || ws.readyState === WS_CLOSED || ws.readyState === WS_CLOSING) {
      connectSocket();
      return;
    }
    if (ws.readyState === WS_OPEN) {
      const probeSock = ws;
      pongTimer = clearTimer(pongTimer);
      pongTimer = setTimeout(() => {
        pongTimer = null;
        if (probeSock === ws && canReconnectSocket()) {
          ws = null;
          wsAuthed = false;
          counterpartPresent = false;
          try { probeSock.close(4000, "stale"); } catch { /* ignore */ }
          connectSocket();
        }
      }, PONG_TIMEOUT_MS);
      pongTimer.unref?.();
      try {
        probeSock.send(JSON.stringify({ type: "ping" }));
      } catch {
        pongTimer = clearTimer(pongTimer);
        ws = null;
        wsAuthed = false;
        counterpartPresent = false;
        connectSocket();
      }
    }
  };

  const requestIceRestart = () => {
    if (settled) return;
    if (!wsAuthed || !counterpartPresent || !ws || ws.readyState !== WS_OPEN) {
      pendingIceRestartRequest = true;
      probeOrReconnectSocket();
      return;
    }
    pendingIceRestartRequest = false;
    void sendSignal({ kind: "ice_restart_request" });
  };

  const requestPcReset = (forGeneration: number) => {
    if (settled) return;
    if (!wsAuthed || !counterpartPresent || !ws || ws.readyState !== WS_OPEN) {
      pendingPcResetGeneration = forGeneration;
      probeOrReconnectSocket();
      return;
    }
    pendingPcResetGeneration = null;
    void sendSignal({ kind: "pc_reset_request", generation: forGeneration });
  };

  const handleConnectionState = (peerConn: RTCPeerConnection, myGeneration: number) => {
    if (settled || peerConn !== pc || myGeneration !== currentGeneration) return;
    const connState = peerConn.connectionState;
    const iceState = peerConn.iceConnectionState;

    if (isConnectionHealthy(peerConn)) {
      pendingIceRestartRequest = false;
      iceGraceTimer = clearTimer(iceGraceTimer);
      if (!waitingForResumedManifest) {
        recoveryDeadlineTimer = clearTimer(recoveryDeadlineTimer);
      }
      return;
    }

    if (connState === "disconnected" || iceState === "disconnected") {
      startRecoveryDeadline();
      probeOrReconnectSocket();
      if (!iceGraceTimer) {
        iceGraceTimer = setTimeout(() => {
          iceGraceTimer = null;
          if (!settled && peerConn === pc && !isConnectionHealthy(peerConn)) {
            requestIceRestart();
          }
        }, ICE_DISCONNECTED_GRACE_MS);
        iceGraceTimer.unref?.();
      }
      return;
    }

    if (connState === "failed" || connState === "closed" || iceState === "failed" || iceState === "closed") {
      iceGraceTimer = clearTimer(iceGraceTimer);
      startRecoveryDeadline();
      probeOrReconnectSocket();
      requestIceRestart();
    }
  };

  const createPeerConnection = (serverIce: P2PIceServer[], myGeneration: number): RTCPeerConnection => {
    const peerConn = new RTCPeerConnection({ iceServers: flattenIceServers(serverIce) });
    pc = peerConn;

    pcSubs.push(
      peerConn.onIceCandidate.subscribe((candidate) => {
        if (candidate && peerConn === pc && myGeneration === currentGeneration) {
          void sendSignal({
            kind: "ice",
            candidate: {
              candidate: candidate.candidate,
              sdpMid: candidate.sdpMid ?? null,
              sdpMLineIndex: candidate.sdpMLineIndex ?? null,
            },
            ...(myGeneration > 0 ? { generation: myGeneration } : {}),
          });
        }
      }),
      peerConn.connectionStateChange.subscribe(() => handleConnectionState(peerConn, myGeneration)),
      peerConn.iceConnectionStateChange.subscribe(() => handleConnectionState(peerConn, myGeneration)),
      peerConn.onDataChannel.subscribe((channel) => {
        if (settled || myGeneration !== currentGeneration) return;
        dc = channel;

        dcSubs.push(
          channel.stateChanged.subscribe((state) => {
            if (settled || myGeneration !== currentGeneration || channel !== dc) return;
            if (state === "open") {
              channelOpened = true;
            } else if (state === "closed") {
              if (permanentlyClosed) {
                fail(new Error("Sender disconnected before transfer completed"));
                return;
              }
              iceGraceTimer = clearTimer(iceGraceTimer);
              startRecoveryDeadline();
              detachCurrentPeerConnection();
              requestPcReset(myGeneration);
            }
          }),
          channel.onMessage.subscribe((raw) => {
            if (settled || myGeneration !== currentGeneration) return;
            recvChain = recvChain.then(async () => {
              if (settled || myGeneration !== currentGeneration) return;
              const bytes = toUint8Array(raw);
              const frameType = bytes[0];

              if (!manifest) {
                if (frameType !== P2P_FRAME_TYPE_CONTROL) throw new Error("expected manifest frame");
                const { payload } = await decryptP2PControlFrame<ControlPayload>(bytes, dataKey, roomId, 0);
                if (payload.type !== "manifest") throw new Error("invalid manifest control frame");
                validateManifest(payload.manifest);
                manifest = payload.manifest;
                baseIv = new Uint8Array(fromBase64Url(manifest.baseIv)) as Uint8Array<ArrayBuffer>;
                activeEpoch = 0;
                lastControlSeq = 0;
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
                waitTimer = clearTimer(waitTimer);
                if (!options.json && !barStarted) {
                  barStarted = true;
                  bar.start(manifest.sizeBytes, "Receiving (P2P)");
                }
                lastControlSeq = 1;
                const acceptFrame = await encryptP2PControlFrame(
                  { type: "accept" } satisfies ControlPayload,
                  dataKey,
                  roomId,
                  1,
                );
                if (!settled && channel === dc && channel.readyState === "open") {
                  channel.send(Buffer.from(acceptFrame));
                }
                return;
              }

              if (waitingForResumedManifest) {
                if (frameType !== P2P_FRAME_TYPE_CONTROL) throw new Error("expected resumed manifest frame");
                const expectedManifestSeq = myGeneration * 4;
                if (expectedManifestSeq <= lastControlSeq) throw new Error("replayed manifest epoch");
                const { payload } = await decryptP2PControlFrame<ControlPayload>(
                  bytes,
                  dataKey,
                  roomId,
                  expectedManifestSeq,
                );
                if (payload.type !== "manifest") throw new Error("invalid resumed manifest control frame");
                validateManifest(payload.manifest);
                if (
                  payload.manifest.baseIv === manifest.baseIv ||
                  !manifestsMatchImmutable(manifest, payload.manifest)
                ) {
                  throw new IntegrityError("resumed P2P manifest mismatch");
                }
                manifest = payload.manifest;
                baseIv = new Uint8Array(fromBase64Url(manifest.baseIv)) as Uint8Array<ArrayBuffer>;
                activeEpoch = myGeneration;
                lastControlSeq = expectedManifestSeq;
                waitingForResumedManifest = false;
                recoveryDeadlineTimer = clearTimer(recoveryDeadlineTimer);

                const acceptSeq = activeEpoch * 4 + 1;
                lastControlSeq = acceptSeq;
                const acceptPayload: ControlPayload = expectedChunk > 0
                  ? { type: "accept", resumeFromChunk: expectedChunk }
                  : { type: "accept" };
                const acceptFrame = await encryptP2PControlFrame(acceptPayload, dataKey, roomId, acceptSeq);
                if (!settled && channel === dc && channel.readyState === "open") {
                  channel.send(Buffer.from(acceptFrame));
                }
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
                const expectedEofSeq = activeEpoch * 4 + 2;
                const { payload } = await decryptP2PControlFrame<ControlPayload>(
                  bytes,
                  dataKey,
                  roomId,
                  expectedEofSeq,
                );
                if (payload.type !== "eof") throw new Error("unexpected control frame");
                if (!options.json && barStarted) bar.stop();
                if (expectedChunk !== manifest.chunkCount || written !== manifest.sizeBytes) {
                  throw new IntegrityError("P2P transfer ended before the declared file size");
                }
                lastControlSeq = expectedEofSeq;
                const digest = hasher.digest();
                const verified = digest !== null && toBase64Url(digest) === payload.sha256;
                const ackSeq = activeEpoch * 4 + 3;
                const ackFrame = await encryptP2PControlFrame(
                  { type: "ack", ok: verified } satisfies ControlPayload,
                  dataKey,
                  roomId,
                  ackSeq,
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
                    const timer = setTimeout(finish, RECEIVER_ACK_FLUSH_MS);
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
                await cleanup("done");
                resolveDone(result);
                return;
              }

              throw new Error("unknown P2P frame type");
            }).catch((err) => {
              if (!settled && myGeneration === currentGeneration) fail(err);
            });
          }),
        );
      }),
    );

    return peerConn;
  };

  const connectSocket = () => {
    if (!canReconnectSocket()) return;
    clearKeepalive();
    reconnectTimer = clearTimer(reconnectTimer);
    wsAuthed = false;
    counterpartPresent = false;
    const socket = wsFactory(wsUrl);
    ws = socket;

    socket.addEventListener("open", () => {
      if (settled || socket !== ws) return;
      reconnectAttempt = 0;
      socket.send(JSON.stringify({
        type: "auth",
        role: "peer",
        token: joinToken,
        reconnect_token: reconnectToken,
      }));
      pingTimer = setInterval(() => {
        if (!settled && socket === ws && socket.readyState === WS_OPEN) {
          try { socket.send(JSON.stringify({ type: "ping" })); } catch { /* ignore */ }
        }
      }, KEEPALIVE_PING_MS);
      pingTimer.unref?.();
    });

    socket.addEventListener("message", (event) => {
      if (settled || socket !== ws) return;
      let msg: ServerSignalMessage;
      try { msg = JSON.parse(String(event.data)) as ServerSignalMessage; }
      catch { fail(new Error("invalid signaling message")); return; }

      if (msg.type === "pong") {
        pongTimer = clearTimer(pongTimer);
        return;
      }
      if (msg.type === "authed") {
        wsAuthed = true;
        if (!options.iceServersOverride && msg.ice_servers?.length) {
          effectiveIceServers = msg.ice_servers;
        }
        if (!pc && !manifest && currentGeneration === 0 && !waitingForResumedManifest) {
          createPeerConnection(effectiveIceServers, 0);
        }
        return;
      }
      if (msg.type === "peer_disconnected") {
        counterpartPresent = false;
        return;
      }
      if (msg.type === "host_ready") {
        counterpartPresent = true;
        if (pendingPcResetGeneration !== null) {
          const targetGen = pendingPcResetGeneration;
          pendingPcResetGeneration = null;
          void sendSignal({ kind: "pc_reset_request", generation: targetGen });
        } else if (pendingIceRestartRequest) {
          pendingIceRestartRequest = false;
          void sendSignal({ kind: "ice_restart_request" });
        }
        return;
      }
      if (msg.type === "peer_left") {
        fail(new Error("Sender disconnected before connecting"));
        return;
      }
      if (msg.type === "signal" && msg.from === "host" && typeof msg.seq === "number" && msg.iv && msg.ct) {
        const envelope: P2PEncryptedSignal = { seq: msg.seq, iv: msg.iv, ct: msg.ct };
        signalChain = signalChain.then(async () => {
          if (settled) return;
          if (envelope.seq <= lastHostSeq) throw new Error("replayed signaling message");
          const payload = await decryptP2PSignal<SignalPayload>(envelope, signalKey, roomId, "host");
          lastHostSeq = envelope.seq;

          if (payload.kind === "pc_reset") {
            if (
              !Number.isSafeInteger(payload.generation) ||
              payload.generation <= currentGeneration ||
              payload.generation > MAX_RESUME_ATTEMPTS
            ) {
              throw new Error("invalid pc_reset generation");
            }
            iceGraceTimer = clearTimer(iceGraceTimer);
            startRecoveryDeadline();
            detachCurrentPeerConnection();
            currentGeneration = payload.generation;
            remoteDescSet = false;
            pendingIce.length = 0;
            waitingForResumedManifest = manifest !== null;
            pendingIceRestartRequest = false;
            pendingPcResetGeneration = null;
            createPeerConnection(effectiveIceServers, currentGeneration);
            return;
          }

          if (payload.kind !== "sdp" && payload.kind !== "ice") return;
          const sigGen = payload.generation ?? 0;
          if (sigGen !== currentGeneration) return;
          const peerConn = pc ?? createPeerConnection(effectiveIceServers, currentGeneration);
          if (payload.kind === "sdp") {
            await peerConn.setRemoteDescription(payload.description);
            remoteDescSet = true;
            for (const cand of pendingIce.splice(0)) {
              await peerConn.addIceCandidate(cand).catch(() => {});
            }
            const answer = await peerConn.createAnswer();
            await peerConn.setLocalDescription(answer);
            if (peerConn.localDescription) {
              await sendSignal({
                kind: "sdp",
                description: { type: peerConn.localDescription.type, sdp: peerConn.localDescription.sdp },
                ...(currentGeneration > 0 ? { generation: currentGeneration } : {}),
              });
            }
          } else if (payload.kind === "ice") {
            if (remoteDescSet) await peerConn.addIceCandidate(payload.candidate).catch(() => {});
            else pendingIce.push(payload.candidate);
          }
        }).catch(fail);
      }
    });

    socket.addEventListener("error", () => {
      if (socket !== ws) return;
      if (!canReconnectSocket() && !isChannelHealthy(dc, pc)) {
        fail(new Error("P2P signaling connection failed"));
      }
    });

    socket.addEventListener("close", (closeEvent) => {
      if (socket !== ws) return;
      clearKeepalive();
      wsAuthed = false;
      counterpartPresent = false;
      const code = closeEvent?.code;
      const reason = closeEvent?.reason;
      if (code === 4001) {
        permanentlyClosed = true;
        if (!settled) fail(new Error("Sender disconnected before connecting"));
        return;
      }
      if (code === 1000 && (reason === "connected" || reason === "done") && channelOpened) {
        permanentlyClosed = true;
        return;
      }
      if (typeof code === "number" && TERMINAL_WS_CLOSE_CODES.has(code)) {
        permanentlyClosed = true;
        if (!settled && !isChannelHealthy(dc, pc)) {
          fail(new Error("P2P signaling room closed before connecting"));
        }
        return;
      }
      if (!settled) {
        if (canReconnectSocket()) {
          scheduleReconnect();
        } else if (!isChannelHealthy(dc, pc)) {
          fail(new Error("P2P signaling room closed before connecting"));
        }
      }
    });
  };

  connectSocket();
  return donePromise;
}
