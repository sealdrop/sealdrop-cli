import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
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
    host?: MockSocket;
    peer?: MockSocket;
  }>();
  const observedSignals: Array<Record<string, unknown>> = [];

  class MockSocket implements MinimalWebSocket {
    readyState = 1;
    role?: "host" | "peer";
    private readonly roomId: string;
    private readonly listeners = new Map<string, Array<(event: { data: unknown }) => void>>();

    constructor(url: string) {
      const match = /\/api\/p2p\/rooms\/([a-f0-9]{32})\/ws$/.exec(new URL(url).pathname);
      if (!match?.[1]) throw new Error(`bad ws url: ${url}`);
      this.roomId = match[1];
      queueMicrotask(() => this.emit("open", { data: null }));
    }

    addEventListener(type: string, listener: (event: { data: unknown }) => void): void {
      const list = this.listeners.get(type) ?? [];
      list.push(listener);
      this.listeners.set(type, list);
    }

    private emit(type: string, event: { data: unknown }): void {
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

    close(_code?: number, _reason?: string): void {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.emit("close", { data: null });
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
});
