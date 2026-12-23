import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sendCommand } from "./send.js";
import { downloadCommand } from "./download.js";
import { handoffCommand, openCommand } from "./other-commands.js";

describe("CLI send/download compatibility", () => {
  const dirs: string[] = [];
  afterEach(async () => { vi.restoreAllMocks(); await Promise.all(dirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))); });

  it("round-trips an encrypted padded file through the HTTP API", async () => {
    let metadata: Record<string, unknown> = {};
    const parts = new Map<number, Uint8Array>();
    vi.stubGlobal("fetch", vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      if (url.pathname === "/api/cli/config") return Response.json({ upload_authorization_required: false, verification_url: "" });
      if (url.pathname === "/api/send/init") {
        metadata = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return Response.json({ file_id: "abc123", expires_at: "2030-01-01T00:00:00.000Z", delete_token: "delete-secret" }, { status: 201 });
      }
      if (url.pathname === "/api/send/abc123/upload-status") return Response.json({ part_count: 1, uploaded_parts: [] });
      const part = /^\/api\/send\/abc123\/part\/(\d+)$/.exec(url.pathname);
      if (part && init?.body) { parts.set(Number(part[1]), new Uint8Array(await new Response(init.body).arrayBuffer())); return Response.json({ ok: true }); }
      if (url.pathname === "/api/send/abc123/complete") return Response.json({ ok: true });
      if (url.pathname === "/api/send/abc123/metadata") return Response.json({ ...metadata, expires_at: "2030-01-01T00:00:00.000Z", remaining_downloads: -1 });
      if (url.pathname === "/api/send/abc123/blob") {
        const ordered = [...parts.entries()].sort(([a], [b]) => a - b).map(([, value]) => value);
        return new Response(new Blob(ordered.map((value) => value.buffer as ArrayBuffer)), { headers: { "Content-Type": "application/octet-stream" } });
      }
      return Response.json({ error: "not found" }, { status: 404 });
    }));
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-cli-")); dirs.push(dir);
    const input = join(dir, "input.bin"); const output = join(dir, "output.bin");
    const plaintext = Buffer.from("SealDrop CLI encrypted round trip\n".repeat(200));
    await writeFile(input, plaintext);
    let sendJson = "";
    vi.spyOn(console, "log").mockImplementation((value) => { sendJson = String(value); });
    await sendCommand(input, { positionals: [], options: { server: "https://example.test", json: true } });
    const shareUrl = (JSON.parse(sendJson) as { shareUrl: string }).shareUrl;
    vi.mocked(console.log).mockImplementation(() => {});
    await downloadCommand(shareUrl, { positionals: [], options: { output, json: true } });
    expect(await readFile(output)).toEqual(plaintext);
  }, 15_000);

  it("round-trips a handoff code with encrypted note via openCommand and consumes it", async () => {
    let metadata: Record<string, unknown> = {};
    const parts = new Map<number, Uint8Array>();
    let openLink: Record<string, unknown> | undefined;
    let consumed = false;
    vi.stubGlobal("fetch", vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      if (url.pathname === "/api/cli/config") return Response.json({ upload_authorization_required: false, verification_url: "" });
      if (url.pathname === "/api/send/init") {
        metadata = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return Response.json({ file_id: "note123", expires_at: "2030-01-01T00:00:00.000Z", delete_token: "delete-note" }, { status: 201 });
      }
      if (url.pathname === "/api/send/note123/upload-status") return Response.json({ part_count: 1, uploaded_parts: [] });
      const part = /^\/api\/send\/note123\/part\/(\d+)$/.exec(url.pathname);
      if (part && init?.body) { parts.set(Number(part[1]), new Uint8Array(await new Response(init.body).arrayBuffer())); return Response.json({ ok: true }); }
      if (url.pathname === "/api/send/note123/complete") return Response.json({ ok: true });
      if (url.pathname === "/api/open-links" && init?.method === "POST") {
        openLink = JSON.parse(String(init.body)) as Record<string, unknown>;
        return Response.json({ handoff_id: "A7KP2M", expires_at: "2030-01-01T00:10:00.000Z" }, { status: 201 });
      }
      if (url.pathname === "/api/open-links/A7KP2M" && (!init?.method || init.method === "GET")) {
        if (!openLink || consumed) return Response.json({ error: "not found" }, { status: 404 });
        return Response.json({ ...openLink, expires_at: "2030-01-01T00:10:00.000Z" });
      }
      if (url.pathname === "/api/open-links/A7KP2M/consume" && init?.method === "POST") {
        consumed = true;
        return new Response(null, { status: 204 });
      }
      if (url.pathname === "/api/send/note123/metadata") return Response.json({ ...metadata, expires_at: "2030-01-01T00:00:00.000Z", remaining_downloads: -1 });
      if (url.pathname === "/api/send/note123/blob") {
        const ordered = [...parts.entries()].sort(([a], [b]) => a - b).map(([, value]) => value);
        return new Response(new Blob(ordered.map((value) => value.buffer as ArrayBuffer)), { headers: { "Content-Type": "application/octet-stream" } });
      }
      return Response.json({ error: "not found" }, { status: 404 });
    }));
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-cli-handoff-")); dirs.push(dir);
    const input = join(dir, "memo.txt"); const output = join(dir, "memo-out.txt");
    const plaintext = Buffer.from("Handoff memo payload");
    await writeFile(input, plaintext);
    let sendJson = "";
    vi.spyOn(console, "log").mockImplementation((value) => { sendJson = String(value); });
    await sendCommand(input, { positionals: [], options: { server: "https://example.test", json: true, handoff: true, note: "Confidential memo" } });
    const handoffCode = (JSON.parse(sendJson) as { handoffCode: string }).handoffCode;
    let openJson = "";
    vi.mocked(console.log).mockImplementation((value) => { openJson = String(value); });
    await openCommand(handoffCode, { positionals: [], options: { server: "https://example.test", output, json: true } });
    const result = JSON.parse(openJson) as { integrity: string; note?: string };
    expect(result.integrity).toBe("verified");
    expect(result.note).toBe("Confidential memo");
    expect(consumed).toBe(true);
    expect(await readFile(output)).toEqual(plaintext);
  }, 15_000);

  it("handoffs and opens an owner URL without auto-downloading", async () => {
    let openLink: Record<string, unknown> | undefined;
    let consumed = false;
    vi.stubGlobal("fetch", vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      if (url.pathname === "/api/open-links" && init?.method === "POST") {
        openLink = JSON.parse(String(init.body)) as Record<string, unknown>;
        return Response.json({ handoff_id: "B8NQ3R", expires_at: "2030-01-01T00:10:00.000Z" }, { status: 201 });
      }
      if (url.pathname === "/api/open-links/B8NQ3R" && (!init?.method || init.method === "GET")) {
        if (!openLink || consumed) return Response.json({ error: "not found" }, { status: 404 });
        return Response.json({ ...openLink, expires_at: "2030-01-01T00:10:00.000Z" });
      }
      if (url.pathname === "/api/open-links/B8NQ3R/consume" && init?.method === "POST") {
        consumed = true;
        return new Response(null, { status: 204 });
      }
      return Response.json({ error: "not found" }, { status: 404 });
    }));
    const ownerUrl = "https://example.test/r/drop99/owner#privateKey=xwing-v1.seed";
    let handoffJson = "";
    vi.spyOn(console, "log").mockImplementation((value) => { handoffJson = String(value); });
    await handoffCommand(ownerUrl, { positionals: [], options: { server: "https://example.test", json: true } });
    const handoffCode = (JSON.parse(handoffJson) as { handoffCode: string }).handoffCode;
    let openJson = "";
    vi.mocked(console.log).mockImplementation((value) => { openJson = String(value); });
    await openCommand(handoffCode, { positionals: [], options: { server: "https://example.test", json: true } });
    expect(JSON.parse(openJson)).toEqual({ url: ownerUrl });
    expect(consumed).toBe(true);
  }, 15_000);
});
