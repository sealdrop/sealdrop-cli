import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  computePublicKeyFingerprint,
  generateInboxOwnerToken,
  generateOwnerKeyPairV2,
  buildInboxOwnerLink,
} from "@sealdrop/crypto";
import { inboxCommand, parseInboxOwnerTarget, parseInboxTarget, toCommand } from "./inbox.js";
import { parseSealDropUrl } from "./other-commands.js";

describe("CLI Personal Sealed Inbox", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("parses /to/:id, @domain.com, and /to/:id/owner URLs cleanly", () => {
    const id = "a".repeat(32);
    expect(parseInboxTarget(`https://sealdrop.io/to/${id}#fp=abc_123`, "https://sealdrop.io")).toEqual({
      kind: "id",
      origin: "https://sealdrop.io",
      inboxId: id,
      pinnedFingerprint: "abc_123",
    });
    expect(parseInboxTarget(id, "https://sealdrop.io")).toEqual({
      kind: "id",
      origin: "https://sealdrop.io",
      inboxId: id,
      pinnedFingerprint: null,
    });
    expect(parseInboxTarget("@Example.COM", "https://sealdrop.io")).toEqual({
      kind: "domain",
      origin: "https://sealdrop.io",
      domain: "example.com",
    });
    expect(parseInboxTarget("https://sealdrop.io/to/@example.com", "https://sealdrop.io")).toEqual({
      kind: "domain",
      origin: "https://sealdrop.io",
      domain: "example.com",
    });
    expect(parseInboxTarget("sealdrop://to/@example.com", "https://sealdrop.io")).toEqual({
      kind: "domain",
      origin: "https://sealdrop.io",
      domain: "example.com",
    });
    expect(parseInboxOwnerTarget(`https://sealdrop.io/to/${id}/owner#sk=xwing-v1.sec&ot=tok123`)).toEqual({
      origin: "https://sealdrop.io",
      inboxId: id,
      secretKey: "xwing-v1.sec",
      ownerToken: "tok123",
    });
    expect(() => parseInboxOwnerTarget(`https://sealdrop.io/to/${id}/owner#sk=only`)).toThrow();
    expect(parseSealDropUrl(`https://sealdrop.io/to/${id}`).pathname).toBe(`/to/${id}`);
    expect(parseSealDropUrl(`https://sealdrop.io/to/${id}/owner`).pathname).toBe(`/to/${id}/owner`);
  });

  it("blocks upload when #fp= fingerprint does not match server public key", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sd-inbox-"));
    const file = join(dir, "secret.txt");
    await writeFile(file, "hello");
    const kp = await generateOwnerKeyPairV2();
    const id = "b".repeat(32);
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith(`/api/inbox/${id}`)) {
        return new Response(JSON.stringify({
          inbox_id: id,
          display_name: "Alice",
          key_exchange: "xwing-v1",
          public_key: kp.publicKey,
          is_accepting: true,
          requires_pin: false,
          unavailable_reason: null,
          max_file_size_bytes: 1024 * 1024,
        }), { status: 200 });
      }
      throw new Error(`unexpected request: ${url}`);
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    try {
      await expect(
        toCommand(`https://sealdrop.io/to/${id}#fp=WRONG_FINGERPRINT`, file, { positionals: [], options: { json: true } }),
      ).rejects.toThrow(/fingerprint/i);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("round-trips upload via `to` and metadata decryption via `inbox list` with senderName, note, and PIN", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sd-inbox-"));
    const file = join(dir, "report.txt");
    await writeFile(file, "confidential payload");
    const kp = await generateOwnerKeyPairV2();
    const fp = await computePublicKeyFingerprint(kp.publicKey);
    const ownerToken = generateInboxOwnerToken();
    const id = "c".repeat(32);
    let storedInit: Record<string, unknown> | null = null;
    let sawPinHeader: string | null = null;

    globalThis.fetch = vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      if (url.endsWith("/api/cli/config")) {
        return new Response(JSON.stringify({ upload_authorization_required: false, verification_url: "" }), { status: 200 });
      }
      if (url.endsWith(`/api/inbox/${id}`) && !init?.method) {
        return new Response(JSON.stringify({
          inbox_id: id,
          display_name: "Voyo",
          key_exchange: "xwing-v1",
          public_key: kp.publicKey,
          is_accepting: true,
          requires_pin: true,
          unavailable_reason: null,
          max_file_size_bytes: 1024 * 1024,
        }), { status: 200 });
      }
      if (url.endsWith(`/api/inbox/${id}/files/init`)) {
        sawPinHeader = headers.get("x-inbox-pin");
        storedInit = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return new Response(JSON.stringify({ file_id: "d".repeat(32), expires_at: "2027-01-01T00:00:00Z" }), { status: 201 });
      }
      if (url.includes(`/files/${"d".repeat(32)}/part/0`)) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.endsWith(`/files/${"d".repeat(32)}/complete`)) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.endsWith(`/api/inbox/${id}/owner/files`)) {
        expect(headers.get("x-inbox-owner-token")).toBe(ownerToken);
        return new Response(JSON.stringify({
          inbox: {
            inbox_id: id,
            display_name: "Voyo",
            tier: "free",
            key_exchange: "xwing-v1",
            public_key: kp.publicKey,
            is_paused: false,
            auto_paused_reason: null,
            requires_pin: true,
            file_count: 1,
            storage_used_bytes: 20,
            max_files: 50,
            max_storage_bytes: 5 * 1024 ** 3,
            max_file_size_bytes: 2 * 1024 ** 3,
            file_ttl_days: 14,
            inactivity_days: 90,
            last_owner_seen_at: "2026-12-24T00:00:00Z",
            created_at: "2026-12-24T00:00:00Z",
          },
          files: [{
            file_id: "d".repeat(32),
            ...storedInit,
            created_at: "2026-12-24T00:00:00Z",
            expires_at: "2027-01-01T00:00:00Z",
          }],
        }), { status: 200 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    }) as unknown as typeof fetch;

    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line) => logs.push(String(line)));

    try {
      await toCommand(
        `https://sealdrop.io/to/${id}#fp=${fp}`,
        file,
        { positionals: [], options: { from: "Dana", note: "Q4 numbers", pin: "4821", "no-browser": true, json: true } },
      );
      expect(sawPinHeader).toBe("4821");

      const ownerUrl = buildInboxOwnerLink(id, kp.privateKeyFragment, ownerToken, "https://sealdrop.io");
      await inboxCommand("list", ownerUrl, { positionals: [], options: { json: true } });
      const listOutput = JSON.parse(logs[logs.length - 1]!) as { files: Array<{ filename: string; senderName: string; note: string }> };
      expect(listOutput.files[0]).toMatchObject({
        filename: "report.txt",
        senderName: "Dana",
        note: "Q4 numbers",
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("supports inbox create, pause, and burn with owner token headers", async () => {
    const id = "e".repeat(32);
    const seenMethods: string[] = [];
    globalThis.fetch = vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      seenMethods.push(`${init?.method ?? "GET"} ${url}`);
      if (url.endsWith("/api/cli/config")) {
        return new Response(JSON.stringify({ upload_authorization_required: false, verification_url: "" }), { status: 200 });
      }
      if (url.endsWith("/api/inbox/create")) {
        return new Response(JSON.stringify({
          inbox_id: id,
          tier: "free",
          max_files: 50,
          max_storage_bytes: 5 * 1024 ** 3,
          max_file_size_bytes: 2 * 1024 ** 3,
          file_ttl_days: 14,
          inactivity_days: 90,
          created_at: "2026-12-24T00:00:00Z",
          expires_after_inactivity_at: "2027-03-24T00:00:00Z",
        }), { status: 201 });
      }
      if (url.endsWith(`/api/inbox/${id}`) && init?.method === "PATCH") {
        return new Response(JSON.stringify({ inbox: { display_name: "CLI Box", is_paused: true } }), { status: 200 });
      }
      if (url.endsWith(`/api/inbox/${id}`) && init?.method === "DELETE") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      throw new Error(`unexpected: ${url}`);
    }) as unknown as typeof fetch;

    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line) => logs.push(String(line)));

    await inboxCommand("create", "CLI Box", { positionals: [], options: { "no-browser": true, json: true } });
    const created = JSON.parse(logs[0]!) as { publicUrl: string; ownerUrl: string };
    expect(created.publicUrl).toContain(`/to/${id}#fp=`);
    expect(created.ownerUrl).toContain(`/to/${id}/owner#sk=`);

    await inboxCommand("pause", created.ownerUrl, { positionals: [], options: { json: true } });
    await inboxCommand("burn", created.ownerUrl, { positionals: [], options: { yes: true, json: true } });
    expect(seenMethods.some((m) => m.startsWith("PATCH "))).toBe(true);
    expect(seenMethods.some((m) => m.startsWith("DELETE "))).toBe(true);
  });

  it("resolves @domain.com via /api/inbox/resolve-domain and aborts on fingerprint mismatch", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sd-dns-"));
    const file = join(dir, "doc.txt");
    await writeFile(file, "dns test");
    const kp = await generateOwnerKeyPairV2();
    const id = "f".repeat(32);

    globalThis.fetch = vi.fn(async (input: string | URL) => {
      const url = String(input);
      if (url.includes("/api/inbox/resolve-domain?domain=example.com")) {
        return new Response(JSON.stringify({
          domain: "example.com",
          inbox_id: id,
          fingerprint: "WRONG_FINGERPRINT_0000",
          display_name: "DNS Box",
          key_exchange: "xwing-v1",
          public_key: kp.publicKey,
          is_accepting: true,
          requires_pin: false,
          unavailable_reason: null,
          max_file_size_bytes: 1024 * 1024,
        }), { status: 200 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    }) as unknown as typeof fetch;

    try {
      await expect(
        toCommand("@example.com", file, { positionals: [], options: { "no-browser": true, json: true } }),
      ).rejects.toThrow(/fingerprint/i);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
