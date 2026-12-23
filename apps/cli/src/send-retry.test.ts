import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sendCommand } from "./send.js";
import { limitsCommand } from "./other-commands.js";

describe("CLI completion retry safety", () => {
  const dirs: string[] = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    await Promise.all(dirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
  });

  async function createInput(): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-cli-retry-"));
    dirs.push(dir);
    const input = join(dir, "input.bin");
    await writeFile(input, Buffer.from("encrypted retry test payload"));
    return input;
  }

  it("does not delete the upload when a retried completion succeeds idempotently", async () => {
    const input = await createInput();
    let completeAttempts = 0;
    let deleteCalled = false;

    vi.stubGlobal("fetch", vi.fn(async (request: string | URL | Request, init?: RequestInit) => {
      const url = new URL(typeof request === "string" ? request : request instanceof URL ? request.href : request.url);
      const method = init?.method ?? "GET";
      if (url.pathname === "/api/cli/config") {
        return Response.json({ upload_authorization_required: false, verification_url: "" });
      }
      if (url.pathname === "/api/send/init") {
        return Response.json({
          file_id: "retry-file",
          expires_at: "2030-01-01T00:00:00.000Z",
          delete_token: "delete-secret",
        }, { status: 201 });
      }
      if (url.pathname === "/api/send/retry-file/upload-status") {
        return Response.json({ part_count: 1, uploaded_parts: [] });
      }
      if (url.pathname === "/api/send/retry-file/part/0" && method === "PUT") {
        return Response.json({ ok: true });
      }
      if (url.pathname === "/api/send/retry-file/complete" && method === "PUT") {
        completeAttempts += 1;
        if (completeAttempts === 1) {
          // Simulate a completed upload whose first response was lost.
          throw new Error("socket closed after completion");
        }
        return Response.json({ ok: true, already_complete: true });
      }
      if (url.pathname === "/api/send/retry-file" && method === "DELETE") {
        deleteCalled = true;
        return Response.json({ ok: true });
      }
      return Response.json({ error: "not found" }, { status: 404 });
    }));
    vi.spyOn(console, "log").mockImplementation(() => {});

    await sendCommand(input, {
      positionals: [],
      options: { server: "https://example.test", json: true },
    });
    expect(completeAttempts).toBe(2);
    expect(deleteCalled).toBe(false);
  }, 10_000);

  it("does not auto-delete after an ambiguous completion failure", async () => {
    const input = await createInput();
    let deleteCalled = false;

    vi.stubGlobal("fetch", vi.fn(async (request: string | URL | Request, init?: RequestInit) => {
      const url = new URL(typeof request === "string" ? request : request instanceof URL ? request.href : request.url);
      const method = init?.method ?? "GET";
      if (url.pathname === "/api/cli/config") {
        return Response.json({ upload_authorization_required: false, verification_url: "" });
      }
      if (url.pathname === "/api/send/init") {
        return Response.json({
          file_id: "retry-fail",
          expires_at: "2030-01-01T00:00:00.000Z",
          delete_token: "delete-secret",
        }, { status: 201 });
      }
      if (url.pathname === "/api/send/retry-fail/upload-status") {
        return Response.json({ part_count: 1, uploaded_parts: [] });
      }
      if (url.pathname === "/api/send/retry-fail/part/0" && method === "PUT") {
        return Response.json({ ok: true });
      }
      if (url.pathname === "/api/send/retry-fail/complete" && method === "PUT") {
        return Response.json({ error: "internal error" }, { status: 500 });
      }
      if (url.pathname === "/api/send/retry-fail" && method === "DELETE") {
        deleteCalled = true;
        return Response.json({ ok: true });
      }
      return Response.json({ error: "not found" }, { status: 404 });
    }));
    vi.spyOn(console, "log").mockImplementation(() => {});

    await expect(sendCommand(input, {
      positionals: [],
      options: { server: "https://example.test", json: true },
    })).rejects.toThrow();
    expect(deleteCalled).toBe(false);
  }, 10_000);

  it("fails fast before auth or /api/send/init when file exceeds server free limit", async () => {
    const input = await createInput();
    const fetchMock = vi.fn(async (request: string | URL | Request) => {
      const url = new URL(typeof request === "string" ? request : request instanceof URL ? request.href : request.url);
      if (url.pathname === "/api/cli/config") {
        return Response.json({
          upload_authorization_required: true,
          verification_url: "https://sealdrop.io/cli/authorize",
          max_file_size_bytes: 4,
        });
      }
      return Response.json({ error: "unexpected" }, { status: 500 });
    });
    vi.stubGlobal("fetch", fetchMock);

    await expect(sendCommand(input, {
      positionals: [],
      options: { server: "https://sealdrop.io", json: true, "no-browser": true },
    })).rejects.toMatchObject({ status: 413, serverError: "file_too_large_free_tier" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("outputs limits in JSON and falls back cleanly on 404 for older servers", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({
      free_max_file_size_bytes: 2_147_483_648,
      free_daily_upload_bytes: 10_737_418_240,
      free_hourly_upload_count: 25,
      plus_max_file_size_bytes: 26_843_545_600,
      plus_daily_upload_bytes: 107_374_182_400,
      plus_hourly_upload_count: 100,
      max_active_storage_bytes: null,
      hard_max_file_size_bytes: 214_748_364_800,
    })));
    await limitsCommand({ positionals: [], options: { server: "https://sealdrop.io", json: true } });
    expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toMatchObject({
      free_max_file_size_bytes: 2_147_483_648,
      plus_max_file_size_bytes: 26_843_545_600,
    });

    log.mockClear();
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ error: "not found" }, { status: 404 })));
    await limitsCommand({ positionals: [], options: { server: "https://old.example.test", json: false } });
    expect(log.mock.calls.some((args) => String(args[0]).includes("200 GiB"))).toBe(true);
  });
});
