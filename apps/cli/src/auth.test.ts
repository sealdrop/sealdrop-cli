import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stderr } from "node:process";
import { ApiClient } from "./api.js";
import { AuthorizationError } from "./errors.js";
import { getUploadGrant, shouldOpenBrowser } from "./auth.js";
import { parseAuthTimeout } from "./send.js";

describe("shouldOpenBrowser", () => {
  it("respects --no-browser and headless environments", () => {
    expect(shouldOpenBrowser(true, {}, "darwin")).toBe(false);
    expect(shouldOpenBrowser(false, { CI: "true" }, "darwin")).toBe(false);
    expect(shouldOpenBrowser(false, { SSH_TTY: "/dev/pts/0" }, "darwin")).toBe(false);
    expect(shouldOpenBrowser(false, {}, "linux")).toBe(false);
    expect(shouldOpenBrowser(false, { DISPLAY: ":0" }, "linux")).toBe(true);
    expect(shouldOpenBrowser(false, {}, "darwin")).toBe(true);
  });
});

describe("parseAuthTimeout", () => {
  it("defaults to 300 seconds and validates the range", () => {
    expect(parseAuthTimeout(undefined)).toBe(300);
    expect(parseAuthTimeout("60")).toBe(60);
    expect(() => parseAuthTimeout("0")).toThrow("--auth-timeout");
    expect(() => parseAuthTimeout("abc")).toThrow("--auth-timeout");
    expect(() => parseAuthTimeout("3601")).toThrow("--auth-timeout");
  });
});

describe("headless upload authorization", () => {
  afterEach(() => vi.restoreAllMocks());

  it("writes the authorization URL file and emits a JSON stderr event", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-auth-"));
    const urlFile = join(dir, "auth-url.txt");
    try {
      vi.stubGlobal("fetch", vi.fn(async (input: string | URL | Request) => {
        const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
        if (url.pathname === "/api/cli/config") {
          return Response.json({ upload_authorization_required: true, verification_url: "https://example.test/cli/authorize" });
        }
        if (url.pathname === "/api/cli/upload-authorizations/status") {
          return Response.json({ status: "approved", grant_id: "grant-1", expires_at: "2030-01-01T00:00:00.000Z" });
        }
        return Response.json({ error: "not found" }, { status: 404 });
      }));
      let stderrText = "";
      vi.spyOn(stderr, "write").mockImplementation(((chunk: string | Uint8Array) => {
        stderrText += typeof chunk === "string" ? chunk : new TextDecoder().decode(chunk);
        return true;
      }) as typeof stderr.write);

      const grant = await getUploadGrant(new ApiClient("https://example.test"), 1024, "open-once", {
        json: true,
        noBrowser: true,
        authTimeoutSeconds: 5,
        authUrlFile: urlFile,
        pollIntervalMs: 1,
      });
      expect(grant).toEqual({ id: "grant-1", secret: expect.any(String) });
      const event = JSON.parse(stderrText.trim()) as { event: string; url: string; browserOpened: boolean };
      expect(event.event).toBe("authorization_required");
      expect(event.url).toContain("https://example.test/cli/authorize?");
      expect(event.url).toContain("request_nonce=");
      expect(event.browserOpened).toBe(false);
      expect((await readFile(urlFile, "utf8")).trim()).toBe(event.url);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("throws an authorization timeout error with exit code 3", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: string | URL | Request) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      if (url.pathname === "/api/cli/config") {
        return Response.json({ upload_authorization_required: true, verification_url: "https://example.test/cli/authorize" });
      }
      return Response.json({ status: "pending" });
    }));
    vi.spyOn(stderr, "write").mockImplementation(() => true);
    const promise = getUploadGrant(new ApiClient("https://example.test"), 10, "open-once", {
      json: true,
      noBrowser: true,
      authTimeoutSeconds: 0.01,
      pollIntervalMs: 1,
    });
    await expect(promise).rejects.toBeInstanceOf(AuthorizationError);
    await expect(promise).rejects.toMatchObject({ code: "authorization_timeout", exitCode: 3 });
  });
});
