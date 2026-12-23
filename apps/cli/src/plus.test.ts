import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "./api.js";
import { getUploadGrant } from "./auth.js";
import { clearPlusToken, loadPlusToken, plusConfigPath, savePlusToken } from "./plus-store.js";
import { plusCommand } from "./other-commands.js";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("plus token store and CLI command", () => {
  it("saves with 0600 mode, prefers SEALDROP_PLUS_TOKEN env var, and clears cleanly", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-plus-test-"));
    const prevXdg = process.env["XDG_CONFIG_HOME"];
    const prevEnv = process.env["SEALDROP_PLUS_TOKEN"];
    try {
      const env = { XDG_CONFIG_HOME: dir };
      const token = "sdp_v1.eyJ2IjoxfQ.abcdef123456";
      const path = await savePlusToken(token, env);
      expect(path).toBe(plusConfigPath(env));
      const info = await stat(path);
      if (process.platform !== "win32") {
        expect(info.mode & 0o777).toBe(0o600);
      }
      expect(await loadPlusToken(env)).toBe(token);

      const envToken = "sdp_v1.eyJ2IjoyfQ.envsig123456";
      expect(await loadPlusToken({ ...env, SEALDROP_PLUS_TOKEN: envToken })).toBe(envToken);

      expect(await clearPlusToken(env)).toBe(true);
      expect(await loadPlusToken(env)).toBeUndefined();
      expect(await clearPlusToken(env)).toBe(false);
    } finally {
      if (prevXdg === undefined) delete process.env["XDG_CONFIG_HOME"];
      else process.env["XDG_CONFIG_HOME"] = prevXdg;
      if (prevEnv === undefined) delete process.env["SEALDROP_PLUS_TOKEN"];
      else process.env["SEALDROP_PLUS_TOKEN"] = prevEnv;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("activates, checks status, clears, and rejects invalid tokens", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-plus-cmd-"));
    const prevXdg = process.env["XDG_CONFIG_HOME"];
    const prevEnv = process.env["SEALDROP_PLUS_TOKEN"];
    process.env["XDG_CONFIG_HOME"] = dir;
    delete process.env["SEALDROP_PLUS_TOKEN"];
    try {
      const token = "sdp_v1.eyJ2IjoxfQ.abcdef123456";
      const fetchMock = vi.fn().mockImplementation(async () => new Response(JSON.stringify({
        active: true,
        source: "token",
        plan: "plus_monthly",
        expires_at: "2027-01-23T00:00:00.000Z",
        limits: { max_file_size_bytes: 25 * 1024 * 1024 * 1024, daily_upload_bytes: 100 * 1024 * 1024 * 1024, hourly_upload_count: 100 },
      }), { status: 200, headers: { "Content-Type": "application/json" } }));
      vi.stubGlobal("fetch", fetchMock);
      const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

      await expect(plusCommand("activate", "bad-token", { positionals: [], options: {} })).rejects.toThrow(/sdp_v1/);

      await plusCommand("activate", token, { positionals: [], options: { server: "https://sealdrop.io" } });
      expect(fetchMock).toHaveBeenCalledWith(
        "https://sealdrop.io/api/plus/status",
        expect.objectContaining({ headers: expect.objectContaining({ "X-SealDrop-Plus-Token": token }) }),
      );
      expect(await loadPlusToken()).toBe(token);

      logSpy.mockClear();
      await plusCommand("status", undefined, { positionals: [], options: { server: "https://sealdrop.io", json: true } });
      expect(JSON.parse(String(logSpy.mock.calls[0]?.[0]))).toEqual(expect.objectContaining({ configured: true, active: true }));

      logSpy.mockClear();
      await plusCommand("clear", undefined, { positionals: [], options: { json: true } });
      expect(JSON.parse(String(logSpy.mock.calls[0]?.[0]))).toEqual({ removed: true });
    } finally {
      if (prevXdg === undefined) delete process.env["XDG_CONFIG_HOME"];
      else process.env["XDG_CONFIG_HOME"] = prevXdg;
      if (prevEnv === undefined) delete process.env["SEALDROP_PLUS_TOKEN"];
      else process.env["SEALDROP_PLUS_TOKEN"] = prevEnv;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("omits #plus= from browser auth URL for <= free limit uploads and includes it for > free limit", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-plus-auth-"));
    try {
      const plusToken = "sdp_v1.eyJ2IjoxfQ.abcdef123456";
      const authUrlFile = join(dir, "auth-url.txt");
      const mockApi = {
        config: vi.fn().mockResolvedValue({
          upload_authorization_required: true,
          verification_url: "https://sealdrop.io/cli/authorize",
          free_max_file_size_bytes: 2 * 1024 * 1024 * 1024,
          max_file_size_bytes: 25 * 1024 * 1024 * 1024,
          plus_active: true,
        }),
        authorizeStatus: vi.fn().mockResolvedValue({ status: "approved", grant_id: "g1", expires_at: "2027-01-01T00:00:00Z" }),
      } as unknown as ApiClient;

      vi.spyOn(process.stderr, "write").mockImplementation(() => true);

      await getUploadGrant(mockApi, 1024, "open-once", {
        json: true, noBrowser: true, authTimeoutSeconds: 10, authUrlFile, plusToken, pollIntervalMs: 1,
      });
      const smallUrl = (await readFile(authUrlFile, "utf8")).trim();
      expect(smallUrl).not.toContain("#plus=");

      await getUploadGrant(mockApi, 3 * 1024 * 1024 * 1024, "open-once", {
        json: true, noBrowser: true, authTimeoutSeconds: 10, authUrlFile, plusToken, pollIntervalMs: 1,
      });
      const largeUrl = (await readFile(authUrlFile, "utf8")).trim();
      expect(largeUrl).toContain(`#plus=${encodeURIComponent(plusToken)}`);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
