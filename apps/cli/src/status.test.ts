import { describe, expect, it, vi, afterEach } from "vitest";
import { parseDeleteUrl, statusCommand } from "./other-commands.js";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("sealdrop status command", () => {
  it("parses valid delete URLs and rejects invalid ones", () => {
    expect(parseDeleteUrl("https://sealdrop.io/s/abc123/delete#token=tokXYZ")).toEqual({
      fileId: "abc123",
      token: "tokXYZ",
      origin: "https://sealdrop.io",
    });
    expect(() => parseDeleteUrl("https://sealdrop.io/s/abc123#key=nope")).toThrow(/not a complete/);
    expect(() => parseDeleteUrl("not-a-url")).toThrow(/not a complete/);
  });

  it("prints text and JSON status output using X-Delete-Token header", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response(JSON.stringify({
      status: "downloaded",
      remaining_downloads: 0,
      storage_cleaned: true,
      expires_at: "2026-12-30T00:00:00.000Z",
    }), { status: 200, headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    await statusCommand("https://sealdrop.io/s/abc123/delete#token=tokXYZ", { positionals: [], options: {} });
    expect(fetchMock).toHaveBeenCalledWith(
      "https://sealdrop.io/api/send/abc123/status",
      expect.objectContaining({
        method: "GET",
        headers: expect.objectContaining({ "X-Delete-Token": "tokXYZ" }),
      }),
    );
    expect(logSpy.mock.calls.flat().join("\n")).toContain("downloaded");
    expect(logSpy.mock.calls.flat().join("\n")).toContain("yes");

    logSpy.mockClear();
    await statusCommand("https://sealdrop.io/s/abc123/delete#token=tokXYZ", { positionals: [], options: { json: true } });
    expect(JSON.parse(String(logSpy.mock.calls[0]?.[0]))).toEqual({
      fileId: "abc123",
      status: "downloaded",
      remaining_downloads: 0,
      storage_cleaned: true,
      expires_at: "2026-12-30T00:00:00.000Z",
    });
  });
});
