import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, buildApiError, formatRetryWait, retry } from "./api.js";
import { AuthorizationError, IntegrityError, UsageError, normalizeError, reportCliError } from "./errors.js";

describe("CLI error exit codes", () => {
  afterEach(() => {
    process.exitCode = undefined;
    vi.restoreAllMocks();
  });

  it("maps error classes to documented exit codes", () => {
    expect(normalizeError(new UsageError("bad flag"))).toEqual({ code: "usage_error", message: "bad flag", exitCode: 2 });
    expect(normalizeError(new AuthorizationError("timed out"))).toEqual({ code: "authorization_timeout", message: "timed out", exitCode: 3 });
    expect(normalizeError(new ApiError(503, "server unavailable"))).toEqual({
      code: "api_error", message: "server unavailable", exitCode: 4, status: 503,
    });
    expect(normalizeError(new IntegrityError("digest mismatch"))).toEqual({
      code: "integrity_error", message: "digest mismatch", exitCode: 5,
    });
    expect(normalizeError(new Error("boom"))).toEqual({ code: "error", message: "boom", exitCode: 1 });
  });

  it("prints a JSON error envelope on stdout when --json is present", () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const code = reportCliError(new IntegrityError("integrity failed"), ["download", "url", "--json"]);
    expect(code).toBe(5);
    expect(process.exitCode).toBe(5);
    expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toEqual({
      error: { code: "integrity_error", message: "integrity failed", exitCode: 5 },
    });
  });

  it("prints a human error on stderr without --json", () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    const code = reportCliError(new UsageError("missing file"), ["send"]);
    expect(code).toBe(2);
    expect(error).toHaveBeenCalledWith("sealdrop: missing file");
  });

  it("parses Worker 413, 429 (with Retry-After), and 503 JSON errors cleanly", async () => {
    const err413 = await buildApiError(
      Response.json({ error: "file_too_large_free_tier" }, { status: 413 }),
      "fallback 413",
    );
    expect(err413.status).toBe(413);
    expect(err413.serverError).toBe("file_too_large_free_tier");
    expect(err413.message).toContain("2 GB free upload limit");
    expect(err413.message).toContain("https://sealdrop.io/apps");

    const err429 = await buildApiError(
      new Response(JSON.stringify({ error: "rate_limit_exceeded" }), {
        status: 429,
        headers: { "Content-Type": "application/json", "Retry-After": "125" },
      }),
      "fallback 429",
    );
    expect(err429.status).toBe(429);
    expect(err429.serverError).toBe("rate_limit_exceeded");
    expect(err429.retryAfterSeconds).toBe(125);
    expect(err429.message).toContain("3m");
    expect(formatRetryWait(45)).toBe("45s");

    const err503 = await buildApiError(
      Response.json({ error: "storage_capacity_reached" }, { status: 503 }),
      "fallback 503",
    );
    expect(err503.status).toBe(503);
    expect(err503.message).toContain("storage capacity reached");
  });

  it("does not retry quota-exhausted 429 rate_limit_exceeded errors", async () => {
    let calls = 0;
    await expect(
      retry(async () => {
        calls += 1;
        throw new ApiError(429, "limit reached", { serverError: "rate_limit_exceeded", retryAfterSeconds: 600 });
      }, 3),
    ).rejects.toMatchObject({ status: 429, serverError: "rate_limit_exceeded" });
    expect(calls).toBe(1);
  });
});
