import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "./api.js";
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
});
