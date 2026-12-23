import { describe, expect, it } from "vitest";
import { safeErrorForLog } from "./logging.js";

describe("safeErrorForLog", () => {
  it("redacts credentials from error names and messages", () => {
    const error = new Error(
      "failed Authorization: Bearer super-secret bearer two-secret " +
      "sdt_v1_abcdefghijklmnopqrstuvwxyz " +
      "sdp_v1.eyJ2IjoxfQ.abcdef1234567890 " +
      "X-CLI-Device-Secret: device-secret " +
      "X-CLI-Upload-Grant: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa " +
      "X-Delete-Token: delete-secret " +
      "X-SealDrop-Plus-Token: plus-header-secret " +
      "X-StoreKit-Transaction-JWS: storekit-jws-secret " +
      "turnstile_token: turnstile-secret " +
      "host_token: p2p-host-secret " +
      "\"join_token\":\"p2p-join-secret\" " +
      "\"credential\":\"turn-cred-secret\"",
    );
    error.name = "Bearer name-secret";

    const safe = safeErrorForLog(error);
    const serialized = JSON.stringify(safe);
    for (const secret of [
      "super-secret",
      "two-secret",
      "abcdefghijklmnopqrstuvwxyz",
      "eyJ2IjoxfQ",
      "abcdef1234567890",
      "device-secret",
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "delete-secret",
      "plus-header-secret",
      "storekit-jws-secret",
      "turnstile-secret",
      "p2p-host-secret",
      "p2p-join-secret",
      "turn-cred-secret",
      "name-secret",
    ]) {
      expect(serialized).not.toContain(secret);
    }
    expect(safe.message).toContain("[redacted]");
    expect(safe.name).toContain("[redacted]");
  });

  it("does not serialize arbitrary error properties, causes, or stacks", () => {
    const cause = new Error("cause-secret");
    const error = Object.assign(new Error("short message"), {
      cause,
      headers: { authorization: "Bearer header-secret", "x-cli-device-secret": "header-device-secret" },
      request: { body: "body-secret" },
    });

    const serialized = JSON.stringify(safeErrorForLog(error));
    for (const secret of ["header-secret", "header-device-secret", "body-secret", "cause-secret"]) {
      expect(serialized).not.toContain(secret);
    }
    expect(serialized).not.toContain("stack");
  });

  it("returns a fixed summary for non-Error values", () => {
    expect(safeErrorForLog({ authorization: "Bearer secret" })).toEqual({
      name: "UnknownError",
      message: "non-error value",
    });
    expect(safeErrorForLog("raw string secret")).toEqual({
      name: "UnknownError",
      message: "non-error value",
    });
  });

  it("bounds field lengths", () => {
    const error = new Error("x".repeat(800));
    error.name = "n".repeat(200);
    const safe = safeErrorForLog(error);
    expect(safe.name.length).toBeLessThanOrEqual(100);
    expect(safe.message.length).toBeLessThanOrEqual(500);
  });
});
