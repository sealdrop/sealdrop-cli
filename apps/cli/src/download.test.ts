import { describe, expect, it } from "vitest";
import { parseShareUrl } from "./download.js";
import { parseSealDropUrl } from "./other-commands.js";

describe("parseShareUrl", () => {
  it("extracts a send file id without exposing the fragment", () => {
    const parsed = parseShareUrl("https://sealdrop.io/s/abc123#key=secret");
    expect(parsed.fileId).toBe("abc123");
    expect(parsed.url.hash).toBe("#key=secret");
  });

  it("rejects non-send routes", () => {
    expect(() => parseShareUrl("https://sealdrop.io/r/abc#privateKey=x")).toThrow();
  });
});

describe("parseSealDropUrl", () => {
  it("accepts send, delete, drop, and owner URLs", () => {
    expect(parseSealDropUrl("https://sealdrop.io/s/abc123#key=k").pathname).toBe("/s/abc123");
    expect(parseSealDropUrl("https://sealdrop.io/s/abc123/delete#token=t").pathname).toBe("/s/abc123/delete");
    expect(parseSealDropUrl("https://sealdrop.io/r/drop99").pathname).toBe("/r/drop99");
    expect(parseSealDropUrl("https://sealdrop.io/r/drop99/owner#privateKey=p").pathname).toBe("/r/drop99/owner");
  });

  it("rejects non-SealDrop routes and unsupported schemes", () => {
    expect(() => parseSealDropUrl("https://sealdrop.io/privacy")).toThrow();
    expect(() => parseSealDropUrl("javascript:alert(1)")).toThrow();
    expect(() => parseSealDropUrl("not a url")).toThrow();
  });
});
