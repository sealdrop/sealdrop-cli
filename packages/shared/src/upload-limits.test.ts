import { describe, expect, it } from "vitest";
import {
  CHUNK_SIZE_BYTES,
  GCM_TAG_BYTES,
  expectedPartCount,
  isValidUploadChunkCount,
  maxPartEncryptedBytes,
  maxTotalEncryptedBytes,
} from "./index.js";

const MAX_FILE = 200 * 1024 * 1024 * 1024;

describe("upload encrypted-size envelope", () => {
  it("validates chunk_count against padding outcomes", () => {
    expect(isValidUploadChunkCount(1024, 1)).toBe(true);
    expect(isValidUploadChunkCount(1024, 2)).toBe(false);

    const size = 10 * 1024 * 1024 + 1;
    expect(isValidUploadChunkCount(size, 1)).toBe(false);
    expect(isValidUploadChunkCount(size, 2)).toBe(true);
    expect(isValidUploadChunkCount(size, 5)).toBe(true);
    expect(isValidUploadChunkCount(size, 6)).toBe(false);

    expect(isValidUploadChunkCount(500_000_001, 103)).toBe(true);
    expect(isValidUploadChunkCount(500_000_001, 104)).toBe(false);

    expect(isValidUploadChunkCount(MAX_FILE, 20_480)).toBe(true);
    expect(isValidUploadChunkCount(MAX_FILE, 20_481)).toBe(false);
    expect(isValidUploadChunkCount(MAX_FILE + 1, 20_480)).toBe(false);
    expect(isValidUploadChunkCount(0, 1)).toBe(false);
    expect(isValidUploadChunkCount(1024, 0)).toBe(false);
  });

  it("computes exact per-part and total encrypted limits", () => {
    expect(expectedPartCount(1)).toBe(1);
    expect(expectedPartCount(9)).toBe(2);
    expect(expectedPartCount(25)).toBe(4);
    expect(maxPartEncryptedBytes(1, 0)).toBe(CHUNK_SIZE_BYTES + GCM_TAG_BYTES);
    expect(maxPartEncryptedBytes(9, 0)).toBe(8 * (CHUNK_SIZE_BYTES + GCM_TAG_BYTES));
    expect(maxPartEncryptedBytes(9, 1)).toBe(CHUNK_SIZE_BYTES + GCM_TAG_BYTES);
    expect(maxTotalEncryptedBytes(9)).toBe(9 * (CHUNK_SIZE_BYTES + GCM_TAG_BYTES));
    expect(Number.isSafeInteger(maxTotalEncryptedBytes(20_480))).toBe(true);
    expect(() => maxPartEncryptedBytes(9, 2)).toThrow();
    expect(() => maxPartEncryptedBytes(0, 0)).toThrow();
  });
});
