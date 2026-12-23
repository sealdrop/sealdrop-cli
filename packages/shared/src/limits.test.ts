import { describe, expect, it } from "vitest";
import { TRANSPORT_CHUNKS_PER_PART } from "./limits.js";

describe("transport part layout", () => {
  it("matches the iOS transport chunk constant and part-index table", () => {
    expect(TRANSPORT_CHUNKS_PER_PART).toBe(8);

    const expectedPartCounts: Array<[number, number]> = [
      [1, 1],
      [4, 1],
      [8, 1],
      [9, 2],
      [16, 2],
      [25, 4],
    ];

    for (const [chunkCount, expectedPartCount] of expectedPartCounts) {
      // Mirrors partCount() in worker/local-api send and receive routes.
      const partCount = Math.ceil(chunkCount / TRANSPORT_CHUNKS_PER_PART);
      expect(partCount).toBe(expectedPartCount);
    }
  });
});
