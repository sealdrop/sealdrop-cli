import { CHUNK_SIZE_BYTES, MAX_FILE_SIZE_BYTES, TRANSPORT_CHUNKS_PER_PART } from "./limits.js";

export const GCM_TAG_BYTES = 16;

const MiB = 1024 * 1024;
const MAXIMUM_PADDING_BUCKETS = [
  10_000_000,
  50_000_000,
  100_000_000,
  500_000_000,
  1_073_741_824,
] as const;

/** Matches packages/crypto/src/padding.ts enhancedPaddedSize. */
export function enhancedPaddedSize(fileSize: number): number {
  if (fileSize <= 0) return MiB;
  return Math.ceil(fileSize / MiB) * MiB;
}

/** Matches packages/crypto/src/padding.ts maximumPaddedSize. */
export function maximumPaddedSize(fileSize: number): number {
  for (const bucket of MAXIMUM_PADDING_BUCKETS) {
    if (fileSize <= bucket) return bucket;
  }
  return fileSize;
}

/**
 * Largest permitted padded/encrypted-plaintext size for a declared plaintext
 * size, bounded by the global file-size ceiling.
 */
export function maxAllowedPaddedSize(sizeBytes: number): number {
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0) return 0;
  const allowed = Math.max(
    sizeBytes,
    enhancedPaddedSize(sizeBytes),
    maximumPaddedSize(sizeBytes),
  );
  return Math.min(MAX_FILE_SIZE_BYTES, allowed);
}

export function minChunkCountForSize(sizeBytes: number): number {
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0) return 0;
  return Math.max(1, Math.ceil(sizeBytes / CHUNK_SIZE_BYTES));
}

export function maxChunkCountForSize(sizeBytes: number): number {
  const min = minChunkCountForSize(sizeBytes);
  if (min === 0) return 0;
  return Math.max(min, Math.ceil(maxAllowedPaddedSize(sizeBytes) / CHUNK_SIZE_BYTES));
}

export function isValidUploadChunkCount(sizeBytes: number, chunkCount: number): boolean {
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0 || sizeBytes > MAX_FILE_SIZE_BYTES) return false;
  if (!Number.isSafeInteger(chunkCount) || chunkCount <= 0) return false;
  return chunkCount >= minChunkCountForSize(sizeBytes) && chunkCount <= maxChunkCountForSize(sizeBytes);
}

export function expectedPartCount(chunkCount: number): number {
  if (!Number.isSafeInteger(chunkCount) || chunkCount <= 0) {
    throw new RangeError("invalid chunk count");
  }
  return Math.ceil(chunkCount / TRANSPORT_CHUNKS_PER_PART);
}

export function maxPartEncryptedBytes(chunkCount: number, partIndex: number): number {
  const partCount = expectedPartCount(chunkCount);
  if (!Number.isSafeInteger(partIndex) || partIndex < 0 || partIndex >= partCount) {
    throw new RangeError("invalid part index");
  }
  const chunksInPart = Math.min(
    TRANSPORT_CHUNKS_PER_PART,
    chunkCount - partIndex * TRANSPORT_CHUNKS_PER_PART,
  );
  return chunksInPart * (CHUNK_SIZE_BYTES + GCM_TAG_BYTES);
}

export function maxTotalEncryptedBytes(chunkCount: number): number {
  expectedPartCount(chunkCount);
  return chunkCount * (CHUNK_SIZE_BYTES + GCM_TAG_BYTES);
}
