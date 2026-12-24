import { describe, it, expect } from "vitest";
import { SendInitSchema, ReceiveInitSchema, ReceiveFileInitSchema, ProWaitlistSchema, CliUploadAuthorizationSchema, isCanonicalBase64UrlForBytes, normalizeInboxDomain, parseSealDropDnsTxtRecord, KEY_EXCHANGE_XWING_V1, KEY_EXCHANGE_P256_V1 } from "./schemas.js";
import { MAX_FILE_SIZE_BYTES } from "./limits.js";

const validSendInit = {
  size_bytes: 1024,
  expiry_preset: "open-once",
  encrypted_metadata: "abc123",
  metadata_iv: "iv1",
  file_iv: "iv2",
  chunk_count: 1,
  want_delete_link: false,
};

describe("SendInitSchema", () => {
  it("accepts valid input", () => {
    expect(SendInitSchema.safeParse(validSendInit).success).toBe(true);
  });

  it("rejects missing fields", () => {
    expect(SendInitSchema.safeParse({}).success).toBe(false);
    expect(SendInitSchema.safeParse({ size_bytes: 100 }).success).toBe(false);
  });

  it("rejects invalid expiry preset", () => {
    expect(SendInitSchema.safeParse({ ...validSendInit, expiry_preset: "invalid" }).success).toBe(false);
  });

  it("rejects file size > MAX_FILE_SIZE_BYTES", () => {
    expect(SendInitSchema.safeParse({ ...validSendInit, size_bytes: MAX_FILE_SIZE_BYTES + 1 }).success).toBe(false);
  });

  it("rejects zero or negative size", () => {
    expect(SendInitSchema.safeParse({ ...validSendInit, size_bytes: 0 }).success).toBe(false);
    expect(SendInitSchema.safeParse({ ...validSendInit, size_bytes: -1 }).success).toBe(false);
  });

  it("rejects empty encrypted_metadata", () => {
    expect(SendInitSchema.safeParse({ ...validSendInit, encrypted_metadata: "" }).success).toBe(false);
  });

  it("rejects an explicitly empty turnstile_token", () => {
    expect(SendInitSchema.safeParse({ ...validSendInit, turnstile_token: "" }).success).toBe(false);
    expect(SendInitSchema.safeParse({ ...validSendInit, turnstile_token: "token" }).success).toBe(true);
  });

  it("rejects chunk_count incompatible with declared size padding bounds", () => {
    expect(SendInitSchema.safeParse({ ...validSendInit, chunk_count: 2 }).success).toBe(false);
    expect(SendInitSchema.safeParse({ ...validSendInit, chunk_count: 0 }).success).toBe(false);
    expect(SendInitSchema.safeParse({
      ...validSendInit,
      size_bytes: 10 * 1024 * 1024 + 1,
      chunk_count: 2,
    }).success).toBe(true);
  });
});

const validReceiveInit = { public_key: "pubkey123", expiry_preset: "one-file" };

describe("ReceiveInitSchema", () => {
  it("accepts valid input", () => {
    expect(ReceiveInitSchema.safeParse(validReceiveInit).success).toBe(true);
  });

  it("rejects invalid expiry preset", () => {
    expect(ReceiveInitSchema.safeParse({ ...validReceiveInit, expiry_preset: "nope" }).success).toBe(false);
  });

  it("rejects empty public_key", () => {
    expect(ReceiveInitSchema.safeParse({ ...validReceiveInit, public_key: "" }).success).toBe(false);
  });

  it("rejects an explicitly empty turnstile_token", () => {
    expect(ReceiveInitSchema.safeParse({ ...validReceiveInit, turnstile_token: "" }).success).toBe(false);
  });
});

const validReceiveFileInit = {
  size_bytes: 512,
  encrypted_metadata: "meta",
  metadata_iv: "iv1",
  file_iv: "iv2",
  chunk_count: 1,
  wrapped_file_key: "wfk",
  ephemeral_public_key: "epk",
  wrapped_key_iv: "wkiv",
};

describe("ReceiveFileInitSchema", () => {
  it("accepts valid input", () => {
    expect(ReceiveFileInitSchema.safeParse(validReceiveFileInit).success).toBe(true);
  });

  it("rejects missing wrapped_file_key", () => {
    const { wrapped_file_key: _, ...rest } = validReceiveFileInit;
    expect(ReceiveFileInitSchema.safeParse(rest).success).toBe(false);
  });

  it("rejects file size > MAX_FILE_SIZE_BYTES", () => {
    expect(ReceiveFileInitSchema.safeParse({ ...validReceiveFileInit, size_bytes: MAX_FILE_SIZE_BYTES + 1 }).success).toBe(false);
  });

  it("rejects chunk_count incompatible with declared size", () => {
    expect(ReceiveFileInitSchema.safeParse({ ...validReceiveFileInit, chunk_count: 2 }).success).toBe(false);
  });
});

describe("ProWaitlistSchema", () => {
  const valid = {
    email: "ucetni@example.cz",
    role: "accountant",
    frequency: "monthly",
    language: "cs",
    source: "pro-page",
    contact_consent: true,
  };

  it("accepts a consented professional lead", () => {
    expect(ProWaitlistSchema.safeParse(valid).success).toBe(true);
    expect(ProWaitlistSchema.safeParse({ ...valid, language: "mk" }).success).toBe(true);
    for (const role of ["legal", "healthcare", "agency", "security-it"]) {
      expect(ProWaitlistSchema.safeParse({ ...valid, role }).success).toBe(true);
    }
    expect(ProWaitlistSchema.safeParse({ ...valid, role: "invalid-role" }).success).toBe(false);
  });

  it("requires explicit consent", () => {
    expect(ProWaitlistSchema.safeParse({ ...valid, contact_consent: false }).success).toBe(false);
    expect(ProWaitlistSchema.safeParse({ ...valid, contact_consent: undefined }).success).toBe(false);
  });

  it("rejects invalid email and campaign values", () => {
    expect(ProWaitlistSchema.safeParse({ ...valid, email: "not-email" }).success).toBe(false);
    expect(ProWaitlistSchema.safeParse({ ...valid, source: "personal-tracker" }).success).toBe(false);
  });

  it("rejects an explicitly empty turnstile_token", () => {
    expect(ProWaitlistSchema.safeParse({ ...valid, turnstile_token: "" }).success).toBe(false);
  });
});

describe("CliUploadAuthorizationSchema (p2p and receive grants)", () => {
  const base = {
    request_nonce: "A".repeat(43),
    secret_proof: "B".repeat(43),
  };

  it("accepts p2p grant only with size_bytes=1 and keeps SendInitSchema rejecting p2p", () => {
    expect(CliUploadAuthorizationSchema.safeParse({ ...base, expiry_preset: "p2p", size_bytes: 1 }).success).toBe(true);
    expect(CliUploadAuthorizationSchema.safeParse({ ...base, expiry_preset: "p2p", size_bytes: 100 }).success).toBe(false);
    expect(SendInitSchema.safeParse({
      size_bytes: 1,
      expiry_preset: "p2p",
      encrypted_metadata: "m",
      metadata_iv: "iv",
      file_iv: "fiv",
      chunk_count: 1,
    }).success).toBe(false);
  });

  it("accepts receive grant only with size_bytes=1 and keeps SendInitSchema rejecting receive", () => {
    expect(CliUploadAuthorizationSchema.safeParse({ ...base, expiry_preset: "receive", size_bytes: 1 }).success).toBe(true);
    expect(CliUploadAuthorizationSchema.safeParse({ ...base, expiry_preset: "receive", size_bytes: 100 }).success).toBe(false);
    expect(SendInitSchema.safeParse({
      size_bytes: 1,
      expiry_preset: "receive",
      encrypted_metadata: "m",
      metadata_iv: "iv",
      file_iv: "fiv",
      chunk_count: 1,
    }).success).toBe(false);
  });
});

const XWING_PUBLIC_KEY = "A".repeat(1621) + "A"; // 1216 bytes -> 1622 chars
const XWING_CIPHERTEXT = "A".repeat(1493) + "A"; // 1120 bytes -> 1494 chars
const WRAPPED_KEY_48 = "A".repeat(64);
const IV_12 = "A".repeat(16);

describe("canonical base64url validation", () => {
  it("accepts canonical encodings and rejects wrong lengths/trailing bits", () => {
    expect(isCanonicalBase64UrlForBytes(XWING_PUBLIC_KEY, 1216)).toBe(true);
    expect(isCanonicalBase64UrlForBytes(XWING_PUBLIC_KEY.slice(0, -1) + "B", 1216)).toBe(false);
    expect(isCanonicalBase64UrlForBytes(XWING_PUBLIC_KEY.slice(0, -1), 1216)).toBe(false);
    expect(isCanonicalBase64UrlForBytes("A".repeat(43), 32)).toBe(true);
    expect(isCanonicalBase64UrlForBytes("A".repeat(42) + "B", 32)).toBe(false);
    expect(isCanonicalBase64UrlForBytes("A".repeat(63) + "=", 48)).toBe(false);
  });
});

describe("receive protocol v2 schemas", () => {
  it("accepts a valid X-Wing receive init", () => {
    expect(ReceiveInitSchema.safeParse({
      ...validReceiveInit,
      key_exchange: KEY_EXCHANGE_XWING_V1,
      public_key: XWING_PUBLIC_KEY,
    }).success).toBe(true);
  });

  it("rejects a wrong-size or non-canonical X-Wing public key", () => {
    expect(ReceiveInitSchema.safeParse({
      ...validReceiveInit,
      key_exchange: KEY_EXCHANGE_XWING_V1,
      public_key: "A".repeat(122),
    }).success).toBe(false);
    expect(ReceiveInitSchema.safeParse({
      ...validReceiveInit,
      key_exchange: KEY_EXCHANGE_XWING_V1,
      public_key: XWING_PUBLIC_KEY.slice(0, -1) + "B",
    }).success).toBe(false);
  });

  it("keeps legacy P-256 requests working when key_exchange is omitted or explicit", () => {
    expect(ReceiveInitSchema.safeParse({ ...validReceiveInit, key_exchange: KEY_EXCHANGE_P256_V1 }).success).toBe(true);
    expect(ReceiveInitSchema.safeParse({ ...validReceiveInit, key_exchange: "unknown" }).success).toBe(false);
  });

  const xwingFileInit = {
    ...validReceiveFileInit,
    key_exchange: KEY_EXCHANGE_XWING_V1,
    wrapped_file_key: WRAPPED_KEY_48,
    wrapped_key_iv: IV_12,
    kem_ciphertext: XWING_CIPHERTEXT,
  };
  delete (xwingFileInit as { ephemeral_public_key?: string }).ephemeral_public_key;

  it("accepts a valid X-Wing file init", () => {
    expect(ReceiveFileInitSchema.safeParse(xwingFileInit).success).toBe(true);
  });

  it("rejects X-Wing file init missing ciphertext or carrying legacy fields", () => {
    expect(ReceiveFileInitSchema.safeParse({ ...xwingFileInit, kem_ciphertext: undefined }).success).toBe(false);
    expect(ReceiveFileInitSchema.safeParse({ ...xwingFileInit, kem_ciphertext: "A".repeat(100) }).success).toBe(false);
    expect(ReceiveFileInitSchema.safeParse({ ...xwingFileInit, ephemeral_public_key: "epk" }).success).toBe(false);
    expect(ReceiveFileInitSchema.safeParse({ ...xwingFileInit, wrapped_file_key: "short" }).success).toBe(false);
    expect(ReceiveFileInitSchema.safeParse({ ...xwingFileInit, wrapped_key_iv: "short" }).success).toBe(false);
  });

  it("keeps legacy P-256 file init working", () => {
    expect(ReceiveFileInitSchema.safeParse(validReceiveFileInit).success).toBe(true);
    expect(ReceiveFileInitSchema.safeParse({ ...validReceiveFileInit, key_exchange: KEY_EXCHANGE_P256_V1 }).success).toBe(true);
    expect(ReceiveFileInitSchema.safeParse({ ...validReceiveFileInit, key_exchange: KEY_EXCHANGE_P256_V1, kem_ciphertext: XWING_CIPHERTEXT }).success).toBe(false);
  });
});

describe("Personal Sealed Inbox DNS helpers", () => {
  it("normalizes valid domains and rejects local/SSRF/IP inputs", () => {
    expect(normalizeInboxDomain(" @Example.COM. ")).toBe("example.com");
    expect(normalizeInboxDomain("drop.sub.example.org")).toBe("drop.sub.example.org");
    expect(normalizeInboxDomain("localhost")).toBeNull();
    expect(normalizeInboxDomain("box.local")).toBeNull();
    expect(normalizeInboxDomain("api.internal")).toBeNull();
    expect(normalizeInboxDomain("127.0.0.1")).toBeNull();
    expect(normalizeInboxDomain("::1")).toBeNull();
    expect(normalizeInboxDomain("not_a_domain")).toBeNull();
    expect(normalizeInboxDomain("bad..example.com")).toBeNull();
  });

  it("parses single- and multi-chunk quoted _sealdrop TXT records", () => {
    const id = "0123456789abcdef0123456789abcdef";
    const fp = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    expect(parseSealDropDnsTxtRecord(`"v=sealdrop1; inbox=${id}; fp=${fp}"`)).toEqual({
      inboxId: id,
      fingerprint: fp,
    });
    expect(parseSealDropDnsTxtRecord(`"v=sealdrop1; inbox=${id};" " fp=${fp}; host=Drop.Example.COM."`)).toEqual({
      inboxId: id,
      fingerprint: fp,
      host: "drop.example.com",
    });
    expect(parseSealDropDnsTxtRecord(`"v=sealdrop2; inbox=${id}; fp=${fp}"`)).toBeNull();
    expect(parseSealDropDnsTxtRecord(`"v=sealdrop1; inbox=bad; fp=${fp}"`)).toBeNull();
    expect(parseSealDropDnsTxtRecord(`"v=sealdrop1; inbox=${id}; fp=short"`)).toBeNull();
    expect(parseSealDropDnsTxtRecord(`"v=sealdrop1; inbox=${id}; fp=${fp}; host=localhost"`)).toBeNull();
  });
});
