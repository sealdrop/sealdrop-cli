import { z } from "zod";
import { MAX_FILE_SIZE_BYTES, CHUNK_SIZE_BYTES } from "./limits.js";
import { SEND_EXPIRY_PRESETS, RECEIVE_EXPIRY_PRESETS } from "./expiry.js";
import { isValidUploadChunkCount } from "./upload-limits.js";

const base64url = z.string().regex(/^[A-Za-z0-9_-]+$/, "must be base64url");

export const KEY_EXCHANGE_P256_V1 = "p256-v1" as const;
export const KEY_EXCHANGE_XWING_V1 = "xwing-v1" as const;
export const KEY_EXCHANGE_TYPES = [KEY_EXCHANGE_P256_V1, KEY_EXCHANGE_XWING_V1] as const;
export type KeyExchange = (typeof KEY_EXCHANGE_TYPES)[number];

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * True when `value` is a canonical, unpadded base64url encoding of exactly
 * `byteLength` bytes (including zero trailing bits in the final character).
 */
export function isCanonicalBase64UrlForBytes(value: string, byteLength: number): boolean {
  const expectedLength = Math.ceil((byteLength * 4) / 3);
  if (value.length !== expectedLength || !/^[A-Za-z0-9_-]+$/.test(value)) return false;
  const remainder = byteLength % 3;
  if (remainder === 0) return true;
  const last = BASE64URL_ALPHABET.indexOf(value[value.length - 1]!);
  return remainder === 1 ? (last & 0x0f) === 0 : (last & 0x03) === 0;
}

const XWING_PUBLIC_KEY_BYTES = 1216;
const XWING_CIPHERTEXT_BYTES = 1120;
const WRAPPED_KEY_BYTES = 48;
const WRAP_IV_BYTES = 12;

export const SendInitSchema = z
  .object({
    size_bytes: z.number().int().positive().max(MAX_FILE_SIZE_BYTES),
    expiry_preset: z.enum(SEND_EXPIRY_PRESETS),
    encrypted_metadata: z.string().min(1),
    metadata_iv: z.string().min(1),
    file_iv: z.string().min(1),
    chunk_count: z.number().int().positive(),
    want_delete_link: z.boolean().optional().default(false),
    turnstile_token: z.string().min(1).optional(),
  })
  .superRefine((value, ctx) => {
    if (!isValidUploadChunkCount(value.size_bytes, value.chunk_count)) {
      ctx.addIssue({
        code: "custom",
        path: ["chunk_count"],
        message: "chunk_count is incompatible with size_bytes",
      });
    }
  });

export const ReceiveInitSchema = z
  .object({
    public_key: z.string().min(1).max(4096),
    key_exchange: z.enum(KEY_EXCHANGE_TYPES).optional(),
    expiry_preset: z.enum(RECEIVE_EXPIRY_PRESETS),
    turnstile_token: z.string().min(1).optional(),
  })
  .superRefine((value, ctx) => {
    if (value.key_exchange === KEY_EXCHANGE_XWING_V1) {
      if (!isCanonicalBase64UrlForBytes(value.public_key, XWING_PUBLIC_KEY_BYTES)) {
        ctx.addIssue({
          code: "custom",
          path: ["public_key"],
          message: "must be a canonical 1216-byte base64url X-Wing public key",
        });
      }
    } else if (!/^[A-Za-z0-9_-]+$/.test(value.public_key)) {
      ctx.addIssue({ code: "custom", path: ["public_key"], message: "must be base64url" });
    }
  });

export const ReceiveFileInitSchema = z
  .object({
    size_bytes: z.number().int().positive().max(MAX_FILE_SIZE_BYTES),
    encrypted_metadata: z.string().min(1),
    metadata_iv: z.string().min(1),
    file_iv: z.string().min(1),
    chunk_count: z.number().int().positive().optional().default(1),
    key_exchange: z.enum(KEY_EXCHANGE_TYPES).optional(),
    wrapped_file_key: z.string().min(1),
    ephemeral_public_key: z.string().min(1).optional(),
    kem_ciphertext: z.string().min(1).optional(),
    wrapped_key_iv: z.string().min(1),
  })
  .superRefine((value, ctx) => {
    if (!isValidUploadChunkCount(value.size_bytes, value.chunk_count)) {
      ctx.addIssue({
        code: "custom",
        path: ["chunk_count"],
        message: "chunk_count is incompatible with size_bytes",
      });
    }
    if (value.key_exchange === KEY_EXCHANGE_XWING_V1) {
      if (!isCanonicalBase64UrlForBytes(value.wrapped_file_key, WRAPPED_KEY_BYTES)) {
        ctx.addIssue({ code: "custom", path: ["wrapped_file_key"], message: "must be a canonical 48-byte base64url value" });
      }
      if (!value.kem_ciphertext || !isCanonicalBase64UrlForBytes(value.kem_ciphertext, XWING_CIPHERTEXT_BYTES)) {
        ctx.addIssue({ code: "custom", path: ["kem_ciphertext"], message: "must be a canonical 1120-byte base64url value" });
      }
      if (!isCanonicalBase64UrlForBytes(value.wrapped_key_iv, WRAP_IV_BYTES)) {
        ctx.addIssue({ code: "custom", path: ["wrapped_key_iv"], message: "must be a canonical 12-byte base64url value" });
      }
      if (value.ephemeral_public_key !== undefined) {
        ctx.addIssue({ code: "custom", path: ["ephemeral_public_key"], message: "must be omitted for X-Wing" });
      }
      return;
    }

    // Legacy P-256 requests from older clients omitted key_exchange entirely.
    if (!value.ephemeral_public_key) {
      ctx.addIssue({ code: "custom", path: ["ephemeral_public_key"], message: "required for legacy P-256" });
    }
    if (value.kem_ciphertext !== undefined) {
      ctx.addIssue({ code: "custom", path: ["kem_ciphertext"], message: "not allowed for legacy P-256" });
    }
  });

export const HANDOFF_KDF_ITERATIONS = 100_000;

export const CreateOpenLinkSchema = z.object({
  encrypted_payload: base64url.min(20).max(4096),
  payload_iv: base64url.length(16, "must be 12 bytes (16 base64url chars)"),
  kdf_salt: base64url.length(22, "must be 16 bytes (22 base64url chars)"),
  kdf_iterations: z.literal(HANDOFF_KDF_ITERATIONS),
});

export const CLI_P2P_EXPIRY_PRESET = "p2p" as const;

export const CliUploadAuthorizationSchema = z.object({
  request_nonce: base64url.length(43, "must be 32 bytes"),
  secret_proof: base64url.length(43, "must be a SHA-256 digest"),
  size_bytes: z.number().int().positive().max(MAX_FILE_SIZE_BYTES),
  expiry_preset: z.enum([...SEND_EXPIRY_PRESETS, CLI_P2P_EXPIRY_PRESET]),
  turnstile_token: z.string().min(1).optional(),
}).superRefine((value, ctx) => {
  if (value.expiry_preset === CLI_P2P_EXPIRY_PRESET && value.size_bytes !== 1) {
    ctx.addIssue({
      code: "custom",
      path: ["size_bytes"],
      message: "p2p authorization must use size_bytes=1",
    });
  }
});

export const PRO_WAITLIST_ROLES = [
  "accountant",
  "tax-advisor",
  "bookkeeper",
  "legal",
  "healthcare",
  "agency",
  "security-it",
  "other",
] as const;
export type ProWaitlistRole = (typeof PRO_WAITLIST_ROLES)[number];
export const PRO_WAITLIST_FREQUENCIES = ["weekly", "monthly", "quarterly", "rarely"] as const;

export const ProWaitlistSchema = z.object({
  email: z.string().trim().email().max(254),
  role: z.enum(PRO_WAITLIST_ROLES),
  frequency: z.enum(PRO_WAITLIST_FREQUENCIES),
  language: z.enum(["cs", "en", "mk"]).default("cs"),
  source: z.enum(["pro-page", "accounting-outreach"]).default("pro-page"),
  contact_consent: z.literal(true),
  turnstile_token: z.string().min(1).optional(),
});

export const APP_ATTEST_CHALLENGE_PURPOSES = ["register", "assert"] as const;
export type AppAttestChallengePurpose = (typeof APP_ATTEST_CHALLENGE_PURPOSES)[number];

export const AppAttestChallengeRequestSchema = z.object({
  purpose: z.enum(APP_ATTEST_CHALLENGE_PURPOSES).optional().default("assert"),
});

export const AppAttestRegisterSchema = z.object({
  key_id: z.string().regex(/^[A-Za-z0-9+/]{43}=$/, "must be a 32-byte base64 key_id"),
  challenge: base64url.length(43, "must be a 32-byte base64url challenge"),
  attestation: z.string().min(16).max(32768).regex(/^[A-Za-z0-9+/]+={0,2}$/, "must be base64"),
});

export function buildSendAppAttestClientData(params: {
  challenge: string;
  size_bytes: number;
  expiry_preset: string;
  chunk_count: number;
  file_iv: string;
}): string {
  return `sealdrop-send-v1\n${params.challenge}\n${params.size_bytes}\n${params.expiry_preset}\n${params.chunk_count}\n${params.file_iv}`;
}

export function buildReceiveAppAttestClientData(params: {
  challenge: string;
  key_exchange: string;
  expiry_preset: string;
  public_key: string;
}): string {
  return `sealdrop-receive-v1\n${params.challenge}\n${params.key_exchange}\n${params.expiry_preset}\n${params.public_key}`;
}

export const P2P_ROOM_ID_PATTERN = /^[a-f0-9]{32}$/;

export const P2PRoomInitSchema = z.object({
  join_token_hash: z.string().refine(
    (v) => isCanonicalBase64UrlForBytes(v, 32),
    "must be a canonical 32-byte base64url SHA-256 digest",
  ),
  turnstile_token: z.string().min(1).optional(),
});

export type SendInitInput = z.infer<typeof SendInitSchema>;
export type ReceiveInitInput = z.infer<typeof ReceiveInitSchema>;
export type ReceiveFileInitInput = z.infer<typeof ReceiveFileInitSchema>;
export type CreateOpenLinkInput = z.infer<typeof CreateOpenLinkSchema>;
export type CliUploadAuthorizationInput = z.infer<typeof CliUploadAuthorizationSchema>;
export type ProWaitlistInput = z.infer<typeof ProWaitlistSchema>;
export type AppAttestChallengeRequestInput = z.infer<typeof AppAttestChallengeRequestSchema>;
export type AppAttestRegisterInput = z.infer<typeof AppAttestRegisterSchema>;
export type P2PRoomInitInput = z.infer<typeof P2PRoomInitSchema>;
