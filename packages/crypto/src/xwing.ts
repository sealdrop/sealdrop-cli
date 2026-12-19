import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { fromBase64Url, toBase64Url } from "./encoding.js";

/**
 * Receive protocol v2 key exchange: X-Wing (ML-KEM-768 + X25519).
 *
 * X-Wing produces a 32-byte shared secret and a 1120-byte ciphertext. The
 * shared secret is expanded with HKDF-SHA-256 into an AES-256-GCM wrapping
 * key; the file key is wrapped with AES-GCM using the drop ID as AAD.
 */
export const KEY_EXCHANGE_P256_V1 = "p256-v1" as const;
export const KEY_EXCHANGE_XWING_V1 = "xwing-v1" as const;
export const XWING_PRIVATE_KEY_PREFIX = `${KEY_EXCHANGE_XWING_V1}.`;

export const XWING_PUBLIC_KEY_BYTES = 1216;
export const XWING_CIPHERTEXT_BYTES = 1120;
export const XWING_PRIVATE_KEY_BYTES = 32;
export const WRAPPED_KEY_BYTES = 48; // 32-byte file key + 16-byte GCM tag
export const WRAP_IV_BYTES = 12;

const WRAP_INFO = new TextEncoder().encode("sealdrop-file-key-xwing-v1");
const HKDF_SALT = new Uint8Array(32);

function base64UrlFromBytes(bytes: Uint8Array): string {
  return toBase64Url(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer);
}

function decodeBase64UrlExact(value: string, expectedBytes: number, label: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error(`invalid ${label}: must be base64url`);
  }
  const bytes = new Uint8Array(fromBase64Url(value));
  if (bytes.byteLength !== expectedBytes) {
    throw new Error(`invalid ${label}: expected ${expectedBytes} bytes`);
  }
  return bytes;
}

export function parseXWingPrivateKeyFragment(fragment: string): Uint8Array<ArrayBuffer> | null {
  if (!fragment.startsWith(XWING_PRIVATE_KEY_PREFIX)) return null;
  try {
    return decodeBase64UrlExact(
      fragment.slice(XWING_PRIVATE_KEY_PREFIX.length),
      XWING_PRIVATE_KEY_BYTES,
      "X-Wing private key",
    );
  } catch {
    return null;
  }
}

export function buildXWingPrivateKeyFragment(privateKey: Uint8Array): string {
  if (privateKey.byteLength !== XWING_PRIVATE_KEY_BYTES) {
    throw new Error("invalid X-Wing private key length");
  }
  return `${XWING_PRIVATE_KEY_PREFIX}${base64UrlFromBytes(privateKey)}`;
}

export interface XWingOwnerKeyPair {
  /** base64url raw X-Wing public key (1216 bytes) — safe to upload. */
  publicKey: string;
  /** Versioned owner-link fragment — never leave the owner's device. */
  privateKeyFragment: string;
}

export async function generateOwnerKeyPairV2(): Promise<XWingOwnerKeyPair> {
  const { publicKey, secretKey } = ml_kem768_x25519.keygen();
  return {
    publicKey: base64UrlFromBytes(publicKey),
    privateKeyFragment: buildXWingPrivateKeyFragment(secretKey),
  };
}

export interface WrappedFileKeyV2 {
  /** base64url AES-GCM ciphertext of the raw 256-bit file key (48 bytes). */
  wrappedKey: string;
  /** base64url X-Wing encapsulation ciphertext (1120 bytes). */
  kemCiphertext: string;
  /** base64url IV for the AES-GCM key wrap (12 bytes). */
  wrappedKeyIv: string;
}

async function deriveWrappingKey(sharedSecret: Uint8Array): Promise<CryptoKey> {
  const secret = new Uint8Array(sharedSecret) as Uint8Array<ArrayBuffer>;
  const hkdfKey = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: HKDF_SALT, info: WRAP_INFO },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function buildWrapAad(dropId: string): Uint8Array<ArrayBuffer> {
  if (!dropId) throw new Error("drop ID is required for key wrapping");
  return new TextEncoder().encode(`sealdrop-file-wrap-xwing-v1:${dropId}`);
}

export async function wrapFileKeyV2(
  fileKey: CryptoKey,
  ownerPublicKey: string,
  dropId: string,
): Promise<WrappedFileKeyV2> {
  const publicKeyBytes = decodeBase64UrlExact(ownerPublicKey, XWING_PUBLIC_KEY_BYTES, "X-Wing public key");
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKeyBytes);
  const wrappingKey = await deriveWrappingKey(sharedSecret);

  const rawFileKey = await crypto.subtle.exportKey("raw", fileKey);
  const iv = crypto.getRandomValues(new Uint8Array(WRAP_IV_BYTES) as Uint8Array<ArrayBuffer>);
  const wrapped = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: buildWrapAad(dropId) },
    wrappingKey,
    rawFileKey,
  );

  return {
    wrappedKey: toBase64Url(wrapped),
    kemCiphertext: base64UrlFromBytes(cipherText),
    wrappedKeyIv: toBase64Url(iv.buffer as ArrayBuffer),
  };
}

export async function unwrapFileKeyV2(
  wrappedKey: string,
  kemCiphertext: string,
  wrappedKeyIv: string,
  ownerPrivateKeyFragment: string,
  dropId: string,
): Promise<CryptoKey> {
  const privateKey = parseXWingPrivateKeyFragment(ownerPrivateKeyFragment);
  if (!privateKey) throw new Error("invalid or unsupported owner private key");

  const cipherTextBytes = decodeBase64UrlExact(kemCiphertext, XWING_CIPHERTEXT_BYTES, "X-Wing ciphertext");
  const wrappedBytes = decodeBase64UrlExact(wrappedKey, WRAPPED_KEY_BYTES, "wrapped file key");
  const ivBytes = decodeBase64UrlExact(wrappedKeyIv, WRAP_IV_BYTES, "wrapped key IV");

  const sharedSecret = ml_kem768_x25519.decapsulate(cipherTextBytes, privateKey);
  const wrappingKey = await deriveWrappingKey(sharedSecret);
  const rawFileKey = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: ivBytes, additionalData: buildWrapAad(dropId) },
    wrappingKey,
    wrappedBytes,
  );

  return crypto.subtle.importKey("raw", rawFileKey, { name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ]);
}
