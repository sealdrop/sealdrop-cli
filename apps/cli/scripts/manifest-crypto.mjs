// Shared helpers for hybrid ECDSA + ML-DSA-65 release-manifest signatures.
// Used by the web build, readiness verifier, tests, and CLI release tooling.

import { createSign, createVerify } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const ML_DSA_65_ALG = "ML-DSA-65";
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SEED_BYTES = 32;
const ML_DSA_65_OID_DER = Buffer.from("0609608648016503040312", "hex"); // 2.16.840.1.101.3.4.3.18

function decodePemBody(pem) {
  return Buffer.from(
    pem.replace(/-----BEGIN [^-]+-----/g, "")
      .replace(/-----END [^-]+-----/g, "")
      .replace(/\s+/g, ""),
    "base64",
  );
}

function derLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  let value = length;
  while (value > 0) {
    bytes.unshift(value & 0xff);
    value >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

/** Normalize a PEM key from a secret manager (quotes, literal \n, or base64). */
export function normalizePem(value, label = "key") {
  if (typeof value !== "string" || !value.trim()) throw new Error(`${label} is empty`);
  let key = value.trim();
  if ((key.startsWith('"') && key.endsWith('"')) || (key.startsWith("'") && key.endsWith("'"))) {
    key = key.slice(1, -1).trim();
  }
  if (key.includes("\\n")) key = key.replace(/\\n/g, "\n");
  if (!key.startsWith("-----BEGIN")) {
    key = Buffer.from(key, "base64").toString("utf-8");
  }
  if (!key.includes("-----BEGIN")) throw new Error(`${label} is not a valid PEM or base64-encoded PEM`);
  return key;
}

/** Decode a 32-byte ML-DSA-65 seed from base64/hex. */
export function decodePqSeed(value, label = "post-quantum signing seed") {
  if (typeof value !== "string" || !value.trim()) throw new Error(`${label} is empty`);
  let text = value.trim();
  if ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'"))) {
    text = text.slice(1, -1).trim();
  }
  let seed;
  if (/^[0-9a-fA-F]{64}$/.test(text)) seed = Buffer.from(text, "hex");
  else seed = Buffer.from(text.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  if (seed.length !== ML_DSA_65_SEED_BYTES) {
    throw new Error(`${label} must decode to exactly ${ML_DSA_65_SEED_BYTES} bytes`);
  }
  return new Uint8Array(seed);
}

/** Derive the ML-DSA-65 key pair from a 32-byte seed. */
export function keyPairFromPqSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== ML_DSA_65_SEED_BYTES) {
    throw new Error("ML-DSA-65 seed must be 32 bytes");
  }
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { publicKey, secretKey };
}

/** Encode a raw 1952-byte ML-DSA-65 public key as an OpenSSL-compatible SPKI PEM. */
export function rawPublicKeyToSpkiPem(rawPublicKey) {
  const raw = Buffer.from(rawPublicKey);
  if (raw.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new Error(`ML-DSA-65 public key must be ${ML_DSA_65_PUBLIC_KEY_BYTES} bytes`);
  }
  const algorithm = derTlv(0x30, ML_DSA_65_OID_DER);
  const bitString = derTlv(0x03, Buffer.concat([Buffer.from([0x00]), raw]));
  const der = derTlv(0x30, Buffer.concat([algorithm, bitString]));
  const b64 = der.toString("base64").match(/.{1,64}/g)?.join("\n") ?? der.toString("base64");
  return `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----\n`;
}

/** Extract the raw 1952-byte ML-DSA-65 public key from our SPKI PEM. */
export function rawPublicKeyFromSpkiPem(pem) {
  const der = decodePemBody(normalizePem(pem, "ML-DSA-65 public key"));
  if (der.length < ML_DSA_65_PUBLIC_KEY_BYTES || !der.includes(ML_DSA_65_OID_DER)) {
    throw new Error("invalid ML-DSA-65 SPKI public key");
  }
  return new Uint8Array(der.subarray(der.length - ML_DSA_65_PUBLIC_KEY_BYTES));
}

export function signEcdsa(message, privateKeyPem) {
  const signer = createSign("SHA256");
  signer.update(message);
  signer.end();
  return signer.sign(normalizePem(privateKeyPem, "ECDSA private key"), "base64");
}

export function verifyEcdsa(message, signatureBase64, publicKeyPem) {
  const verifier = createVerify("SHA256");
  verifier.update(message);
  verifier.end();
  return verifier.verify(normalizePem(publicKeyPem, "ECDSA public key"), signatureBase64, "base64");
}

export function signMlDsa(message, seed) {
  const { secretKey } = keyPairFromPqSeed(seed);
  const signature = ml_dsa65.sign(new Uint8Array(Buffer.from(message)), secretKey);
  return Buffer.from(signature).toString("base64");
}

export function verifyMlDsa(message, signatureBase64, publicKeyPem) {
  try {
    const publicKey = rawPublicKeyFromSpkiPem(publicKeyPem);
    const signature = new Uint8Array(Buffer.from(signatureBase64, "base64"));
    return ml_dsa65.verify(signature, new Uint8Array(Buffer.from(message)), publicKey);
  } catch {
    return false;
  }
}

/** Verify a manifest payload string against the hybrid signature object. */
export function verifyHybridSignatures(message, signature, ecdsaPublicKeyPem, pqPublicKeyPem) {
  const ecdsa = Boolean(signature?.value) && verifyEcdsa(message, signature.value, ecdsaPublicKeyPem);
  const pq = Boolean(signature?.pq?.value) && verifyMlDsa(message, signature.pq.value, pqPublicKeyPem);
  return { ecdsa, pq, valid: ecdsa && pq };
}
