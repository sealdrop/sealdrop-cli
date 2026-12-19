export const ML_DSA_65_ALG: "ML-DSA-65";
export const ML_DSA_65_PUBLIC_KEY_BYTES: number;
export const ML_DSA_65_SEED_BYTES: number;
export function normalizePem(value: string, label?: string): string;
export function decodePqSeed(value: string, label?: string): Uint8Array;
export function keyPairFromPqSeed(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
export function rawPublicKeyToSpkiPem(rawPublicKey: Uint8Array): string;
export function rawPublicKeyFromSpkiPem(pem: string): Uint8Array;
export function signEcdsa(message: string | Uint8Array, privateKeyPem: string): string;
export function verifyEcdsa(message: string | Uint8Array, signatureBase64: string, publicKeyPem: string): boolean;
export function signMlDsa(message: string | Uint8Array, seed: Uint8Array): string;
export function verifyMlDsa(message: string | Uint8Array, signatureBase64: string, publicKeyPem: string): boolean;
export function verifyHybridSignatures(
  message: string | Uint8Array,
  signature: { value?: string; pq?: { value?: string } } | undefined,
  ecdsaPublicKeyPem: string,
  pqPublicKeyPem: string,
): { ecdsa: boolean; pq: boolean; valid: boolean };
