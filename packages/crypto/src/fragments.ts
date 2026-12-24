import { toBase64Url, fromBase64Url } from "./encoding.js";

const ECDH_IMPORT_PARAMS: EcKeyImportParams = { name: "ECDH", namedCurve: "P-256" };

export async function keyToFragment(key: CryptoKey): Promise<string> {
  const raw = await crypto.subtle.exportKey("raw", key);
  return toBase64Url(raw);
}

export async function fragmentToKey(fragment: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    fromBase64Url(fragment),
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
}

export async function privateKeyToFragment(key: CryptoKey): Promise<string> {
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", key);
  return toBase64Url(pkcs8);
}

export async function fragmentToPrivateKey(fragment: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", fromBase64Url(fragment), ECDH_IMPORT_PARAMS, true, [
    "deriveKey",
    "deriveBits",
  ]);
}

export function buildSendLink(fileId: string, keyFragment: string, explicitOrigin?: string): string {
  const origin = explicitOrigin ?? (typeof window !== "undefined" ? window.location.origin : "");
  return `${origin}/s/${fileId}#key=${keyFragment}`;
}

export function buildOwnerLink(dropId: string, privateKeyFragment: string, explicitOrigin?: string): string {
  const origin = explicitOrigin ?? (typeof window !== "undefined" ? window.location.origin : "");
  return `${origin}/r/${dropId}/owner#privateKey=${privateKeyFragment}`;
}

export function parseSendFragment(hash: string): string | null {
  const match = /[#&]key=([^&]+)/.exec(hash);
  return match?.[1] ?? null;
}

export function parseOwnerFragment(hash: string): string | null {
  const match = /[#&]privateKey=([^&]+)/.exec(hash);
  return match?.[1] ?? null;
}

export function generateInboxOwnerToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return toBase64Url(bytes.buffer);
}

export async function hashInboxOwnerToken(ownerToken: string): Promise<string> {
  const encoded = new TextEncoder().encode(ownerToken);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return toBase64Url(digest);
}

export async function computePublicKeyFingerprint(publicKeyBase64Url: string): Promise<string> {
  const raw = fromBase64Url(publicKeyBase64Url);
  const digest = await crypto.subtle.digest("SHA-256", raw);
  return toBase64Url(digest);
}

export function buildInboxLink(inboxId: string, publicKeyFingerprint?: string, explicitOrigin?: string): string {
  const origin = explicitOrigin ?? (typeof window !== "undefined" ? window.location.origin : "");
  const suffix = publicKeyFingerprint ? `#fp=${publicKeyFingerprint}` : "";
  return `${origin}/to/${inboxId}${suffix}`;
}

export function buildInboxOwnerLink(
  inboxId: string,
  secretKeyFragment: string,
  ownerToken: string,
  explicitOrigin?: string,
): string {
  const origin = explicitOrigin ?? (typeof window !== "undefined" ? window.location.origin : "");
  return `${origin}/to/${inboxId}/owner#sk=${secretKeyFragment}&ot=${ownerToken}`;
}

export function parseInboxFingerprint(hash: string): string | null {
  const match = /[#&]fp=([^&]+)/.exec(hash);
  return match?.[1] ?? null;
}

export function parseInboxOwnerFragment(hash: string): { secretKey: string; ownerToken: string } | null {
  const skMatch = /[#&]sk=([^&]+)/.exec(hash);
  const otMatch = /[#&]ot=([^&]+)/.exec(hash);
  const secretKey = skMatch?.[1] ?? null;
  const ownerToken = otMatch?.[1] ?? null;
  if (!secretKey || !ownerToken) return null;
  return { secretKey, ownerToken };
}
