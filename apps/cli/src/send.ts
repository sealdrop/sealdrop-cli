import { open, stat } from "node:fs/promises";
import { basename } from "node:path";
import {
  CHUNK_SIZE_BYTES, createChainedHasher, encryptChunk, encryptHandoffUrl, encryptMetadata,
  enhancedPaddedSize, fillRandom, generateAccessCode, generateFileKey, generateIV,
  keyToFragment, maximumPaddedSize, padToBlock, padToSize, toBase64Url,
  wrapKeyWithAccessCode, wrapKeyWithPassphrase,
} from "@sealdrop/crypto";
import { MAX_FILE_SIZE_BYTES, SEND_EXPIRY_PRESETS, TRANSPORT_CHUNKS_PER_PART, type SendExpiryPreset } from "@sealdrop/shared";
import { ApiClient, ApiError, retry } from "./api.js";
import { DEFAULT_AUTH_TIMEOUT_SECONDS, getUploadGrant } from "./auth.js";
import { loadPlusToken } from "./plus-store.js";
import { sendP2PFile } from "./p2p.js";
import { UsageError } from "./errors.js";
import { ProgressBar, progress, readSecret } from "./io.js";
import { terminalQr } from "./qr.js";
import { stringOption, type ParsedArgs } from "./args.js";

function exactArrayBuffer(value: Uint8Array): ArrayBuffer {
  return value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) as ArrayBuffer;
}

async function readRange(handle: Awaited<ReturnType<typeof open>>, start: number, length: number): Promise<Uint8Array<ArrayBuffer>> {
  const out = new Uint8Array(length) as Uint8Array<ArrayBuffer>;
  let offset = 0;
  while (offset < length) {
    const { bytesRead } = await handle.read(out, offset, length - offset, start + offset);
    if (bytesRead === 0) break;
    offset += bytesRead;
  }
  return offset === length ? out : (out.slice(0, offset) as Uint8Array<ArrayBuffer>);
}

function formatSize(bytes: number): string {
  const gib = bytes / (1024 * 1024 * 1024);
  if (gib >= 1) return Number.isInteger(gib) ? `${gib} GiB` : `${gib.toFixed(2)} GiB`;
  const mib = bytes / (1024 * 1024);
  if (mib >= 1) return `${mib.toFixed(1)} MiB`;
  const kib = bytes / 1024;
  if (kib >= 1) return `${kib.toFixed(1)} KiB`;
  return `${bytes} B`;
}

export function parseAuthTimeout(value: string | undefined): number {
  if (value === undefined) return DEFAULT_AUTH_TIMEOUT_SECONDS;
  const seconds = Number(value);
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > 3600) {
    throw new UsageError("--auth-timeout must be an integer between 1 and 3600 seconds");
  }
  return seconds;
}

export async function sendCommand(filePath: string, args: ParsedArgs): Promise<void> {
  const json = args.options["json"] === true;
  if (args.options["p2p"] === true) {
    const conflicting = ["expires", "padding", "passphrase", "passphrase-file", "access-code", "no-delete-token"]
      .filter((flag) => args.options[flag] !== undefined);
    if (conflicting.length > 0) {
      throw new UsageError(`--p2p cannot be combined with ${conflicting.map((f) => `--${f}`).join(", ")}`);
    }
    const authTimeoutSeconds = parseAuthTimeout(stringOption(args.options, "auth-timeout"));
    const authUrlFile = stringOption(args.options, "auth-url-file");
    const info = await stat(filePath);
    if (!info.isFile() || info.size <= 0) throw new Error("input must be a non-empty regular file");
    const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? "https://sealdrop.io";
    const plusToken = await loadPlusToken();
    const api = new ApiClient(server, plusToken);
    const cliConfig = await api.config();
    const grant = await getUploadGrant(api, 1, "p2p", {
      json,
      noBrowser: args.options["no-browser"] === true,
      authTimeoutSeconds,
      ...(authUrlFile ? { authUrlFile } : {}),
    }, cliConfig);

    const note = stringOption(args.options, "note");
    let handoffCode: string | undefined;
    const result = await sendP2PFile({
      api,
      filePath,
      ...(note ? { note } : {}),
      ...(grant ? { grant } : {}),
      json,
      onLinkReady: async (shareUrl, expiresAt) => {
        if (args.options["handoff"]) {
          const encrypted = await encryptHandoffUrl(shareUrl);
          const handoff = await api.createOpenLink({
            encrypted_payload: encrypted.encryptedPayload,
            payload_iv: encrypted.payloadIv,
            kdf_salt: encrypted.kdfSalt,
            kdf_iterations: encrypted.kdfIterations,
          });
          handoffCode = `${handoff.handoff_id} ${encrypted.secret.slice(0, 3)} ${encrypted.secret.slice(3, 6)} ${encrypted.secret.slice(6)}`;
        }
        if (json) {
          process.stderr.write(`${JSON.stringify({ event: "p2p_waiting", shareUrl, expiresAt, ...(handoffCode ? { handoffCode } : {}) })}\n`);
        } else {
          progress("Direct P2P connects via WebRTC and may reveal peer IP addresses. Keep this command running until the transfer finishes.", false);
          console.log(`P2P URL: ${shareUrl}`);
          if (handoffCode) console.log(`Handoff code: ${handoffCode}`);
          if (args.options["qr"]) console.log(terminalQr(handoffCode ?? shareUrl));
          progress("Waiting for recipient…", false);
        }
      },
    });

    if (result.integrity !== "verified") {
      throw new Error("recipient reported integrity verification failure");
    }
    const output = { mode: "p2p", ...result, ...(handoffCode ? { handoffCode } : {}) };
    if (json) console.log(JSON.stringify(output));
    else console.log(`P2P transfer complete (${formatSize(result.sizeBytes)}, integrity verified)`);
    return;
  }

  const expiry = (stringOption(args.options, "expires") ?? "open-once") as SendExpiryPreset;
  if (!(SEND_EXPIRY_PRESETS as readonly string[]).includes(expiry)) throw new UsageError(`invalid expiry: ${expiry}`);
  const padding = stringOption(args.options, "padding") ?? "standard";
  if (!(["standard", "enhanced", "maximum"] as const).includes(padding as "standard")) throw new UsageError(`invalid padding: ${padding}`);
  if (args.options["passphrase"] && args.options["access-code"]) throw new UsageError("--passphrase and --access-code are mutually exclusive");
  const passphrase = args.options["passphrase"]
    ? await readSecret("Passphrase", stringOption(args.options, "passphrase-file"))
    : undefined;
  if (passphrase !== undefined && passphrase.length < 8) throw new UsageError("passphrase must be at least 8 characters");
  const authTimeoutSeconds = parseAuthTimeout(stringOption(args.options, "auth-timeout"));
  const authUrlFile = stringOption(args.options, "auth-url-file");
  const info = await stat(filePath);
  if (!info.isFile() || info.size <= 0) throw new Error("input must be a non-empty regular file");
  if (info.size > MAX_FILE_SIZE_BYTES) throw new Error("file exceeds the 200 GiB limit");
  const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? "https://sealdrop.io";
  const plusToken = await loadPlusToken();
  const api = new ApiClient(server, plusToken);
  const cliConfig = await api.config();
  if (typeof cliConfig.max_file_size_bytes === "number" && cliConfig.max_file_size_bytes > 0 && info.size > cliConfig.max_file_size_bytes) {
    const fileLabel = formatSize(info.size);
    const limitLabel = formatSize(cliConfig.max_file_size_bytes);
    const message = cliConfig.plus_active
      ? `file (${fileLabel}) exceeds this server's ${limitLabel} Plus upload limit.`
      : api.origin === "https://sealdrop.io"
        ? `file (${fileLabel}) exceeds this server's ${limitLabel} free upload limit. Need up to 25 GB? See https://sealdrop.io/apps or use --server with a self-hosted instance.`
        : `file (${fileLabel}) exceeds this server's ${limitLabel} upload limit.`;
    throw new ApiError(413, message, { serverError: cliConfig.plus_active ? "file_too_large_plus_tier" : "file_too_large_free_tier" });
  }
  const grant = await getUploadGrant(api, info.size, expiry, {
    json,
    noBrowser: args.options["no-browser"] === true,
    authTimeoutSeconds,
    ...(authUrlFile ? { authUrlFile } : {}),
    ...(plusToken ? { plusToken } : {}),
  }, cliConfig);
  const key = await generateFileKey();
  const fileIv = generateIV();
  const metadataIv = generateIV();
  const realChunkCount = Math.ceil(info.size / CHUNK_SIZE_BYTES);
  let paddedSizeBytes: number | undefined;
  if (padding === "enhanced") paddedSizeBytes = enhancedPaddedSize(info.size);
  if (padding === "maximum") paddedSizeBytes = maximumPaddedSize(info.size);
  if (paddedSizeBytes === info.size) paddedSizeBytes = undefined;
  const chunkCount = paddedSizeBytes ? Math.ceil(paddedSizeBytes / CHUNK_SIZE_BYTES) : realChunkCount;
  const handle = await open(filePath, "r");
  let fileId: string | undefined;
  let deleteToken: string | undefined;
  let expiresAt: string | undefined;
  let completionAttempted = false;
  try {
    const hashBar = new ProgressBar();
    if (!json) hashBar.start(info.size, "Hashing");
    const hasher = createChainedHasher();
    for (let i = 0; i < realChunkCount; i++) {
      const length = Math.min(CHUNK_SIZE_BYTES, info.size - i * CHUNK_SIZE_BYTES);
      await hasher.update(await readRange(handle, i * CHUNK_SIZE_BYTES, length));
      if (!json) hashBar.update(Math.min((i + 1) * CHUNK_SIZE_BYTES, info.size));
    }
    if (!json) hashBar.stop();
    const digest = hasher.digest();
    if (!digest) throw new Error("failed to hash input file");
    const note = stringOption(args.options, "note");
    const metadata = await encryptMetadata({
      filename: basename(filePath), mimeType: "application/octet-stream", sizeBytes: info.size,
      storageFormat: "stream-v1", chunkSizeBytes: CHUNK_SIZE_BYTES, chunkCount,
      padded: true, sha256: toBase64Url(digest),
      ...(paddedSizeBytes ? { paddedSizeBytes } : {}),
      ...(note ? { note } : {}),
    }, key, metadataIv);
    const initialized = await api.sendInit({
      size_bytes: info.size, expiry_preset: expiry,
      encrypted_metadata: toBase64Url(metadata), metadata_iv: toBase64Url(exactArrayBuffer(metadataIv)), file_iv: toBase64Url(exactArrayBuffer(fileIv)),
      chunk_count: chunkCount, want_delete_link: args.options["no-delete-token"] !== true,
    }, grant);
    fileId = initialized.file_id;
    deleteToken = initialized.delete_token;
    expiresAt = initialized.expires_at;
    const status = await api.uploadStatus(fileId);
    const partCount = Math.ceil(chunkCount / TRANSPORT_CHUNKS_PER_PART);
    const uploadBar = new ProgressBar();
    let uploadedBytes = 0;
    for (let p = 0; p < partCount; p++) {
      if (status.uploaded_parts.includes(p)) {
        const partChunkStart = p * TRANSPORT_CHUNKS_PER_PART;
        const partChunkEnd = Math.min(chunkCount, partChunkStart + TRANSPORT_CHUNKS_PER_PART);
        for (let c = partChunkStart; c < partChunkEnd; c++) {
          const cLen = Math.min(CHUNK_SIZE_BYTES, info.size - c * CHUNK_SIZE_BYTES);
          if (cLen > 0) uploadedBytes += cLen;
        }
      }
    }
    if (!json) uploadBar.start(info.size, "Encrypting & uploading");
    for (let part = 0; part < partCount; part++) {
      if (status.uploaded_parts.includes(part)) continue;
      const encryptedChunks: Uint8Array[] = [];
      const start = part * TRANSPORT_CHUNKS_PER_PART;
      const end = Math.min(chunkCount, start + TRANSPORT_CHUNKS_PER_PART);
      for (let index = start; index < end; index++) {
        let plaintext: ArrayBuffer;
        if (paddedSizeBytes) {
          const target = Math.min(CHUNK_SIZE_BYTES, paddedSizeBytes - index * CHUNK_SIZE_BYTES);
          if (index < realChunkCount) {
            const length = Math.min(CHUNK_SIZE_BYTES, info.size - index * CHUNK_SIZE_BYTES);
            plaintext = padToSize(exactArrayBuffer(await readRange(handle, index * CHUNK_SIZE_BYTES, length)), target);
          } else {
            const random = new Uint8Array(target) as Uint8Array<ArrayBuffer>; fillRandom(random); plaintext = random.buffer;
          }
        } else {
          const length = Math.min(CHUNK_SIZE_BYTES, info.size - index * CHUNK_SIZE_BYTES);
          plaintext = exactArrayBuffer(await readRange(handle, index * CHUNK_SIZE_BYTES, length));
          if (index === chunkCount - 1) plaintext = padToBlock(plaintext);
        }
        encryptedChunks.push(new Uint8Array(await encryptChunk(plaintext, key, fileIv, index)));
      }
      const bytes = new Uint8Array(encryptedChunks.reduce((n, item) => n + item.byteLength, 0));
      let offset = 0; for (const item of encryptedChunks) { bytes.set(item, offset); offset += item.byteLength; }
      if (!json) uploadBar.update(uploadedBytes);
      await retry(() => api.uploadPart(fileId!, part, bytes));
      const partChunkStart = part * TRANSPORT_CHUNKS_PER_PART;
      const partChunkEnd = Math.min(chunkCount, partChunkStart + TRANSPORT_CHUNKS_PER_PART);
      for (let c = partChunkStart; c < partChunkEnd; c++) {
        const cLen = Math.min(CHUNK_SIZE_BYTES, info.size - c * CHUNK_SIZE_BYTES);
        if (cLen > 0) uploadedBytes += cLen;
      }
      if (!json) uploadBar.update(uploadedBytes);
    }
    if (!json) uploadBar.stop();
    completionAttempted = true;
    await retry(() => api.complete(fileId!));
  } catch (error) {
    // A network/5xx failure after a completion attempt is ambiguous: the
    // server may have completed (or even already returned 200) before the
    // response was lost. Never auto-delete a possibly-completed upload.
    const ambiguousCompletion = completionAttempted
      && !(error instanceof ApiError
        && error.status >= 400
        && error.status < 500
        && error.status !== 408
        && error.status !== 429);
    if (fileId && deleteToken && !ambiguousCompletion) {
      await api.delete(fileId, deleteToken).catch(() => {});
    }
    throw error;
  } finally { await handle.close(); }

  const origin = api.origin;
  let shareUrl: string;
  let accessCode: string | undefined;
  if (args.options["access-code"]) {
    accessCode = generateAccessCode();
    const wrapped = await wrapKeyWithAccessCode(key, accessCode);
    const salt = toBase64Url(exactArrayBuffer(wrapped.salt)); const iv = toBase64Url(exactArrayBuffer(wrapped.iv));
    shareUrl = `${origin}/s/${fileId}#key=${wrapped.wrappedKey}:${salt}:${iv}&ac=1`;
  } else if (args.options["passphrase"]) {
    const wrapped = await wrapKeyWithPassphrase(key, passphrase!);
    shareUrl = `${origin}/s/${fileId}#key=${wrapped.wrappedKey}:${toBase64Url(exactArrayBuffer(wrapped.salt))}:${toBase64Url(exactArrayBuffer(wrapped.iv))}`;
  } else {
    shareUrl = `${origin}/s/${fileId}#key=${await keyToFragment(key)}`;
  }
  const deleteUrl = deleteToken ? `${origin}/s/${fileId}/delete#token=${deleteToken}` : undefined;
  let handoffCode: string | undefined;
  if (args.options["handoff"]) {
    try {
      const encrypted = await encryptHandoffUrl(shareUrl);
      const result = await api.createOpenLink({
        encrypted_payload: encrypted.encryptedPayload, payload_iv: encrypted.payloadIv,
        kdf_salt: encrypted.kdfSalt, kdf_iterations: encrypted.kdfIterations,
      });
      handoffCode = `${result.handoff_id} ${encrypted.secret.slice(0, 3)} ${encrypted.secret.slice(3, 6)} ${encrypted.secret.slice(6)}`;
    } catch (error) {
      if (deleteToken) await api.delete(fileId!, deleteToken).catch(() => {});
      throw error;
    }
  }
  const output = { fileId, shareUrl, expiresAt, deleteUrl, accessCode, handoffCode };
  if (json) console.log(JSON.stringify(output));
  else {
    console.log(`Share URL: ${shareUrl}`);
    if (accessCode) console.log(`Access code: ${accessCode}`);
    if (deleteUrl) console.log(`Delete URL: ${deleteUrl}`);
    if (handoffCode) console.log(`Handoff code: ${handoffCode}`);
    if (args.options["qr"]) console.log(terminalQr(handoffCode ?? shareUrl));
  }
}
