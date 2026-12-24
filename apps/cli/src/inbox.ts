import { open, stat, writeFile, mkdir } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { stdin } from "node:process";
import {
  CHUNK_SIZE_BYTES,
  KEY_EXCHANGE_XWING_V1,
  buildInboxLink,
  buildInboxOwnerLink,
  computePublicKeyFingerprint,
  createChainedHasher,
  decryptMetadata,
  decryptStream,
  encryptChunk,
  encryptMetadata,
  fromBase64Url,
  generateFileKey,
  generateIV,
  generateInboxOwnerToken,
  generateOwnerKeyPairV2,
  hashInboxOwnerToken,
  padToBlock,
  parseInboxFingerprint,
  parseInboxOwnerFragment,
  toBase64Url,
  unwrapFileKeyV2,
  wrapFileKeyV2,
  type FileMetadata,
} from "@sealdrop/crypto";
import {
  CLI_RECEIVE_EXPIRY_PRESET,
  INBOX_ID_PATTERN,
  TRANSPORT_CHUNKS_PER_PART,
  normalizeInboxDomain,
  type InboxFileRecord,
} from "@sealdrop/shared";
import { ApiClient, retry } from "./api.js";
import { getUploadGrant } from "./auth.js";
import { stringOption, type ParsedArgs } from "./args.js";
import { UsageError } from "./errors.js";
import { ProgressBar, formatBytes, progress, readSecret } from "./io.js";
import { loadPlusToken } from "./plus-store.js";
import { terminalQr } from "./qr.js";
import { parseAuthTimeout } from "./send.js";

function exactArrayBuffer(value: Uint8Array): ArrayBuffer {
  return value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) as ArrayBuffer;
}

async function readRange(
  handle: Awaited<ReturnType<typeof open>>,
  start: number,
  length: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const out = new Uint8Array(length) as Uint8Array<ArrayBuffer>;
  let offset = 0;
  while (offset < length) {
    const { bytesRead } = await handle.read(out, offset, length - offset, start + offset);
    if (bytesRead === 0) break;
    offset += bytesRead;
  }
  return offset === length ? out : (out.slice(0, offset) as Uint8Array<ArrayBuffer>);
}

function safeFilename(raw: string): string {
  const base = raw.split(/[/\\]/).pop()?.replace(/:/g, "_").trim() ?? "";
  if (!base || base === "." || base === "..") return "file";
  return base.slice(0, 255);
}

export type ParsedInboxTarget =
  | { kind: "id"; origin: string; inboxId: string; pinnedFingerprint: string | null }
  | { kind: "domain"; origin: string; domain: string };

export function parseInboxTarget(input: string, defaultServer: string): ParsedInboxTarget {
  const trimmed = input.trim();
  const defaultOrigin = new URL(defaultServer).origin;
  if (INBOX_ID_PATTERN.test(trimmed)) {
    return { kind: "id", origin: defaultOrigin, inboxId: trimmed, pinnedFingerprint: null };
  }
  if (trimmed.startsWith("@") || (!trimmed.includes("://") && trimmed.includes(".") && !trimmed.includes("/"))) {
    const domain = normalizeInboxDomain(trimmed);
    if (domain) return { kind: "domain", origin: defaultOrigin, domain };
    throw new UsageError("invalid domain inbox target (expected @example.com)");
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new UsageError("expected a Personal Sealed Inbox URL (https://.../to/<id>#fp=...), @domain.com, or 32-char inbox ID");
  }
  if (url.protocol === "sealdrop:") {
    const path = `/${url.hostname}${url.pathname}`;
    const idMatch = /^\/to\/([a-f0-9]{32})\/?$/.exec(path);
    if (idMatch?.[1]) {
      return {
        kind: "id",
        origin: defaultOrigin,
        inboxId: idMatch[1],
        pinnedFingerprint: parseInboxFingerprint(url.hash),
      };
    }
    const domMatch = /^\/to\/(@?[^/]+)\/?$/.exec(path);
    if (domMatch?.[1]) {
      const domain = normalizeInboxDomain(domMatch[1]);
      if (domain) return { kind: "domain", origin: defaultOrigin, domain };
    }
    throw new UsageError("not a valid Personal Sealed Inbox sealdrop:// link");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new UsageError("inbox URL must use https://, http://, or sealdrop://");
  }
  const match = /^\/to\/([a-f0-9]{32})\/?$/.exec(url.pathname);
  if (match?.[1]) {
    return {
      kind: "id",
      origin: url.origin,
      inboxId: match[1],
      pinnedFingerprint: parseInboxFingerprint(url.hash),
    };
  }
  const domainMatch = /^\/to\/(@?[^/]+)\/?$/.exec(url.pathname);
  if (domainMatch?.[1]) {
    const domain = normalizeInboxDomain(domainMatch[1]);
    if (domain) return { kind: "domain", origin: url.origin, domain };
  }
  throw new UsageError("not a valid Personal Sealed Inbox URL (/to/<32-hex-id> or /to/@<domain>)");
}

export function parseInboxOwnerTarget(input: string): {
  origin: string;
  inboxId: string;
  secretKey: string;
  ownerToken: string;
} {
  let url: URL;
  try {
    url = new URL(input.trim());
  } catch {
    throw new UsageError("expected a Personal Sealed Inbox owner URL (https://.../to/<id>/owner#sk=...&ot=...)");
  }
  const match = /^\/to\/([a-f0-9]{32})\/owner\/?$/.exec(url.pathname);
  const creds = parseInboxOwnerFragment(url.hash);
  if (!match?.[1] || !creds) {
    throw new UsageError("incomplete Personal Sealed Inbox owner URL (requires #sk=...&ot=...)");
  }
  return {
    origin: url.origin,
    inboxId: match[1],
    secretKey: creds.secretKey,
    ownerToken: creds.ownerToken,
  };
}

async function decryptInboxRecordMetadata(
  record: InboxFileRecord,
  secretKey: string,
  inboxId: string,
): Promise<{ fileKey: CryptoKey; meta: FileMetadata | null }> {
  const fileKey = await unwrapFileKeyV2(
    record.wrapped_file_key,
    record.kem_ciphertext,
    record.wrapped_key_iv,
    secretKey,
    inboxId,
  );
  try {
    const metaIv = new Uint8Array(fromBase64Url(record.metadata_iv)) as Uint8Array<ArrayBuffer>;
    const meta = await decryptMetadata(fromBase64Url(record.encrypted_metadata), fileKey, metaIv);
    return { fileKey, meta };
  } catch {
    return { fileKey, meta: null };
  }
}

export async function toCommand(inboxUrlOrId: string, filePath: string, args: ParsedArgs): Promise<void> {
  const json = args.options["json"] === true;
  const defaultServer = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? "https://sealdrop.io";
  const target = parseInboxTarget(inboxUrlOrId, defaultServer);
  const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? target.origin;
  const plusToken = await loadPlusToken();
  const api = new ApiClient(server, plusToken);

  let targetInboxId: string;
  let info;
  let pinnedFingerprint: string | null;
  let verifiedDomain: string | null = null;
  if (target.kind === "domain") {
    const resolved = await api.inboxResolveDomain(target.domain);
    targetInboxId = resolved.inbox_id;
    pinnedFingerprint = resolved.fingerprint;
    verifiedDomain = resolved.domain;
    info = resolved;
  } else {
    targetInboxId = target.inboxId;
    pinnedFingerprint = target.pinnedFingerprint;
    info = await api.inboxPublicInfo(target.inboxId);
  }
  const computedFp = await computePublicKeyFingerprint(info.public_key);
  if (pinnedFingerprint && pinnedFingerprint !== computedFp) {
    throw new Error(
      `Security error: server public key fingerprint (${computedFp.slice(0, 12)}…) does not match pinned #fp= (${pinnedFingerprint.slice(0, 12)}…). Upload aborted.`,
    );
  }
  if (verifiedDomain && !json) {
    progress(`Verified via _sealdrop.${verifiedDomain} DNS TXT (fp: ${computedFp.slice(0, 8)}…${computedFp.slice(-6)})`, false);
  }
  if (!info.is_accepting) {
    const reason = info.unavailable_reason === "paused"
      ? "paused by its owner"
      : info.unavailable_reason === "inactive"
        ? "automatically paused due to owner inactivity"
        : info.unavailable_reason === "full"
          ? "temporarily full"
          : "unavailable";
    throw new Error(`Personal Sealed Inbox "${info.display_name}" is ${reason}`);
  }
  if (info.key_exchange !== KEY_EXCHANGE_XWING_V1) {
    throw new Error(`unsupported inbox key exchange: ${info.key_exchange}`);
  }

  const fileStat = await stat(filePath);
  if (!fileStat.isFile() || fileStat.size <= 0) throw new Error("input must be a non-empty regular file");
  if (fileStat.size > info.max_file_size_bytes) {
    throw new Error(`file (${formatBytes(fileStat.size)}) exceeds this inbox's ${formatBytes(info.max_file_size_bytes)} limit`);
  }

  let pin = stringOption(args.options, "pin");
  const pinFile = stringOption(args.options, "pin-file");
  if (!pin && pinFile) {
    pin = await readSecret("Upload PIN", pinFile);
  } else if (!pin && info.requires_pin) {
    pin = await readSecret("Upload PIN");
  }

  const authTimeoutSeconds = parseAuthTimeout(stringOption(args.options, "auth-timeout"));
  const authUrlFile = stringOption(args.options, "auth-url-file");
  const cliConfig = await api.config();
  const grant = await getUploadGrant(api, 1, CLI_RECEIVE_EXPIRY_PRESET, {
    json,
    noBrowser: args.options["no-browser"] === true,
    authTimeoutSeconds,
    ...(authUrlFile ? { authUrlFile } : {}),
    ...(plusToken ? { plusToken } : {}),
  }, cliConfig);

  const key = await generateFileKey();
  const fileIv = generateIV();
  const metadataIv = generateIV();
  const chunkCount = Math.max(1, Math.ceil(fileStat.size / CHUNK_SIZE_BYTES));

  const handle = await open(filePath, "r");
  try {
    const hashBar = new ProgressBar();
    if (!json) hashBar.start(fileStat.size, "Hashing");
    const hasher = createChainedHasher();
    for (let i = 0; i < chunkCount; i++) {
      const length = Math.min(CHUNK_SIZE_BYTES, fileStat.size - i * CHUNK_SIZE_BYTES);
      await hasher.update(await readRange(handle, i * CHUNK_SIZE_BYTES, length));
      if (!json) hashBar.update(Math.min((i + 1) * CHUNK_SIZE_BYTES, fileStat.size));
    }
    if (!json) hashBar.stop();
    const digest = hasher.digest();
    if (!digest) throw new Error("failed to hash input file");

    const senderName = stringOption(args.options, "from")?.trim();
    const note = stringOption(args.options, "note")?.trim();
    const metadata = await encryptMetadata(
      {
        filename: basename(filePath),
        mimeType: "application/octet-stream",
        sizeBytes: fileStat.size,
        storageFormat: "stream-v1",
        chunkSizeBytes: CHUNK_SIZE_BYTES,
        chunkCount,
        padded: true,
        sha256: toBase64Url(digest),
        ...(senderName ? { senderName: senderName.slice(0, 80) } : {}),
        ...(note ? { note: note.slice(0, 1000) } : {}),
      },
      key,
      metadataIv,
    );

    const wrapped = await wrapFileKeyV2(key, info.public_key, targetInboxId);
    const init = await api.inboxFileInit(
      targetInboxId,
      {
        size_bytes: fileStat.size,
        chunk_count: chunkCount,
        key_exchange: KEY_EXCHANGE_XWING_V1,
        encrypted_metadata: toBase64Url(metadata),
        metadata_iv: toBase64Url(exactArrayBuffer(metadataIv)),
        file_iv: toBase64Url(exactArrayBuffer(fileIv)),
        wrapped_file_key: wrapped.wrappedKey,
        kem_ciphertext: wrapped.kemCiphertext,
        wrapped_key_iv: wrapped.wrappedKeyIv,
      },
      {
        ...(pin ? { pin } : {}),
        ...(grant ? { grant } : {}),
      },
    );

    const partCount = Math.ceil(chunkCount / TRANSPORT_CHUNKS_PER_PART);
    const uploadBar = new ProgressBar();
    let uploadedBytes = 0;
    if (!json) uploadBar.start(fileStat.size, "Encrypting & uploading");
    for (let part = 0; part < partCount; part++) {
      const start = part * TRANSPORT_CHUNKS_PER_PART;
      const end = Math.min(chunkCount, start + TRANSPORT_CHUNKS_PER_PART);
      const encryptedChunks: Uint8Array[] = [];
      for (let index = start; index < end; index++) {
        const length = Math.min(CHUNK_SIZE_BYTES, fileStat.size - index * CHUNK_SIZE_BYTES);
        let plaintext = exactArrayBuffer(await readRange(handle, index * CHUNK_SIZE_BYTES, length));
        if (index === chunkCount - 1) plaintext = padToBlock(plaintext);
        encryptedChunks.push(new Uint8Array(await encryptChunk(plaintext, key, fileIv, index)));
      }
      const bytes = new Uint8Array(encryptedChunks.reduce((n, item) => n + item.byteLength, 0));
      let offset = 0;
      for (const item of encryptedChunks) {
        bytes.set(item, offset);
        offset += item.byteLength;
      }
      await retry(() => api.uploadInboxPart(targetInboxId, init.file_id, part, bytes));
      for (let c = start; c < end; c++) {
        uploadedBytes += Math.min(CHUNK_SIZE_BYTES, fileStat.size - c * CHUNK_SIZE_BYTES);
      }
      if (!json) uploadBar.update(uploadedBytes);
    }
    if (!json) uploadBar.stop();

    await retry(() => api.inboxComplete(targetInboxId, init.file_id));

    const result = {
      inboxId: targetInboxId,
      ...(verifiedDomain ? { verifiedDomain } : {}),
      displayName: info.display_name,
      fileId: init.file_id,
      sizeBytes: fileStat.size,
      expiresAt: init.expires_at,
      fingerprintVerified: Boolean(pinnedFingerprint),
    };
    if (json) {
      console.log(JSON.stringify(result));
    } else {
      console.log(`Delivered to: ${info.display_name}`);
      console.log(`File ID:      ${init.file_id}`);
      console.log(`Size:         ${formatBytes(fileStat.size)}`);
      console.log(`Expires:      ${init.expires_at}`);
    }
  } finally {
    await handle.close();
  }
}

export async function inboxCommand(
  subcommand: string | undefined,
  target: string | undefined,
  args: ParsedArgs,
): Promise<void> {
  const json = args.options["json"] === true;
  if (!subcommand) {
    throw new UsageError("usage: sealdrop inbox <create|list|download|pause|resume|burn> ...");
  }

  if (subcommand === "create") {
    const displayName = target?.trim();
    if (!displayName) throw new UsageError("usage: sealdrop inbox create <display-name> [--pin code] [--qr]");
    const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? "https://sealdrop.io";
    const plusToken = await loadPlusToken();
    const api = new ApiClient(server, plusToken);
    const cliConfig = await api.config();
    const authTimeoutSeconds = parseAuthTimeout(stringOption(args.options, "auth-timeout"));
    const authUrlFile = stringOption(args.options, "auth-url-file");
    const grant = await getUploadGrant(api, 1, CLI_RECEIVE_EXPIRY_PRESET, {
      json,
      noBrowser: args.options["no-browser"] === true,
      authTimeoutSeconds,
      ...(authUrlFile ? { authUrlFile } : {}),
      ...(plusToken ? { plusToken } : {}),
    }, cliConfig);

    let pin = stringOption(args.options, "pin");
    const pinFile = stringOption(args.options, "pin-file");
    if (!pin && pinFile) pin = await readSecret("Upload PIN", pinFile);

    const keyPair = await generateOwnerKeyPairV2();
    const ownerToken = generateInboxOwnerToken();
    const ownerTokenHash = await hashInboxOwnerToken(ownerToken);
    const fingerprint = await computePublicKeyFingerprint(keyPair.publicKey);

    const created = await api.inboxCreate(
      {
        public_key: keyPair.publicKey,
        key_exchange: KEY_EXCHANGE_XWING_V1,
        owner_token_hash: ownerTokenHash,
        display_name: displayName,
        ...(pin ? { upload_pin: pin } : {}),
      },
      grant,
    );

    const publicUrl = buildInboxLink(created.inbox_id, fingerprint, api.origin);
    const ownerUrl = buildInboxOwnerLink(created.inbox_id, keyPair.privateKeyFragment, ownerToken, api.origin);
    if (json) {
      console.log(JSON.stringify({ ...created, fingerprint, publicUrl, ownerUrl }));
      return;
    }
    console.log(`Personal Sealed Inbox created (${created.tier})`);
    console.log(`Public URL:   ${publicUrl}`);
    if (args.options["qr"]) console.log(terminalQr(publicUrl));
    console.log(`Owner URL:    ${ownerUrl}`);
    console.log(`DNS TXT hint: _sealdrop.<domain> TXT "v=sealdrop1; inbox=${created.inbox_id}; fp=${fingerprint}"`);
    progress("Warning: save the Owner URL in a password manager — SealDrop cannot recover it.", false);
    return;
  }

  if (!target) {
    throw new UsageError(`usage: sealdrop inbox ${subcommand} <owner-url>`);
  }
  const owner = parseInboxOwnerTarget(target);
  const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? owner.origin;
  const api = new ApiClient(server);

  if (subcommand === "list") {
    const res = await api.inboxOwnerFiles(owner.inboxId, owner.ownerToken);
    const entries = await Promise.all(
      res.files.map(async (record) => {
        const { meta } = await decryptInboxRecordMetadata(record, owner.secretKey, owner.inboxId);
        return {
          fileId: record.file_id,
          filename: meta?.filename ?? "(sealed)",
          sizeBytes: meta?.sizeBytes ?? record.size_bytes,
          senderName: meta?.senderName ?? null,
          note: meta?.note ?? null,
          expiresAt: record.expires_at,
        };
      }),
    );
    if (json) {
      console.log(JSON.stringify({ inbox: res.inbox, files: entries }));
      return;
    }
    console.log(`${res.inbox.display_name} (${res.inbox.is_paused ? "paused" : "active"})`);
    console.log(`Usage: ${res.inbox.file_count}/${res.inbox.max_files} files · ${formatBytes(res.inbox.storage_used_bytes)}/${formatBytes(res.inbox.max_storage_bytes)}`);
    if (entries.length === 0) {
      console.log("No pending files.");
      return;
    }
    for (const f of entries) {
      const from = f.senderName ? ` · from ${f.senderName}` : "";
      const note = f.note ? ` · "${f.note}"` : "";
      console.log(`- ${f.fileId}  ${f.filename} (${formatBytes(f.sizeBytes)})${from}${note}`);
    }
    return;
  }

  if (subcommand === "download") {
    const res = await api.inboxOwnerFiles(owner.inboxId, owner.ownerToken);
    const wantedFileId = stringOption(args.options, "file");
    const selected = wantedFileId ? res.files.filter((f) => f.file_id === wantedFileId) : res.files;
    if (selected.length === 0) throw new Error("no matching files found in inbox");
    const outDir = resolve(stringOption(args.options, "output") ?? ".");
    await mkdir(outDir, { recursive: true });
    const saved: Array<{ fileId: string; path: string; sizeBytes: number; integrity: string }> = [];

    for (const record of selected) {
      const { fileKey, meta } = await decryptInboxRecordMetadata(record, owner.secretKey, owner.inboxId);
      if (!meta) throw new Error(`could not decrypt metadata for ${record.file_id}`);
      const fileIv = new Uint8Array(fromBase64Url(record.file_iv)) as Uint8Array<ArrayBuffer>;
      const chunkCount = meta.chunkCount ?? record.chunk_count;
      const chunkSizeBytes = meta.chunkSizeBytes ?? CHUNK_SIZE_BYTES;
      const paddedLen = meta.paddedSizeBytes ?? (meta.padded ? Math.ceil(meta.sizeBytes / 4096) * 4096 : meta.sizeBytes);
      const encStream = await api.inboxOwnerBlob(owner.inboxId, record.file_id, owner.ownerToken);
      const plainStream = decryptStream(encStream, fileKey, fileIv, paddedLen, undefined, chunkSizeBytes);
      const reader = plainStream.getReader();
      const hasher = createChainedHasher();
      const parts: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const remaining = Math.max(0, meta.sizeBytes - total);
        if (remaining === 0) continue;
        const slice = value.byteLength > remaining ? value.slice(0, remaining) : value;
        parts.push(slice);
        await hasher.update(slice);
        total += slice.byteLength;
      }
      let integrity = "unavailable";
      if (meta.sha256) {
        const digest = hasher.digest();
        if (!digest || toBase64Url(digest) !== meta.sha256) {
          throw new Error(`integrity check failed for ${meta.filename}`);
        }
        integrity = "verified";
      }
      const outPath = join(outDir, safeFilename(meta.filename));
      const combined = new Uint8Array(total);
      let off = 0;
      for (const p of parts) {
        combined.set(p, off);
        off += p.byteLength;
      }
      await writeFile(outPath, combined);
      saved.push({ fileId: record.file_id, path: outPath, sizeBytes: total, integrity });
    }

    if (json) console.log(JSON.stringify({ saved }));
    else for (const s of saved) console.log(`Saved ${s.path} (${formatBytes(s.sizeBytes)}, integrity ${s.integrity})`);
    return;
  }

  if (subcommand === "pause" || subcommand === "resume") {
    const isPaused = subcommand === "pause";
    const res = await api.inboxPatch(owner.inboxId, owner.ownerToken, { is_paused: isPaused });
    if (json) console.log(JSON.stringify(res));
    else console.log(`${res.inbox.display_name}: ${isPaused ? "paused" : "resumed"}.`);
    return;
  }

  if (subcommand === "burn") {
    if (args.options["yes"] !== true && !stdin.isTTY) {
      throw new UsageError("burn requires --yes in non-interactive mode");
    }
    await api.inboxBurn(owner.inboxId, owner.ownerToken);
    if (json) console.log(JSON.stringify({ burned: true, inboxId: owner.inboxId }));
    else console.log("Personal Sealed Inbox permanently burned.");
    return;
  }

  throw new UsageError(`unknown inbox subcommand: ${subcommand}`);
}
