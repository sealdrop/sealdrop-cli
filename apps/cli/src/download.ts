import { open, rename, rm, stat } from "node:fs/promises";
import { basename, resolve } from "node:path";
import {
  CHUNK_SIZE_BYTES, createChainedHasher, decryptStream, decryptMetadata, fragmentToKey,
  fromBase64Url, parseAccessCodeFragment, parseHandoffCode, parsePassphraseFragment, parseSendFragment,
  paddedLength, toBase64Url, unwrapKeyWithAccessCode, unwrapKeyWithPassphrase,
} from "@sealdrop/crypto";
import { ApiClient } from "./api.js";
import { downloadP2PFile, isP2PUrl } from "./p2p.js";
import { IntegrityError, UsageError } from "./errors.js";
import { ProgressBar, progress, readSecret } from "./io.js";
import { resolveHandoffCode } from "./other-commands.js";
import { stringOption, type ParsedArgs } from "./args.js";

export function parseShareUrl(value: string): { url: URL; fileId: string } {
  let url: URL;
  try { url = new URL(value); } catch { throw new UsageError("not a SealDrop share URL"); }
  const match = /^\/s\/([A-Za-z0-9]+)$/.exec(url.pathname);
  if (!match?.[1]) throw new UsageError("not a SealDrop share URL");
  return { url, fileId: match[1] };
}

export async function downloadCommand(value: string, args: ParsedArgs): Promise<void> {
  const json = args.options["json"] === true;
  const targetValue = parseHandoffCode(value) ? await resolveHandoffCode(value, args) : value;
  if (isP2PUrl(targetValue)) {
    const result = await downloadP2PFile({
      shareUrl: targetValue,
      ...(stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"]
        ? { serverOverride: stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"]! }
        : {}),
      ...(stringOption(args.options, "output") ? { output: stringOption(args.options, "output")! } : {}),
      force: args.options["force"] === true,
      yes: args.options["yes"] === true,
      json,
    });
    if (json) console.log(JSON.stringify({ mode: "p2p", ...result }));
    else {
      console.log(`Saved ${result.path} (P2P integrity verified)`);
      if (result.note) console.log(`Note: ${result.note}`);
    }
    return;
  }
  const { url, fileId } = parseShareUrl(targetValue);
  const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? url.origin;
  const api = new ApiClient(server);
  const serverMeta = await api.metadata(fileId);
  let key: CryptoKey;
  const ac = parseAccessCodeFragment(url.hash);
  const pp = parsePassphraseFragment(url.hash);
  if (ac) {
    const code = await readSecret("Access code", stringOption(args.options, "access-code-file"));
    key = await unwrapKeyWithAccessCode(ac.wrappedKey, code, ac.salt, ac.iv);
  } else if (pp) {
    const passphrase = await readSecret("Passphrase", stringOption(args.options, "passphrase-file"));
    key = await unwrapKeyWithPassphrase(pp.wrappedKey, passphrase, pp.salt, pp.iv);
  } else {
    const fragment = parseSendFragment(url.hash);
    if (!fragment) throw new UsageError("share URL has no encryption key");
    key = await fragmentToKey(fragment);
  }
  const metadata = await decryptMetadata(fromBase64Url(serverMeta.encrypted_metadata), key, new Uint8Array(fromBase64Url(serverMeta.metadata_iv)) as Uint8Array<ArrayBuffer>);
  const count = metadata.chunkCount ?? serverMeta.chunk_count ?? 1;
  const chunkSize = metadata.chunkSizeBytes ?? CHUNK_SIZE_BYTES;
  const finalReal = metadata.sizeBytes - (count - 1) * chunkSize;
  const decryptLength = metadata.paddedSizeBytes
    ?? (metadata.padded ? (count - 1) * chunkSize + paddedLength(Math.max(0, finalReal)) : metadata.sizeBytes);
  const target = resolve(stringOption(args.options, "output") ?? basename(metadata.filename));
  const temp = `${target}.part`;
  if (!args.options["force"]) {
    await stat(target).then(() => { throw new Error(`output already exists: ${target}`); }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== "ENOENT") throw error;
    });
  }
  await rm(temp, { force: true });
  const output = await open(temp, "wx");
  let written = 0;
  let integrity: "verified" | "unavailable" = "unavailable";
  try {
    const dlBar = new ProgressBar();
    if (!json) dlBar.start(metadata.sizeBytes, "Downloading");
    const decrypted = decryptStream(await api.blob(fileId), key, new Uint8Array(fromBase64Url(serverMeta.file_iv)) as Uint8Array<ArrayBuffer>, decryptLength, undefined, chunkSize);
    const reader = decrypted.getReader();
    const hasher = createChainedHasher();
    while (true) {
      const { done, value: chunk } = await reader.read();
      if (done) break;
      const remaining = metadata.sizeBytes - written;
      if (remaining <= 0) continue;
      const original = chunk.subarray(0, Math.min(chunk.byteLength, remaining));
      await output.write(original);
      await hasher.update(original);
      written += original.byteLength;
      if (!json) dlBar.update(written);
    }
    if (!json) dlBar.stop();
    if (written !== metadata.sizeBytes) throw new IntegrityError("download ended before the declared file size");
    if (metadata.sha256) {
      const digest = hasher.digest();
      if (!digest || toBase64Url(digest) !== metadata.sha256) throw new IntegrityError("file integrity verification failed");
      integrity = "verified";
    }
    await output.sync();
    await output.close();
    if (args.options["force"]) await rm(target, { force: true });
    await rename(temp, target);
  } catch (error) {
    await output.close().catch(() => {});
    await rm(temp, { force: true });
    throw error;
  }
  const note = metadata.note?.trim() || undefined;
  const result = { path: target, filename: metadata.filename, sizeBytes: metadata.sizeBytes, integrity, ...(note ? { note } : {}) };
  if (json) console.log(JSON.stringify(result));
  else {
    console.log(`Saved ${target} (${integrity === "verified" ? "integrity verified" : "no integrity digest"})`);
    if (note) console.log(`Note: ${note}`);
  }
}
