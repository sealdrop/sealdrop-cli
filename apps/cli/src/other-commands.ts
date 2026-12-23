import { decryptHandoffUrl, encryptHandoffUrl, formatHandoffCode, parseHandoffCode } from "@sealdrop/crypto";
import { ApiClient } from "./api.js";
import { UsageError } from "./errors.js";
import { terminalQr } from "./qr.js";
import { downloadCommand } from "./download.js";
import { stringOption, type ParsedArgs } from "./args.js";

const SEALDROP_ROUTE_PATTERNS = [
  /^\/s\/([A-Za-z0-9]+)$/,
  /^\/s\/([A-Za-z0-9]+)\/delete$/,
  /^\/r\/([A-Za-z0-9]+)$/,
  /^\/r\/([A-Za-z0-9]+)\/owner$/,
];

export function parseSealDropUrl(value: string): URL {
  let url: URL;
  try { url = new URL(value); } catch { throw new UsageError("not a SealDrop share, drop, owner, or delete URL"); }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new UsageError("not a SealDrop share, drop, owner, or delete URL");
  }
  if (!SEALDROP_ROUTE_PATTERNS.some((pattern) => pattern.test(url.pathname))) {
    throw new UsageError("not a SealDrop share, drop, owner, or delete URL");
  }
  return url;
}

export async function deleteCommand(value: string, args: ParsedArgs): Promise<void> {
  const url = new URL(value);
  const match = /^\/s\/([A-Za-z0-9]+)\/delete$/.exec(url.pathname);
  const token = new URLSearchParams(url.hash.slice(1)).get("token");
  if (!match?.[1] || !token) throw new Error("not a complete SealDrop delete URL");
  const api = new ApiClient(stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? url.origin);
  await api.delete(match[1], token);
  const result = { deleted: true, fileId: match[1] };
  if (args.options["json"]) console.log(JSON.stringify(result)); else console.log("File deleted.");
}

export async function handoffCommand(value: string, args: ParsedArgs): Promise<void> {
  const url = parseSealDropUrl(value);
  const api = new ApiClient(stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? url.origin);
  const encrypted = await encryptHandoffUrl(value);
  const result = await api.createOpenLink({
    encrypted_payload: encrypted.encryptedPayload, payload_iv: encrypted.payloadIv,
    kdf_salt: encrypted.kdfSalt, kdf_iterations: encrypted.kdfIterations,
  });
  const code = formatHandoffCode(result.handoff_id, encrypted.secret);
  if (args.options["json"]) console.log(JSON.stringify({ handoffCode: code, expiresAt: result.expires_at }));
  else { console.log(`Handoff code: ${code}`); if (args.options["qr"]) console.log(terminalQr(code)); }
}

export async function resolveHandoffCode(code: string, args: ParsedArgs): Promise<string> {
  const parsed = parseHandoffCode(code);
  if (!parsed) throw new UsageError("invalid handoff code format");
  const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? "https://sealdrop.io";
  const api = new ApiClient(server);
  const payload = await api.getOpenLink(parsed.handoffId);
  const decrypted = await decryptHandoffUrl(parsed.secret, {
    encryptedPayload: payload.encrypted_payload,
    payloadIv: payload.payload_iv,
    kdfSalt: payload.kdf_salt,
    kdfIterations: payload.kdf_iterations,
  });
  await api.consumeOpenLink(parsed.handoffId).catch(() => {});
  parseSealDropUrl(decrypted);
  return decrypted;
}

export async function openCommand(code: string, args: ParsedArgs): Promise<void> {
  const resolvedUrl = await resolveHandoffCode(code, args);
  const parsed = new URL(resolvedUrl);
  if (args.options["url-only"] !== true && /^\/s\/([A-Za-z0-9]+)$/.test(parsed.pathname)) {
    await downloadCommand(resolvedUrl, args);
    return;
  }
  if (args.options["json"]) console.log(JSON.stringify({ url: resolvedUrl }));
  else console.log(resolvedUrl);
}

function formatLimitBytes(bytes: number): string {
  const gib = bytes / (1024 * 1024 * 1024);
  if (gib >= 1) return Number.isInteger(gib) ? `${gib} GiB` : `${gib.toFixed(2)} GiB`;
  const mib = bytes / (1024 * 1024);
  if (mib >= 1) return `${mib.toFixed(1)} MiB`;
  return `${bytes} B`;
}

export async function limitsCommand(args: ParsedArgs): Promise<void> {
  const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? "https://sealdrop.io";
  const api = new ApiClient(server);
  const limits = await api.limits();
  if (args.options["json"]) {
    console.log(JSON.stringify(limits));
    return;
  }
  console.log(`Server:          ${api.origin}`);
  console.log(`Max file size:   ${formatLimitBytes(limits.free_max_file_size_bytes)}`);
  if (limits.free_daily_upload_bytes !== null) {
    console.log(`Daily upload:    ${formatLimitBytes(limits.free_daily_upload_bytes)} / day`);
  }
  if (limits.free_hourly_upload_count !== null) {
    console.log(`Hourly uploads:  ${limits.free_hourly_upload_count} / hour`);
  }
  if (limits.plus_max_file_size_bytes !== null) {
    const plusDaily = limits.plus_daily_upload_bytes !== null ? `, ${formatLimitBytes(limits.plus_daily_upload_bytes)} / day` : "";
    const plusHourly = limits.plus_hourly_upload_count !== null ? `, ${limits.plus_hourly_upload_count} / hour` : "";
    console.log(`SealDrop Plus:   ${formatLimitBytes(limits.plus_max_file_size_bytes)}${plusDaily}${plusHourly} (https://sealdrop.io/apps)`);
  }
  console.log(`Protocol max:    ${formatLimitBytes(limits.hard_max_file_size_bytes)}`);
}
