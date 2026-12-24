import { decryptHandoffUrl, encryptHandoffUrl, formatHandoffCode, parseHandoffCode } from "@sealdrop/crypto";
import { ApiClient } from "./api.js";
import { UsageError } from "./errors.js";
import { terminalQr } from "./qr.js";
import { downloadCommand } from "./download.js";
import { stringOption, type ParsedArgs } from "./args.js";
import { clearPlusToken, isPlausiblePlusToken, loadPlusToken, savePlusToken } from "./plus-store.js";

const SEALDROP_ROUTE_PATTERNS = [
  /^\/s\/([A-Za-z0-9]+)$/,
  /^\/s\/([A-Za-z0-9]+)\/delete$/,
  /^\/r\/([A-Za-z0-9]+)$/,
  /^\/r\/([A-Za-z0-9]+)\/owner$/,
  /^\/to\/([a-f0-9]{32})$/,
  /^\/to\/([a-f0-9]{32})\/owner$/,
  /^\/to\/@?[a-z0-9.-]+\.[a-z]{2,63}$/i,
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

export function parseDeleteUrl(value: string): { fileId: string; token: string; origin: string } {
  let url: URL;
  try { url = new URL(value); } catch { throw new UsageError("not a complete SealDrop delete URL"); }
  const match = /^\/s\/([A-Za-z0-9]+)\/delete$/.exec(url.pathname);
  const token = new URLSearchParams(url.hash.slice(1)).get("token");
  if (!match?.[1] || !token) throw new UsageError("not a complete SealDrop delete URL");
  return { fileId: match[1], token, origin: url.origin };
}

export async function statusCommand(value: string, args: ParsedArgs): Promise<void> {
  const { fileId, token, origin } = parseDeleteUrl(value);
  const api = new ApiClient(stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? origin);
  const status = await api.status(fileId, token);
  if (args.options["json"]) {
    console.log(JSON.stringify({ fileId, ...status }));
    return;
  }
  console.log(`File ID:         ${fileId}`);
  console.log(`Status:          ${status.status}`);
  console.log(`Storage purged:  ${status.storage_cleaned ? "yes" : "no"}`);
  console.log(`Expires:         ${status.expires_at}`);
}

export async function deleteCommand(value: string, args: ParsedArgs): Promise<void> {
  const { fileId, token, origin } = parseDeleteUrl(value);
  const api = new ApiClient(stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? origin);
  await api.delete(fileId, token);
  const result = { deleted: true, fileId };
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

export async function plusCommand(
  subcommand: string | undefined,
  value: string | undefined,
  args: ParsedArgs,
): Promise<void> {
  const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? "https://sealdrop.io";
  if (subcommand === "activate") {
    if (!value || !isPlausiblePlusToken(value)) {
      throw new UsageError("usage: sealdrop plus activate <sdp_v1.payload.sig>");
    }
    const api = new ApiClient(server);
    const status = await api.plusStatus(value.trim());
    if (!status.active) {
      throw new Error(`token rejected by server${status.reason ? ` (${status.reason})` : ""}`);
    }
    const path = await savePlusToken(value.trim());
    if (args.options["json"]) {
      console.log(JSON.stringify({ saved: path, ...status }));
      return;
    }
    console.log(`SealDrop Plus activated (${status.plan ?? "plus"}).`);
    console.log(`Max file size:   ${formatLimitBytes(status.limits.max_file_size_bytes)}`);
    if (status.expires_at) console.log(`Expires:         ${status.expires_at}`);
    console.log(`Saved to:        ${path}`);
    return;
  }
  if (subcommand === "status") {
    const token = await loadPlusToken();
    const api = new ApiClient(server, token);
    const status = await api.plusStatus();
    if (args.options["json"]) {
      console.log(JSON.stringify({ configured: Boolean(token), ...status }));
      return;
    }
    console.log(`Tier:            ${status.active ? `SealDrop Plus (${status.plan ?? "plus"})` : "Free"}`);
    console.log(`Max file size:   ${formatLimitBytes(status.limits.max_file_size_bytes)}`);
    if (status.expires_at) console.log(`Expires:         ${status.expires_at}`);
    if (!status.active && token && status.reason) console.log(`Token status:    ${status.reason}`);
    return;
  }
  if (subcommand === "clear") {
    const removed = await clearPlusToken();
    if (args.options["json"]) {
      console.log(JSON.stringify({ removed }));
      return;
    }
    console.log(removed ? "SealDrop Plus token removed." : "No saved SealDrop Plus token found.");
    return;
  }
  throw new UsageError("usage: sealdrop plus <activate <token>|status|clear>");
}

export async function limitsCommand(args: ParsedArgs): Promise<void> {
  const server = stringOption(args.options, "server") ?? process.env["SEALDROP_SERVER"] ?? "https://sealdrop.io";
  const token = await loadPlusToken();
  const api = new ApiClient(server, token);
  const limits = await api.limits();
  const plusStatus = token ? await api.plusStatus().catch(() => null) : null;
  if (args.options["json"]) {
    console.log(JSON.stringify(plusStatus?.active ? { ...limits, plus_active: true, active_limits: plusStatus.limits } : limits));
    return;
  }
  console.log(`Server:          ${api.origin}`);
  if (plusStatus?.active) {
    console.log(`Active tier:     SealDrop Plus (${formatLimitBytes(plusStatus.limits.max_file_size_bytes)})`);
  }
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
