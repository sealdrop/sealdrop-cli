import { spawn } from "node:child_process";
import { randomBytes, createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { stderr } from "node:process";
import type { CliConfigResponse } from "@sealdrop/shared";
import { ApiClient } from "./api.js";
import { AuthorizationError } from "./errors.js";
import { progress } from "./io.js";

export const DEFAULT_AUTH_TIMEOUT_SECONDS = 300;
const DEFAULT_POLL_INTERVAL_MS = 1500;

export interface AuthOptions {
  json: boolean;
  noBrowser: boolean;
  authTimeoutSeconds: number;
  authUrlFile?: string;
  plusToken?: string;
  /** Test hook; defaults to 1.5 seconds. */
  pollIntervalMs?: number;
}

function base64url(value: Buffer): string { return value.toString("base64url"); }

export function shouldOpenBrowser(
  noBrowser: boolean,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (noBrowser) return false;
  if (/^(1|true|yes)$/i.test(env["CI"] ?? "")) return false;
  if (env["SSH_CONNECTION"] || env["SSH_TTY"]) return false;
  if (platform === "linux" && !env["DISPLAY"] && !env["WAYLAND_DISPLAY"]) return false;
  return true;
}

function openBrowser(url: string): boolean {
  const command = process.platform === "darwin" ? "open" : process.platform === "win32" ? "rundll32.exe" : "xdg-open";
  const args = process.platform === "win32" ? ["url.dll,FileProtocolHandler", url] : [url];
  try {
    const child = spawn(command, args, { detached: true, stdio: "ignore" });
    child.on("error", () => {});
    child.unref();
    return true;
  } catch { return false; }
}

export async function getUploadGrant(
  api: ApiClient,
  sizeBytes: number,
  expiryPreset: string,
  options: AuthOptions,
  preFetchedConfig?: CliConfigResponse,
): Promise<{ id: string; secret: string } | undefined> {
  const config = preFetchedConfig ?? await api.config();
  if (!config.upload_authorization_required) return undefined;

  const deviceSecret = base64url(randomBytes(32));
  const requestNonce = base64url(randomBytes(32));
  const secretProof = createHash("sha256").update(deviceSecret).digest("base64url");
  const url = new URL(config.verification_url);
  url.searchParams.set("request_nonce", requestNonce);
  url.searchParams.set("secret_proof", secretProof);
  url.searchParams.set("size_bytes", String(sizeBytes));
  url.searchParams.set("expiry_preset", expiryPreset);
  const freeLimitBytes = config.free_max_file_size_bytes ?? 2 * 1024 * 1024 * 1024;
  const needsPlusInHash = expiryPreset !== "p2p" && Boolean(options.plusToken?.trim()) && sizeBytes > freeLimitBytes;
  if (needsPlusInHash) {
    url.hash = `plus=${encodeURIComponent(options.plusToken!.trim())}`;
  }

  const deadline = Date.now() + options.authTimeoutSeconds * 1000;
  const opened = shouldOpenBrowser(options.noBrowser) ? openBrowser(url.href) : false;

  if (options.authUrlFile) {
    await writeFile(options.authUrlFile, `${url.href}\n`, { mode: 0o600 });
  }

  const logUrl = needsPlusInHash && opened
    ? `${url.origin}${url.pathname}${url.search}`
    : url.href;

  if (options.json) {
    stderr.write(`${JSON.stringify({
      event: "authorization_required",
      url: logUrl,
      expiresAt: new Date(deadline).toISOString(),
      browserOpened: opened,
    })}\n`);
  } else {
    progress(opened
      ? `Approve this upload in the browser…\nIf it did not open, visit: ${logUrl}`
      : `Open this URL to authorize the upload:\n${logUrl}`, false);
  }

  const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  while (Date.now() < deadline) {
    const status = await api.authorizeStatus(requestNonce, deviceSecret);
    if (status.status === "approved") return { id: status.grant_id, secret: deviceSecret };
    await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
  }
  throw new AuthorizationError(`CLI upload authorization timed out after ${options.authTimeoutSeconds}s`);
}
