import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, realpath, rename, rm, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { ML_DSA_65_ALG, verifyEcdsa, verifyMlDsa } from "../scripts/manifest-crypto.mjs";
import { CliError, EXIT_CODES, IntegrityError } from "./errors.js";
import { CLI_MANIFEST_PQ_PUBLIC_KEY_PEM, CLI_MANIFEST_PUBLIC_KEY_PEM } from "./release-keys.js";
import { VERSION } from "./version.js";
import type { ParsedArgs } from "./args.js";

const RELEASES_API_URL = "https://api.github.com/repos/sealdrop/sealdrop-cli/releases/latest";

export type InstallMethod = "standalone" | "npm" | "npx" | "source";

export interface ReleaseAsset {
  path: string;
  sha256: string;
}

export interface ReleaseManifestPayload {
  schema: string;
  version: string;
  commit: string;
  built: string;
  assets: ReleaseAsset[];
}

export interface UpgradeDeps {
  fetchImpl?: typeof fetch;
  isSea?: boolean;
  scriptPath?: string;
  execPath?: string;
  platform?: NodeJS.Platform;
  arch?: NodeJS.Architecture;
  currentVersion?: string;
  runNpmUpgrade?: (version: string, json: boolean) => void;
  replaceBinary?: (targetPath: string, bytes: Buffer) => Promise<void>;
  ecdsaPublicKeyPem?: string;
  pqPublicKeyPem?: string;
}

function parseVersion(value: string): [number, number, number] {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(value.trim().replace(/^v/, ""));
  if (!match) throw new CliError("error", `invalid release version: ${value}`, EXIT_CODES.GENERAL);
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

export function compareVersions(a: string, b: string): number {
  const left = parseVersion(a);
  const right = parseVersion(b);
  for (let i = 0; i < 3; i++) {
    if (left[i]! !== right[i]!) return left[i]! < right[i]! ? -1 : 1;
  }
  return 0;
}

export function releaseAssetName(
  version: string,
  platform: NodeJS.Platform = process.platform,
  arch: NodeJS.Architecture = process.arch,
): string {
  parseVersion(version);
  const osName = platform === "darwin" ? "macos" : platform === "linux" ? "linux" : platform === "win32" ? "windows" : null;
  if (!osName) throw new CliError("error", `unsupported platform for self-upgrade: ${platform}`, EXIT_CODES.GENERAL);
  if (arch !== "x64" && arch !== "arm64") {
    throw new CliError("error", `unsupported architecture for self-upgrade: ${arch}`, EXIT_CODES.GENERAL);
  }
  return `sealdrop-${version}-${osName}-${arch}${platform === "win32" ? ".exe" : ""}`;
}

export function releaseBaseUrl(version: string): string {
  parseVersion(version);
  return `https://github.com/sealdrop/sealdrop-cli/releases/download/v${version}`;
}

export function detectSeaBinary(): boolean {
  const proc = process as unknown as { getBuiltinModule?: (id: string) => unknown };
  const sea = proc.getBuiltinModule?.("node:sea") as { isSea?: () => boolean } | undefined;
  return Boolean(sea?.isSea?.());
}

export function detectInstallMethod(isSea: boolean, scriptPath: string): InstallMethod {
  if (isSea) return "standalone";
  if (/(^|[\\/])_npx[\\/]/.test(scriptPath)) return "npx";
  if (/node_modules[\\/]@sealdrop[\\/]cli([\\/]|$)/.test(scriptPath)) return "npm";
  return "source";
}

export async function fetchLatestVersion(fetchImpl: typeof fetch = fetch): Promise<string> {
  let response: Response;
  try {
    response = await fetchImpl(RELEASES_API_URL, {
      headers: {
        "Accept": "application/vnd.github+json",
        "User-Agent": `sealdrop-cli/${VERSION}`,
      },
    });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new CliError("network_error", `failed to check for updates: ${detail}`, EXIT_CODES.NETWORK, { cause: error });
  }
  if (!response.ok) {
    throw new CliError("api_error", `GitHub release lookup failed (${response.status})`, EXIT_CODES.NETWORK);
  }
  const body = await response.json() as { tag_name?: unknown };
  if (typeof body.tag_name !== "string") throw new CliError("api_error", "GitHub release response has no tag_name", EXIT_CODES.NETWORK);
  const version = body.tag_name.trim().replace(/^v/, "");
  parseVersion(version);
  return version;
}

export function verifyReleaseManifest(
  manifestText: string,
  expectedVersion?: string,
  ecdsaPublicKeyPem: string | undefined = CLI_MANIFEST_PUBLIC_KEY_PEM,
  pqPublicKeyPem: string | undefined = CLI_MANIFEST_PQ_PUBLIC_KEY_PEM,
): ReleaseManifestPayload {
  let raw: unknown;
  try { raw = JSON.parse(manifestText); }
  catch { throw new IntegrityError("invalid CLI release manifest JSON"); }
  if (typeof raw !== "object" || raw === null) throw new IntegrityError("invalid CLI release manifest");
  const manifest = raw as { payload?: unknown; signature?: { value?: unknown; pq?: { alg?: unknown; value?: unknown } } };
  if (typeof manifest.payload !== "string" || !manifest.payload) {
    throw new IntegrityError("CLI release manifest is missing payload");
  }
  const ecdsaValue = manifest.signature?.value;
  const pq = manifest.signature?.pq;
  if (typeof ecdsaValue !== "string" || !ecdsaValue) {
    throw new IntegrityError("CLI release manifest is missing classical signature");
  }
  if (pq?.alg !== ML_DSA_65_ALG || typeof pq.value !== "string" || !pq.value) {
    throw new IntegrityError("CLI release manifest is missing ML-DSA-65 signature");
  }
  if (!verifyEcdsa(manifest.payload, ecdsaValue, ecdsaPublicKeyPem ?? CLI_MANIFEST_PUBLIC_KEY_PEM)) {
    throw new IntegrityError("CLI release manifest ECDSA signature verification failed");
  }
  if (!verifyMlDsa(manifest.payload, pq.value, pqPublicKeyPem ?? CLI_MANIFEST_PQ_PUBLIC_KEY_PEM)) {
    throw new IntegrityError("CLI release manifest ML-DSA-65 signature verification failed");
  }

  let payload: unknown;
  try { payload = JSON.parse(manifest.payload); }
  catch { throw new IntegrityError("CLI release manifest payload is not valid JSON"); }
  if (typeof payload !== "object" || payload === null) throw new IntegrityError("invalid CLI release manifest payload");
  const record = payload as Record<string, unknown>;
  if (record["schema"] !== "https://sealdrop.io/schemas/cli-manifest-v2.json") {
    throw new IntegrityError("CLI release manifest schema is not v2");
  }
  if (typeof record["version"] !== "string") throw new IntegrityError("CLI release manifest has no version");
  parseVersion(record["version"]);
  if (expectedVersion && record["version"] !== expectedVersion) {
    throw new IntegrityError(`CLI release manifest version ${record["version"]} does not match expected ${expectedVersion}`);
  }
  if (!Array.isArray(record["assets"])) throw new IntegrityError("CLI release manifest has no assets list");
  const assets: ReleaseAsset[] = [];
  for (const item of record["assets"]) {
    if (typeof item !== "object" || item === null) throw new IntegrityError("invalid CLI release asset entry");
    const entry = item as Record<string, unknown>;
    if (typeof entry["path"] !== "string" || typeof entry["sha256"] !== "string" || !/^[a-f0-9]{64}$/.test(entry["sha256"])) {
      throw new IntegrityError("invalid CLI release asset entry");
    }
    assets.push({ path: entry["path"], sha256: entry["sha256"] });
  }
  return {
    schema: record["schema"],
    version: record["version"],
    commit: typeof record["commit"] === "string" ? record["commit"] : "",
    built: typeof record["built"] === "string" ? record["built"] : "",
    assets,
  };
}

async function fetchBytes(url: string, fetchImpl: typeof fetch): Promise<Buffer> {
  let response: Response;
  try {
    response = await fetchImpl(url, { headers: { "User-Agent": `sealdrop-cli/${VERSION}` } });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new CliError("network_error", `download failed: ${detail}`, EXIT_CODES.NETWORK, { cause: error });
  }
  if (!response.ok) {
    throw new CliError("api_error", `download failed (${response.status}): ${url}`, EXIT_CODES.NETWORK);
  }
  return Buffer.from(await response.arrayBuffer());
}

export async function replaceStandaloneBinary(targetPath: string, bytes: Buffer): Promise<void> {
  const dir = dirname(targetPath);
  const tempPath = join(dir, `.${basename(targetPath)}.update-${process.pid}-${Date.now()}`);
  try {
    await writeFile(tempPath, bytes, { mode: 0o755 });
    await chmod(tempPath, 0o755).catch(() => {});
    if (process.platform === "win32") {
      const backupPath = `${targetPath}.old-${Date.now()}`;
      try {
        await rename(targetPath, backupPath);
        await rename(tempPath, targetPath);
      } catch (error) {
        await rm(tempPath, { force: true }).catch(() => {});
        await rename(backupPath, targetPath).catch(() => {});
        throw error;
      }
      await rm(backupPath, { force: true }).catch(() => {});
      return;
    }
    await rename(tempPath, targetPath);
  } catch (error) {
    await rm(tempPath, { force: true }).catch(() => {});
    const detail = error instanceof Error ? error.message : String(error);
    throw new CliError(
      "error",
      `failed to replace ${targetPath}: ${detail}. Reinstall with sufficient permissions or run the installer script.`,
      EXIT_CODES.GENERAL,
      { cause: error },
    );
  }
}

function runNpmUpgrade(version: string, json: boolean): void {
  const npm = process.platform === "win32" ? "npm.cmd" : "npm";
  const result = spawnSync(npm, ["install", "--global", `@sealdrop/cli@${version}`], {
    stdio: json ? ["ignore", "pipe", "pipe"] : "inherit",
    encoding: "utf8",
    shell: process.platform === "win32",
  });
  if (result.error) {
    throw new CliError("error", `failed to run npm: ${result.error.message}`, EXIT_CODES.GENERAL, { cause: result.error });
  }
  if (result.status !== 0) {
    const detail = json ? `${result.stderr ?? ""}${result.stdout ?? ""}`.trim() : "";
    throw new CliError(
      "error",
      `npm upgrade failed${detail ? `: ${detail.slice(-300)}` : ""}`,
      EXIT_CODES.GENERAL,
    );
  }
}

export async function upgradeCommand(args: ParsedArgs, deps: UpgradeDeps = {}): Promise<void> {
  const json = args.options["json"] === true;
  const checkOnly = args.options["check"] === true;
  const force = args.options["force"] === true;
  const fetchImpl = deps.fetchImpl ?? fetch;
  const currentVersion = deps.currentVersion ?? VERSION;
  const platform = deps.platform ?? process.platform;
  const arch = deps.arch ?? process.arch;
  const installMethod = detectInstallMethod(
    deps.isSea ?? detectSeaBinary(),
    deps.scriptPath ?? process.argv[1] ?? "",
  );

  const latestVersion = await fetchLatestVersion(fetchImpl);
  const updateAvailable = compareVersions(latestVersion, currentVersion) > 0;
  const base = { currentVersion, latestVersion, updateAvailable, installMethod };

  if (checkOnly || (!updateAvailable && !force)) {
    const output = { ...base, updated: false };
    if (json) console.log(JSON.stringify(output));
    else if (!updateAvailable) console.log(`SealDrop CLI ${currentVersion} is already up to date (latest: ${latestVersion}).`);
    else console.log(`Update available: ${currentVersion} → ${latestVersion}. Run 'sealdrop upgrade' to install it.`);
    return;
  }

  let targetPath: string | undefined;
  if (installMethod === "standalone") {
    const asset = releaseAssetName(latestVersion, platform, arch);
    const baseUrl = releaseBaseUrl(latestVersion);
    const manifestBytes = await fetchBytes(`${baseUrl}/cli-manifest.json`, fetchImpl);
    const manifest = verifyReleaseManifest(
      manifestBytes.toString("utf8"),
      latestVersion,
      deps.ecdsaPublicKeyPem,
      deps.pqPublicKeyPem,
    );
    const assetEntry = manifest.assets.find((entry) => entry.path === asset);
    if (!assetEntry) throw new IntegrityError(`release manifest has no entry for ${asset}`);
    const binaryBytes = await fetchBytes(`${baseUrl}/${asset}`, fetchImpl);
    const digest = createHash("sha256").update(binaryBytes).digest("hex");
    if (digest !== assetEntry.sha256) {
      throw new IntegrityError(`checksum mismatch for ${asset} (expected ${assetEntry.sha256}, got ${digest})`);
    }
    const execPath = deps.execPath ?? process.execPath;
    targetPath = await realpath(execPath).catch(() => execPath);
    await (deps.replaceBinary ?? replaceStandaloneBinary)(targetPath, binaryBytes);
  } else if (installMethod === "npm") {
    (deps.runNpmUpgrade ?? runNpmUpgrade)(latestVersion, json);
  } else if (installMethod === "npx") {
    throw new CliError(
      "error",
      "This CLI is running from npx; use 'npx --package @sealdrop/cli@latest sealdrop <command>' to run the latest version.",
      EXIT_CODES.GENERAL,
    );
  } else {
    throw new CliError(
      "error",
      "Self-upgrade is only supported for the standalone binary and global npm installs. Run 'npm install --global @sealdrop/cli@latest' or reinstall the standalone binary.",
      EXIT_CODES.GENERAL,
    );
  }

  const output = {
    ...base,
    updated: true,
    ...(targetPath ? { path: targetPath } : {}),
  };
  if (json) console.log(JSON.stringify(output));
  else console.log(`Upgraded SealDrop CLI ${currentVersion} → ${latestVersion} (${installMethod}).`);
}
