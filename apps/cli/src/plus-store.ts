import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

const PLUS_TOKEN_PATTERN = /^sdp_v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

export function isPlausiblePlusToken(value: string): boolean {
  return PLUS_TOKEN_PATTERN.test(value.trim());
}

export function plusConfigPath(env: NodeJS.ProcessEnv = process.env): string {
  const configHome = env["XDG_CONFIG_HOME"]?.trim() || join(homedir(), ".config");
  return join(configHome, "sealdrop", "plus.json");
}

export async function loadPlusToken(env: NodeJS.ProcessEnv = process.env): Promise<string | undefined> {
  const fromEnv = env["SEALDROP_PLUS_TOKEN"]?.trim();
  if (fromEnv && isPlausiblePlusToken(fromEnv)) return fromEnv;
  try {
    const raw = await readFile(plusConfigPath(env), "utf8");
    const parsed = JSON.parse(raw) as { token?: unknown };
    if (typeof parsed.token === "string" && isPlausiblePlusToken(parsed.token)) {
      return parsed.token.trim();
    }
  } catch {
    // Missing or unreadable config file simply means Free tier.
  }
  return undefined;
}

export async function savePlusToken(token: string, env: NodeJS.ProcessEnv = process.env): Promise<string> {
  const trimmed = token.trim();
  if (!isPlausiblePlusToken(trimmed)) {
    throw new Error("invalid SealDrop Plus token format (expected sdp_v1.<payload>.<sig>)");
  }
  const path = plusConfigPath(env);
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  await writeFile(path, `${JSON.stringify({ token: trimmed }, null, 2)}\n`, { mode: 0o600 });
  return path;
}

export async function clearPlusToken(env: NodeJS.ProcessEnv = process.env): Promise<boolean> {
  const path = plusConfigPath(env);
  try {
    await rm(path, { force: false });
    return true;
  } catch {
    return false;
  }
}
