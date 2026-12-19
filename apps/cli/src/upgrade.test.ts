import { afterEach, describe, expect, it, vi } from "vitest";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ML_DSA_65_ALG,
  keyPairFromPqSeed,
  rawPublicKeyToSpkiPem,
  signEcdsa,
  signMlDsa,
} from "../scripts/manifest-crypto.mjs";
import {
  compareVersions,
  detectInstallMethod,
  releaseAssetName,
  replaceStandaloneBinary,
  upgradeCommand,
  verifyReleaseManifest,
} from "./upgrade.js";

function testKeys() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    ecdsaPublicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    ecdsaPrivateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

function signedManifest(payload: Record<string, unknown>, ecdsaPrivateKeyPem: string, seed: Uint8Array): string {
  const payloadText = JSON.stringify(payload);
  return JSON.stringify({
    payload: payloadText,
    signature: {
      alg: "SHA256withECDSA",
      value: signEcdsa(payloadText, ecdsaPrivateKeyPem),
      pq: { alg: ML_DSA_65_ALG, value: signMlDsa(payloadText, seed) },
    },
  });
}

describe("upgrade helpers", () => {
  it("compares versions and maps release assets", () => {
    expect(compareVersions("0.2.0", "0.1.9")).toBe(1);
    expect(compareVersions("0.2.0", "0.2.0")).toBe(0);
    expect(compareVersions("0.1.10", "0.1.9")).toBe(1);
    expect(releaseAssetName("0.2.0", "darwin", "arm64")).toBe("sealdrop-0.2.0-macos-arm64");
    expect(releaseAssetName("0.2.0", "linux", "x64")).toBe("sealdrop-0.2.0-linux-x64");
    expect(releaseAssetName("0.2.0", "win32", "x64")).toBe("sealdrop-0.2.0-windows-x64.exe");
  });

  it("detects standalone, npm, npx, and source executions", () => {
    expect(detectInstallMethod(true, "/usr/local/bin/sealdrop")).toBe("standalone");
    expect(detectInstallMethod(false, "/usr/local/lib/node_modules/@sealdrop/cli/apps/cli/dist/index.js")).toBe("npm");
    expect(detectInstallMethod(false, "/home/u/.npm/_npx/abc/node_modules/@sealdrop/cli/dist/index.js")).toBe("npx");
    expect(detectInstallMethod(false, "/repo/apps/cli/dist/index.js")).toBe("source");
  });

  it("verifies hybrid release manifests and rejects tampering or missing PQ signatures", () => {
    const ecdsa = testKeys();
    const seed = new Uint8Array(randomBytes(32));
    const pqPublicKeyPem = rawPublicKeyToSpkiPem(keyPairFromPqSeed(seed).publicKey);
    const payload = {
      schema: "https://sealdrop.io/schemas/cli-manifest-v2.json",
      version: "9.9.9",
      commit: "abc123",
      built: "2026-12-19T00:00:00.000Z",
      assets: [{ path: "sealdrop-9.9.9-linux-x64", sha256: "a".repeat(64) }],
    };
    const manifest = signedManifest(payload, ecdsa.ecdsaPrivateKeyPem, seed);
    expect(verifyReleaseManifest(manifest, "9.9.9", ecdsa.ecdsaPublicKeyPem, pqPublicKeyPem).version).toBe("9.9.9");
    expect(() => verifyReleaseManifest(manifest, "9.9.8", ecdsa.ecdsaPublicKeyPem, pqPublicKeyPem)).toThrow(/does not match/);
    expect(() => verifyReleaseManifest(manifest.replace("9.9.9", "9.9.8"), "9.9.9", ecdsa.ecdsaPublicKeyPem, pqPublicKeyPem)).toThrow();

    const parsed = JSON.parse(manifest) as { signature: { pq?: unknown } };
    delete parsed.signature.pq;
    expect(() => verifyReleaseManifest(JSON.stringify(parsed), "9.9.9", ecdsa.ecdsaPublicKeyPem, pqPublicKeyPem)).toThrow(/ML-DSA-65/);

    const otherSeed = new Uint8Array(randomBytes(32));
    const otherPqPem = rawPublicKeyToSpkiPem(keyPairFromPqSeed(otherSeed).publicKey);
    expect(() => verifyReleaseManifest(manifest, "9.9.9", ecdsa.ecdsaPublicKeyPem, otherPqPem)).toThrow(/ML-DSA-65 signature/);
  });

  it("replaces a standalone binary in place", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sealdrop-upgrade-"));
    try {
      const target = join(dir, "sealdrop");
      await writeFile(target, "old binary");
      await replaceStandaloneBinary(target, Buffer.from("new binary"));
      expect(await readFile(target, "utf8")).toBe("new binary");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("upgradeCommand", () => {
  afterEach(() => vi.restoreAllMocks());

  it("verifies and replaces a standalone binary with --json output", async () => {
    const ecdsa = testKeys();
    const seed = new Uint8Array(randomBytes(32));
    const pqPublicKeyPem = rawPublicKeyToSpkiPem(keyPairFromPqSeed(seed).publicKey);
    const binary = Buffer.from("new release binary");
    const sha256 = createHash("sha256").update(binary).digest("hex");
    const payload = {
      schema: "https://sealdrop.io/schemas/cli-manifest-v2.json",
      version: "9.9.9",
      commit: "abc123",
      built: "2026-12-19T00:00:00.000Z",
      assets: [{ path: "sealdrop-9.9.9-linux-x64", sha256 }],
    };
    const manifest = signedManifest(payload, ecdsa.ecdsaPrivateKeyPem, seed);
    const fetchImpl = vi.fn(async (input: string | URL | Request) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url === "https://api.github.com/repos/sealdrop/sealdrop-cli/releases/latest") {
        return Response.json({ tag_name: "v9.9.9" });
      }
      if (url.endsWith("/cli-manifest.json")) return new Response(manifest);
      if (url.endsWith("/sealdrop-9.9.9-linux-x64")) return new Response(binary);
      return new Response("not found", { status: 404 });
    });
    const replaceBinary = vi.fn(async () => {});
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await upgradeCommand({ positionals: [], options: { json: true } }, {
      fetchImpl: fetchImpl as unknown as typeof fetch,
      isSea: true,
      platform: "linux",
      arch: "x64",
      currentVersion: "0.2.0",
      execPath: "/tmp/fake-sealdrop",
      replaceBinary,
      ecdsaPublicKeyPem: ecdsa.ecdsaPublicKeyPem,
      pqPublicKeyPem,
    });
    expect(replaceBinary).toHaveBeenCalledWith("/tmp/fake-sealdrop", binary);
    expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toMatchObject({
      currentVersion: "0.2.0",
      latestVersion: "9.9.9",
      updateAvailable: true,
      updated: true,
      installMethod: "standalone",
      path: "/tmp/fake-sealdrop",
    });
  });

  it("supports --check without installing", async () => {
    const fetchImpl = vi.fn(async () => Response.json({ tag_name: "v0.2.0" }));
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await upgradeCommand({ positionals: [], options: { json: true, check: true } }, {
      fetchImpl: fetchImpl as unknown as typeof fetch,
      isSea: false,
      scriptPath: "/repo/apps/cli/dist/index.js",
      currentVersion: "0.2.0",
    });
    expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toMatchObject({
      currentVersion: "0.2.0",
      latestVersion: "0.2.0",
      updateAvailable: false,
      updated: false,
      installMethod: "source",
    });
  });
});
