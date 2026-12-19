import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  ML_DSA_65_ALG,
  keyPairFromPqSeed,
  rawPublicKeyToSpkiPem,
  verifyEcdsa,
  verifyMlDsa,
} from "../scripts/manifest-crypto.mjs";

const script = resolve(__dirname, "../scripts/build-release-manifest.mjs");

function ecdsaPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

describe("CLI release manifest hybrid signing", () => {
  it("writes a v2 manifest with valid ECDSA and ML-DSA-65 signatures", () => {
    const dir = mkdtempSync(join(tmpdir(), "sealdrop-cli-manifest-"));
    try {
      writeFileSync(join(dir, "sealdrop-0.0.0-test-linux-x64"), "fake binary");
      const ecdsa = ecdsaPair();
      const seed = new Uint8Array(randomBytes(32));
      const pqPublicKeyPem = rawPublicKeyToSpkiPem(keyPairFromPqSeed(seed).publicKey);
      execFileSync(process.execPath, [script, dir], {
        env: {
          ...process.env,
          SEALDROP_CLI_MANIFEST_PRIVATE_KEY_PEM: Buffer.from(ecdsa.privateKeyPem).toString("base64"),
          SEALDROP_CLI_MANIFEST_PQ_PRIVATE_KEY: Buffer.from(seed).toString("base64"),
        },
        stdio: "pipe",
      });

      const manifest = JSON.parse(readFileSync(join(dir, "cli-manifest.json"), "utf-8"));
      expect(manifest.signature.alg).toBe("SHA256withECDSA");
      expect(manifest.signature.pq.alg).toBe(ML_DSA_65_ALG);
      expect(verifyEcdsa(manifest.payload, manifest.signature.value, ecdsa.publicKeyPem)).toBe(true);
      expect(verifyMlDsa(manifest.payload, manifest.signature.pq.value, pqPublicKeyPem)).toBe(true);

      const payload = JSON.parse(manifest.payload);
      expect(payload.schema).toBe("https://sealdrop.io/schemas/cli-manifest-v2.json");
      expect(payload.assets[0]).toMatchObject({ path: "sealdrop-0.0.0-test-linux-x64" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses partial signing configuration", () => {
    const dir = mkdtempSync(join(tmpdir(), "sealdrop-cli-manifest-"));
    try {
      writeFileSync(join(dir, "sealdrop-0.0.0-test-linux-x64"), "fake binary");
      expect(() =>
        execFileSync(process.execPath, [script, dir], {
          env: {
            ...process.env,
            SEALDROP_CLI_MANIFEST_PRIVATE_KEY_PEM: ecdsaPair().privateKeyPem,
            SEALDROP_CLI_MANIFEST_PQ_PRIVATE_KEY: "",
          },
          stdio: "pipe",
        }),
      ).toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
