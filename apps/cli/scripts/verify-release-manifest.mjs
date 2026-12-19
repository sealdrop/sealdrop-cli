#!/usr/bin/env node
// Verify a CLI release's cli-manifest.json hybrid signatures.
// Usage: node scripts/verify-release-manifest.mjs <cli-manifest.json> <ecdsa-public.pem> <pq-public.pem>
import { readFileSync } from "node:fs";
import { ML_DSA_65_ALG, verifyEcdsa, verifyMlDsa } from "./manifest-crypto.mjs";

const [manifestPath, ecdsaKeyPath, pqKeyPath] = process.argv.slice(2);
if (!manifestPath || !ecdsaKeyPath || !pqKeyPath) {
  console.error("Usage: node scripts/verify-release-manifest.mjs <cli-manifest.json> <ecdsa-public.pem> <pq-public.pem>");
  process.exit(1);
}

try {
  const manifest = JSON.parse(readFileSync(manifestPath, "utf-8"));
  if (typeof manifest.payload !== "string" || !manifest.payload) throw new Error("missing payload");
  if (!manifest.signature?.value) throw new Error("missing signature.value");
  if (!manifest.signature.pq?.value) throw new Error("missing signature.pq.value");
  if (manifest.signature.pq.alg !== ML_DSA_65_ALG) {
    throw new Error(`unsupported post-quantum signature algorithm: ${String(manifest.signature.pq.alg)}`);
  }

  const ecdsaKey = readFileSync(ecdsaKeyPath, "utf-8");
  const pqKey = readFileSync(pqKeyPath, "utf-8");
  if (!verifyEcdsa(manifest.payload, manifest.signature.value, ecdsaKey)) {
    throw new Error("ECDSA signature does not verify");
  }
  if (!verifyMlDsa(manifest.payload, manifest.signature.pq.value, pqKey)) {
    throw new Error("ML-DSA-65 signature does not verify");
  }

  const payload = JSON.parse(manifest.payload);
  console.log(`ECDSA signature: valid`);
  console.log(`ML-DSA-65 signature: valid`);
  console.log(`Verified CLI manifest ${payload.version} (commit ${payload.commit})`);
} catch (err) {
  console.error(`FAILED: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
