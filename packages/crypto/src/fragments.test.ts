import { describe, it, expect } from "vitest";
import { generateFileKey } from "./symmetric.js";
import { generateOwnerKeyPair } from "./asymmetric.js";
import {
  keyToFragment,
  fragmentToKey,
  privateKeyToFragment,
  fragmentToPrivateKey,
  buildSendLink,
  buildOwnerLink,
  parseSendFragment,
  parseOwnerFragment,
  generateInboxOwnerToken,
  hashInboxOwnerToken,
  computePublicKeyFingerprint,
  buildInboxLink,
  buildInboxOwnerLink,
  parseInboxFingerprint,
  parseInboxOwnerFragment,
} from "./fragments.js";

describe("keyToFragment / fragmentToKey", () => {
  it("round-trips an AES-GCM key through base64url", async () => {
    const key = await generateFileKey();
    const fragment = await keyToFragment(key);

    expect(typeof fragment).toBe("string");
    expect(/^[A-Za-z0-9_-]+$/.test(fragment)).toBe(true);

    const imported = await fragmentToKey(fragment);
    expect(imported.type).toBe("secret");
    expect(imported.algorithm.name).toBe("AES-GCM");
  });

  it("same key always produces the same fragment", async () => {
    const key = await generateFileKey();
    const a = await keyToFragment(key);
    const b = await keyToFragment(key);
    expect(a).toBe(b);
  });

  it("different keys produce different fragments", async () => {
    const a = await generateFileKey();
    const b = await generateFileKey();
    expect(await keyToFragment(a)).not.toBe(await keyToFragment(b));
  });

  it("imported key encrypts/decrypts correctly", async () => {
    const key = await generateFileKey();
    const fragment = await keyToFragment(key);
    const imported = await fragmentToKey(fragment);

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = new Uint8Array([10, 20, 30]);

    const enc = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);
    const dec = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, imported, enc);

    expect(new Uint8Array(dec)).toEqual(data);
  });
});

describe("privateKeyToFragment / fragmentToPrivateKey", () => {
  it("round-trips an ECDH private key through base64url", async () => {
    const pair = await generateOwnerKeyPair();
    const fragment = await privateKeyToFragment(pair.privateKey);

    expect(typeof fragment).toBe("string");
    expect(/^[A-Za-z0-9_-]+$/.test(fragment)).toBe(true);

    const imported = await fragmentToPrivateKey(fragment);
    expect(imported.type).toBe("private");
    expect(imported.algorithm.name).toBe("ECDH");
  });

  it("round-tripped private key can unwrap a file key", async () => {
    const { wrapFileKey, unwrapFileKey } = await import("./asymmetric.js");
    const pair = await generateOwnerKeyPair();
    const fileKey = await generateFileKey();

    const wrapped = await wrapFileKey(fileKey, pair.publicKey);

    const privateFragment = await privateKeyToFragment(pair.privateKey);
    const importedPrivate = await fragmentToPrivateKey(privateFragment);

    const unwrapped = await unwrapFileKey(
      wrapped.wrappedKey,
      wrapped.ephemeralPublicKey,
      wrapped.wrappedKeyIv,
      importedPrivate,
    );

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = new Uint8Array([1, 2, 3]);
    const enc = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, fileKey, data);
    const dec = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, unwrapped, enc);

    expect(new Uint8Array(dec)).toEqual(data);
  });
});

describe("buildSendLink / parseSendFragment", () => {
  it("parses the key fragment from a send link", () => {
    const fragment = "abc123-_xyz";
    const link = buildSendLink("fileid42", fragment);

    expect(link).toContain("/s/fileid42");
    expect(link).toContain("#key=abc123-_xyz");

    const parsed = parseSendFragment(`#key=${fragment}`);
    expect(parsed).toBe(fragment);
  });

  it("returns null when no key fragment present", () => {
    expect(parseSendFragment("")).toBeNull();
    expect(parseSendFragment("#other=xyz")).toBeNull();
  });
});

describe("buildOwnerLink / parseOwnerFragment", () => {
  it("parses the privateKey fragment from an owner link", () => {
    const fragment = "priv123-_abc";
    const link = buildOwnerLink("dropid99", fragment);

    expect(link).toContain("/r/dropid99/owner");
    expect(link).toContain("#privateKey=priv123-_abc");

    const parsed = parseOwnerFragment(`#privateKey=${fragment}`);
    expect(parsed).toBe(fragment);
  });

  it("returns null when no privateKey fragment present", () => {
    expect(parseOwnerFragment("")).toBeNull();
    expect(parseOwnerFragment("#key=xyz")).toBeNull();
  });
});

describe("Personal Sealed Inbox fragment helpers", () => {
  it("generates unique 32-byte base64url owner tokens and hashes deterministically", async () => {
    const t1 = generateInboxOwnerToken();
    const t2 = generateInboxOwnerToken();
    expect(t1).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(t2).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(t1).not.toBe(t2);

    const h1 = await hashInboxOwnerToken(t1);
    const h1b = await hashInboxOwnerToken(t1);
    const h2 = await hashInboxOwnerToken(t2);
    expect(h1).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(h1).toBe(h1b);
    expect(h1).not.toBe(h2);
  });

  it("computes deterministic base64url SHA-256 fingerprint of raw public key bytes", async () => {
    const bytes = new Uint8Array([1, 2, 3, 4, 5, 6]);
    const b64url = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const fp = await computePublicKeyFingerprint(b64url);
    expect(fp).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await computePublicKeyFingerprint(b64url)).toBe(fp);
  });

  it("builds and parses public inbox link with optional fingerprint", () => {
    const bare = buildInboxLink("deadbeef".repeat(4), undefined, "https://sealdrop.io");
    expect(bare).toBe(`https://sealdrop.io/to/${"deadbeef".repeat(4)}`);
    const pinned = buildInboxLink("deadbeef".repeat(4), "fp_123-abc", "https://sealdrop.io");
    expect(pinned).toBe(`https://sealdrop.io/to/${"deadbeef".repeat(4)}#fp=fp_123-abc`);
    expect(parseInboxFingerprint("#fp=fp_123-abc")).toBe("fp_123-abc");
    expect(parseInboxFingerprint("#other=1&fp=xyz_9")).toBe("xyz_9");
    expect(parseInboxFingerprint("#other=1")).toBeNull();
  });

  it("builds and parses owner inbox link with sk and ot fragments", () => {
    const link = buildInboxOwnerLink("abcd".repeat(8), "sec_key-1", "own_tok-2", "https://sealdrop.io");
    expect(link).toBe(`https://sealdrop.io/to/${"abcd".repeat(8)}/owner#sk=sec_key-1&ot=own_tok-2`);
    expect(parseInboxOwnerFragment("#sk=sec_key-1&ot=own_tok-2")).toEqual({
      secretKey: "sec_key-1",
      ownerToken: "own_tok-2",
    });
    expect(parseInboxOwnerFragment("#ot=own_tok-2&sk=sec_key-1")).toEqual({
      secretKey: "sec_key-1",
      ownerToken: "own_tok-2",
    });
    expect(parseInboxOwnerFragment("#sk=only-sk")).toBeNull();
    expect(parseInboxOwnerFragment("")).toBeNull();
  });
});
