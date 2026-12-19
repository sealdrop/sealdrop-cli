import { describe, it, expect } from "vitest";
import { generateFileKey } from "./symmetric.js";
import { fromBase64Url, toBase64Url } from "./encoding.js";
import {
  KEY_EXCHANGE_XWING_V1,
  XWING_CIPHERTEXT_BYTES,
  XWING_PRIVATE_KEY_BYTES,
  XWING_PUBLIC_KEY_BYTES,
  buildXWingPrivateKeyFragment,
  generateOwnerKeyPairV2,
  parseXWingPrivateKeyFragment,
  unwrapFileKeyV2,
  wrapFileKeyV2,
} from "./xwing.js";

// Cross-implementation fixture generated with @noble/post-quantum 0.8.0.
// The same vector is asserted by the iOS CryptoKit test suite.
const FIXTURE = {
  dropId: "interop-drop-1",
  ownerSeed: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
  kemCiphertext:
    "ZBrrcfkXsJ2xtU_ht0Qu4ud6r7Tc7yjUL19dDuyxNZKcR2xHj3NAzU88hrRKC3iL8u7U-OmohuWNzRKcUNqjZm1yy5C-cQZIkJUQMqlNb184bCWf6VmLvuaNtSJaxTL2WFKAMj862huCHApuVDmObslRvRRZh8k7j5Dpfv3R-voPiC7LicmlXXZt-MQdYANERmwhQsFC0eYOJ1yxsJkaf_b0D9arxFbgG29t1cvozl4sJadAisiq3JQ77UyQ1k0EdCoyo2h6LaDiiBnMTFltucn0OM_x_k7CAWaLDqdfhjNUmcv9-288sJjLlmeIZYkWIQ7AbjZ4nsH_EvKUk-tF57SVdFW7Ag9IO0WCFB_QFJVhR-46U3WncqD5v7pOHPycNZ2yg3Tw23-7j0Y8X7jG_TiK7lTyBl7YIi3qK0bjtWA0jY86zxjGkcnpqUrapcpcNRticoYt3MtOSR8sihEb1utgEW58Np4rqV8D6TbQM7iMOwVbono-A_NqnffVQkT3myPgHtfNHO-a7my7WI-R8mnhVaXl0UkhIOV98SGOWqFGuMLg5xPO3OScCjavNxSy-aOWrjsTxVc9eNpg2RJAT7ES_t7ZiyzB38tOInnwqDj3qYMLrW6SCpxjNLlO6m-walNvelCr4uvxGpiTQemwvlwdcE12V-nC8JEkeqt0x1MzvT2B4KPcLkKBiX0h7XyLGig6wYzGdVuyWQiOo5NkdUUhUxhpQBhtnLU2GJYj6DQZ4UxYJ5GI0mnoLnR56YHpjCyV6VBBDfmYFAuUgN5p6B9ka4iEP98pl6Jkloj4zPFTa0coett9t4QAO6qt5Et5NyjYcAd2erUX26M8VnLaAxu3Vd8RQJ2qujFd8lgrYyaJJIIrJTGq73XM8Hn6Rtllylv2MEF12RfX8kK81U8hgaIaRkXmO_yOv3pDOsOh7DrKbNKH9dehBJXD-yxgjwv1kBbRfvNvsEetUNwZFJKK5pm_fmk7Ed7bMpiyrtf5hBeNpMYe3yi7MzgjU1YLt4fBK5XIrA1J9wPr7EZNCppmJNJFC5bHE7jn2VplDj_eYllbxKqggovDm6-lljP4No5Uym7YbY--1BCHSmBa1NBIfvI1UUhE5bEiykqer4kn86HlmUhxJQMPZ6tarHWgn_cFeGD_neMAjrAtpLbjKcaJ-UG7JduvuqWTDXPpiKCeNUFr03VW4rfiB27OSq2UXwHnmHy1esm4-O-928_SccO6kOEtWrfbERhg5_mAEDwiGKqWGV8sDiMXx8DqQmV-pu0-Wlo7SRFC1p_9mfgtr_zV7TLlC-U7eZ5-BW8hWQvigidggXZGsW0bdyjw9IiJ7wUROjtZ4o14FJ0aO8lnj7AZorXnnT099KRJpj8EBdwbxCC55CAAWb6IkOX8JW76cM4pgsMPVympzX5SKyGcR1Wn0UDYw3NfsG7zKvPOwlccdZc5SIrdoHylUOY9DEGvNCc64QaLEf6ebdAasKi1Gs4VFQ",
  fileKey: "__79_Pv6-fj39vX08_Lx8O_u7ezr6uno5-bl5OPi4eA",
  wrappedFileKey:
    "cYOFXtc-3VSxrcCy6toy16fUKZWdEDuG4r2chOYGqPPmjFRTMOrNXiGS82piWIVW",
  wrappedKeyIv: "oKGio6Slpqeoqaqr",
};

describe("X-Wing owner keys", () => {
  it("generates a 1216-byte public key and a versioned 32-byte private fragment", async () => {
    const pair = await generateOwnerKeyPairV2();
    expect(new Uint8Array(fromBase64Url(pair.publicKey)).byteLength).toBe(XWING_PUBLIC_KEY_BYTES);
    expect(pair.privateKeyFragment.startsWith(`${KEY_EXCHANGE_XWING_V1}.`)).toBe(true);
    expect(parseXWingPrivateKeyFragment(pair.privateKeyFragment)?.byteLength).toBe(XWING_PRIVATE_KEY_BYTES);
  });

  it("rejects malformed or legacy private fragments", () => {
    expect(parseXWingPrivateKeyFragment("not-a-key")).toBeNull();
    expect(parseXWingPrivateKeyFragment("xwing-v1.")).toBeNull();
    expect(parseXWingPrivateKeyFragment("xwing-v1.AAAA")).toBeNull();
    expect(() => buildXWingPrivateKeyFragment(new Uint8Array(31))).toThrow();
  });
});

describe("X-Wing file-key wrapping (receive protocol v2)", () => {
  it("round-trips a file key", async () => {
    const owner = await generateOwnerKeyPairV2();
    const fileKey = await generateFileKey();
    const wrapped = await wrapFileKeyV2(fileKey, owner.publicKey, "drop-roundtrip");

    expect(new Uint8Array(fromBase64Url(wrapped.kemCiphertext)).byteLength).toBe(XWING_CIPHERTEXT_BYTES);
    const unwrapped = await unwrapFileKeyV2(
      wrapped.wrappedKey,
      wrapped.kemCiphertext,
      wrapped.wrappedKeyIv,
      owner.privateKeyFragment,
      "drop-roundtrip",
    );

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = new Uint8Array([1, 2, 3, 4]);
    const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, fileKey, data);
    expect(new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, unwrapped, encrypted))).toEqual(data);
  });

  it("fails with the wrong private key", async () => {
    const owner = await generateOwnerKeyPairV2();
    const wrong = await generateOwnerKeyPairV2();
    const fileKey = await generateFileKey();
    const wrapped = await wrapFileKeyV2(fileKey, owner.publicKey, "drop-wrong-key");

    await expect(
      unwrapFileKeyV2(wrapped.wrappedKey, wrapped.kemCiphertext, wrapped.wrappedKeyIv, wrong.privateKeyFragment, "drop-wrong-key"),
    ).rejects.toThrow();
  });

  it("fails when the drop binding (AAD) does not match", async () => {
    const owner = await generateOwnerKeyPairV2();
    const fileKey = await generateFileKey();
    const wrapped = await wrapFileKeyV2(fileKey, owner.publicKey, "drop-a");

    await expect(
      unwrapFileKeyV2(wrapped.wrappedKey, wrapped.kemCiphertext, wrapped.wrappedKeyIv, owner.privateKeyFragment, "drop-b"),
    ).rejects.toThrow();
  });

  it("fails on tampered ciphertext or wrapped key", async () => {
    const owner = await generateOwnerKeyPairV2();
    const fileKey = await generateFileKey();
    const wrapped = await wrapFileKeyV2(fileKey, owner.publicKey, "drop-tamper");
    const ct = new Uint8Array(fromBase64Url(wrapped.kemCiphertext));
    ct[0] = ct[0]! ^ 0xff;
    const badCt = toBase64Url(ct.buffer as ArrayBuffer);
    await expect(
      unwrapFileKeyV2(wrapped.wrappedKey, badCt, wrapped.wrappedKeyIv, owner.privateKeyFragment, "drop-tamper"),
    ).rejects.toThrow();

    const wk = new Uint8Array(fromBase64Url(wrapped.wrappedKey));
    wk[0] = wk[0]! ^ 0xff;
    const badWk = toBase64Url(wk.buffer as ArrayBuffer);
    await expect(
      unwrapFileKeyV2(badWk, wrapped.kemCiphertext, wrapped.wrappedKeyIv, owner.privateKeyFragment, "drop-tamper"),
    ).rejects.toThrow();
  });

  it("each wrap is fresh", async () => {
    const owner = await generateOwnerKeyPairV2();
    const fileKey = await generateFileKey();
    const a = await wrapFileKeyV2(fileKey, owner.publicKey, "drop-fresh");
    const b = await wrapFileKeyV2(fileKey, owner.publicKey, "drop-fresh");
    expect(a.kemCiphertext).not.toBe(b.kemCiphertext);
    expect(a.wrappedKey).not.toBe(b.wrappedKey);
  });

  it("unwraps the cross-implementation fixture", async () => {
    const fileKey = await unwrapFileKeyV2(
      FIXTURE.wrappedFileKey,
      FIXTURE.kemCiphertext,
      FIXTURE.wrappedKeyIv,
      `${KEY_EXCHANGE_XWING_V1}.${FIXTURE.ownerSeed}`,
      FIXTURE.dropId,
    );
    expect(toBase64Url(await crypto.subtle.exportKey("raw", fileKey))).toBe(FIXTURE.fileKey);
  });
});
