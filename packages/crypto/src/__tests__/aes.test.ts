import { describe, it, expect } from "vitest";
import { randomBytes } from "node:crypto";
import { encrypt, decrypt, type EncryptedPayload } from "../aes";

describe("AES-256-GCM", () => {
  const key = randomBytes(32);

  it("should encrypt and decrypt roundtrip", () => {
    const plaintext = "hello, agentkeys!";
    const encrypted = encrypt(plaintext, key);
    const decrypted = decrypt(encrypted, key);
    expect(decrypted).toBe(plaintext);
  });

  it("should produce different ciphertext for the same plaintext", () => {
    const plaintext = "deterministic? no.";
    const a = encrypt(plaintext, key);
    const b = encrypt(plaintext, key);
    // IVs must differ (random), so ciphertext will differ
    expect(a.iv.equals(b.iv)).toBe(false);
    expect(a.ciphertext.equals(b.ciphertext)).toBe(false);
  });

  it("should fail to decrypt with the wrong key", () => {
    const plaintext = "secret data";
    const encrypted = encrypt(plaintext, key);
    const wrongKey = randomBytes(32);
    expect(() => decrypt(encrypted, wrongKey)).toThrow();
  });

  it("should fail when ciphertext is tampered with", () => {
    const plaintext = "tamper-proof";
    const encrypted = encrypt(plaintext, key);
    // Flip a bit in the ciphertext
    const tampered: EncryptedPayload = {
      ...encrypted,
      ciphertext: Buffer.from(encrypted.ciphertext),
    };
    tampered.ciphertext[0] ^= 0xff;
    expect(() => decrypt(tampered, key)).toThrow();
  });

  it("should fail when authTag is tampered with", () => {
    const plaintext = "auth-tag check";
    const encrypted = encrypt(plaintext, key);
    const tampered: EncryptedPayload = {
      ...encrypted,
      authTag: Buffer.from(encrypted.authTag),
    };
    tampered.authTag[0] ^= 0xff;
    expect(() => decrypt(tampered, key)).toThrow();
  });

  it("should handle empty string", () => {
    const encrypted = encrypt("", key);
    expect(decrypt(encrypted, key)).toBe("");
  });

  it("should handle unicode content", () => {
    const plaintext = "emoji: \u{1F512} and CJK: \u4F60\u597D";
    const encrypted = encrypt(plaintext, key);
    expect(decrypt(encrypted, key)).toBe(plaintext);
  });
});
