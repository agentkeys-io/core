import { describe, it, expect } from "vitest";
import { randomBytes } from "node:crypto";
import {
  generateDek,
  wrapDek,
  unwrapDek,
  encryptWithDek,
  decryptWithDek,
} from "../dek";

describe("DEK management", () => {
  const masterKey = randomBytes(32);

  it("should generate a 32-byte DEK", () => {
    const dek = generateDek();
    expect(dek).toBeInstanceOf(Buffer);
    expect(dek.length).toBe(32);
  });

  it("should generate unique DEKs", () => {
    const a = generateDek();
    const b = generateDek();
    expect(a.equals(b)).toBe(false);
  });

  it("should wrap and unwrap DEK roundtrip", () => {
    const dek = generateDek();
    const wrapped = wrapDek(dek, masterKey);
    const unwrapped = unwrapDek(wrapped, masterKey);
    expect(unwrapped.equals(dek)).toBe(true);
  });

  it("should fail to unwrap with the wrong master key", () => {
    const dek = generateDek();
    const wrapped = wrapDek(dek, masterKey);
    const wrongKey = randomBytes(32);
    expect(() => unwrapDek(wrapped, wrongKey)).toThrow();
  });

  describe("full envelope encryption flow", () => {
    it("should encrypt with DEK, wrap DEK, then unwrap DEK and decrypt", () => {
      // 1. Generate a DEK
      const dek = generateDek();

      // 2. Encrypt data with the DEK
      const plaintext = "sensitive API key: sk-abc123";
      const encrypted = encryptWithDek(plaintext, dek);

      // 3. Wrap the DEK with the master key (for storage)
      const wrappedDek = wrapDek(dek, masterKey);

      // 4. Later: unwrap the DEK
      const recoveredDek = unwrapDek(wrappedDek, masterKey);

      // 5. Decrypt the data with the recovered DEK
      const decrypted = decryptWithDek(encrypted, recoveredDek);
      expect(decrypted).toBe(plaintext);
    });
  });
});
