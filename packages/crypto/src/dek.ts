import { randomBytes } from "node:crypto";
import { encrypt, decrypt, type EncryptedPayload } from "./aes";

export function generateDek(): Buffer {
  return randomBytes(32);
}

export function wrapDek(dek: Buffer, masterKey: Buffer): EncryptedPayload {
  return encrypt(dek.toString("hex"), masterKey);
}

export function unwrapDek(
  wrapped: EncryptedPayload,
  masterKey: Buffer,
): Buffer {
  return Buffer.from(decrypt(wrapped, masterKey), "hex");
}

export function encryptWithDek(
  plaintext: string,
  dek: Buffer,
): EncryptedPayload {
  return encrypt(plaintext, dek);
}

export function decryptWithDek(
  encrypted: EncryptedPayload,
  dek: Buffer,
): string {
  return decrypt(encrypted, dek);
}
