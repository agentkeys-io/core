import { createHash, randomUUID } from "node:crypto";
import type { KeyProvider } from "./key-provider";

/**
 * Local KeyProvider implementation that derives per-tenant keys from a master
 * key stored in the AGENTKEYS_MASTER_KEY environment variable.
 *
 * Uses SHA-256 to derive a deterministic 256-bit key from the master key
 * concatenated with the keyId, so each keyId yields a unique encryption key.
 *
 * NOT recommended for production — use AwsKmsProvider (or similar) instead.
 */
export class LocalKeyProvider implements KeyProvider {
  private readonly masterKey: Buffer;

  constructor(masterKeyHex?: string) {
    const hex = masterKeyHex ?? process.env.AGENTKEYS_MASTER_KEY;
    if (!hex) {
      throw new Error(
        "LocalKeyProvider requires a master key. Set AGENTKEYS_MASTER_KEY or pass masterKeyHex.",
      );
    }
    this.masterKey = Buffer.from(hex, "hex");
    if (this.masterKey.length !== 32) {
      throw new Error(
        "Master key must be exactly 32 bytes (64 hex characters).",
      );
    }
  }

  async getMasterKey(keyId: string): Promise<Buffer> {
    // Derive a per-tenant key: SHA-256(masterKey || keyId)
    const derived = createHash("sha256")
      .update(Buffer.concat([this.masterKey, Buffer.from(keyId, "utf8")]))
      .digest();
    return derived;
  }

  async generateMasterKeyId(): Promise<string> {
    return randomUUID();
  }
}
