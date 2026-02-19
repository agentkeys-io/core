import type { KeyProvider } from "./key-provider";

/**
 * AWS KMS KeyProvider — not yet implemented.
 *
 * Will use AWS KMS GenerateDataKey / Decrypt APIs for envelope encryption
 * once the AWS SDK dependency is added.
 */
export class AwsKmsProvider implements KeyProvider {
  async getMasterKey(_keyId: string): Promise<Buffer> {
    throw new Error("AwsKmsProvider.getMasterKey is not yet implemented");
  }

  async generateMasterKeyId(): Promise<string> {
    throw new Error("AwsKmsProvider.generateMasterKeyId is not yet implemented");
  }
}
