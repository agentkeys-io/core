export interface KeyProvider {
  getMasterKey(keyId: string): Promise<Buffer>;
  generateMasterKeyId(): Promise<string>;
}
