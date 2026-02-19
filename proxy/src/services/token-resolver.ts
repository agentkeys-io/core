import { prisma } from "@agentkeys/db";
import { CredentialEncryptionService } from "@agentkeys/db/credential-service";
import { LocalKeyProvider } from "@agentkeys/crypto";
import { createHash } from "node:crypto";

/**
 * Resolve credential by workspace API key + credential name.
 * This is the "Option C" flow — agent uses one API key and references
 * credentials by name, without needing individual proxy tokens.
 */
export async function resolveByApiKey(
  apiKey: string,
  credentialName: string
): Promise<ResolvedToken | null> {
  const apiKeyHash = createHash("sha256").update(apiKey).digest("hex");

  const workspace = await prisma.workspace.findUnique({
    where: { apiKeyHash },
    select: { id: true, masterKeyId: true, plan: true },
  });
  if (!workspace) return null;

  // Find credential by name in this workspace
  const credential = await prisma.credential.findFirst({
    where: { workspaceId: workspace.id, name: { equals: credentialName, mode: "insensitive" } },
  });
  if (!credential) return null;

  // Find any active agent credential assignment for this credential
  const agentCred = await prisma.agentCredential.findFirst({
    where: { credentialId: credential.id, isActive: true },
    include: { agent: true },
  });

  const keyProvider = new LocalKeyProvider(process.env.ENCRYPTION_MASTER_KEY!);
  const encService = new CredentialEncryptionService(keyProvider);

  const credentialValue = await encService.decrypt(
    {
      encryptedValue: Buffer.from(credential.encryptedValue),
      encryptedDek: Buffer.from(credential.encryptedDek),
      iv: Buffer.from(credential.iv),
      authTag: Buffer.from(credential.authTag),
    },
    workspace.masterKeyId
  );

  return {
    credentialValue,
    credentialType: credential.type,
    agentCredentialId: agentCred?.id ?? "api-key-direct",
    agentId: agentCred?.agentId ?? "api-key-direct",
    credentialId: credential.id,
    workspaceId: workspace.id,
    permissions: agentCred?.permissions ?? ["*"],
    provider: credential.provider,
    plan: workspace.plan,
  };
}

export interface ResolvedToken {
  credentialValue: string;
  credentialType: string;
  agentCredentialId: string;
  agentId: string;
  credentialId: string;
  workspaceId: string;
  permissions: string[];
  provider: string | null;
  plan: string;
}

export async function resolveProxyToken(proxyToken: string): Promise<ResolvedToken | null> {
  const hash = createHash("sha256").update(proxyToken).digest("hex");

  const agentCred = await prisma.agentCredential.findUnique({
    where: { proxyTokenHash: hash },
    include: {
      credential: {
        include: { workspace: { select: { masterKeyId: true, plan: true } } },
      },
      agent: true,
    },
  });

  if (!agentCred || !agentCred.isActive) return null;
  if (agentCred.expiresAt && agentCred.expiresAt < new Date()) return null;

  const keyProvider = new LocalKeyProvider(process.env.ENCRYPTION_MASTER_KEY!);
  const encService = new CredentialEncryptionService(keyProvider);

  const credentialValue = await encService.decrypt(
    {
      encryptedValue: Buffer.from(agentCred.credential.encryptedValue),
      encryptedDek: Buffer.from(agentCred.credential.encryptedDek),
      iv: Buffer.from(agentCred.credential.iv),
      authTag: Buffer.from(agentCred.credential.authTag),
    },
    agentCred.credential.workspace.masterKeyId
  );

  return {
    credentialValue,
    credentialType: agentCred.credential.type,
    agentCredentialId: agentCred.id,
    agentId: agentCred.agentId,
    credentialId: agentCred.credentialId,
    workspaceId: agentCred.credential.workspaceId,
    permissions: agentCred.permissions,
    provider: agentCred.credential.provider,
    plan: agentCred.credential.workspace.plan,
  };
}
