import { Context } from "hono";
import { resolveProxyToken, resolveByApiKey } from "../services/token-resolver";
import { injectCredential } from "../services/credential-injector";
import { prisma } from "@agentkeys/db";
import { PLAN_LIMITS, Plan } from "@agentkeys/shared";

export async function handleProxy(c: Context) {
  // 1. Extract auth token (proxy token OR API key)
  const authHeader = c.req.header("authorization");
  if (!authHeader?.startsWith("Bearer ")) {
    return c.json({ error: "Missing Authorization header" }, 401);
  }
  const token = authHeader.replace("Bearer ", "");

  // 2. Get target URL
  const targetUrl = c.req.header("x-target-url");
  const targetMethod = c.req.header("x-target-method") || c.req.method;
  if (!targetUrl) {
    return c.json({ error: "X-Target-Url header is required" }, 400);
  }

  // 3. Resolve credential — two modes:
  //    A) pxr_ proxy token → direct credential lookup
  //    B) ak_ws_ API key + X-Credential-Name → lookup by name
  let resolved;
  if (token.startsWith("pxr_")) {
    resolved = await resolveProxyToken(token);
    if (!resolved) {
      return c.json({ error: "Invalid or expired proxy token" }, 401);
    }
  } else if (token.startsWith("ak_ws_")) {
    const credentialName = c.req.header("x-credential-name");
    if (!credentialName) {
      return c.json({ error: "X-Credential-Name header is required when using API key auth" }, 400);
    }
    resolved = await resolveByApiKey(token, credentialName);
    if (!resolved) {
      return c.json({ error: "Invalid API key or credential not found" }, 401);
    }
  } else {
    return c.json({ error: "Invalid token. Use a proxy token (pxr_) or API key (ak_ws_)" }, 401);
  }

  // 4. Check monthly request limit
  const requestLimit = PLAN_LIMITS[resolved.plan as Plan]?.requestsPerMonth;
  if (requestLimit && requestLimit !== Infinity) {
    const startOfMonth = new Date();
    startOfMonth.setDate(1);
    startOfMonth.setHours(0, 0, 0, 0);
    const monthlyCount = await prisma.auditLog.count({
      where: { workspaceId: resolved.workspaceId, createdAt: { gte: startOfMonth } },
    });
    if (monthlyCount >= requestLimit) {
      return c.json({ error: "Monthly request limit exceeded", limit: requestLimit, used: monthlyCount, plan: resolved.plan }, 429);
    }
  }

  // 5. Forward request with real credential
  const headers: Record<string, string> = {};
  c.req.raw.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (!["authorization", "x-target-url", "x-target-method", "x-credential-name", "host"].includes(lower)) {
      headers[key] = value;
    }
  });

  const injected = injectCredential(headers, targetUrl, resolved.credentialType, resolved.credentialValue);

  let body: string | undefined = undefined;
  if (["POST", "PUT", "PATCH"].includes(targetMethod.toUpperCase())) {
    try { body = await c.req.text(); } catch {}
  }

  const startTime = Date.now();
  const response = await fetch(injected.targetUrl, {
    method: targetMethod,
    headers: injected.headers,
    body: body || undefined,
  });

  // 6. Log audit + update credential status based on response
  const durationMs = Date.now() - startTime;

  // Update credential health status based on upstream response
  if (resolved.credentialId) {
    if (response.status === 401 || response.status === 403) {
      // Auth failure → EXPIRED
      await prisma.credential.update({
        where: { id: resolved.credentialId },
        data: {
          status: "EXPIRED",
          lastCheckedAt: new Date(),
          lastError: `Upstream returned ${response.status} ${response.statusText || "Unauthorized"}`,
        },
      }).catch(() => {}); // fire-and-forget, don't fail the proxy request
    } else if (response.status >= 200 && response.status < 300) {
      // Success → mark ACTIVE
      await prisma.credential.update({
        where: { id: resolved.credentialId },
        data: {
          status: "ACTIVE",
          lastCheckedAt: new Date(),
          lastError: null,
        },
      }).catch(() => {});
    }
  }

  await prisma.auditLog.create({
    data: {
      workspaceId: resolved.workspaceId,
      agentCredentialId: resolved.agentCredentialId,
      credentialId: resolved.credentialId,
      action: "proxy_request",
      method: targetMethod,
      targetUrl,
      statusCode: response.status,
      requestMeta: { durationMs },
    },
  });

  // Update lastUsedAt on credential
  if (resolved.credentialId) {
    prisma.credential.update({
      where: { id: resolved.credentialId },
      data: { lastUsedAt: new Date() },
    }).catch(() => {}); // fire-and-forget
  }

  // 7. Return response (strip sensitive headers)
  const responseHeaders = new Headers(response.headers);
  responseHeaders.delete("set-cookie");

  return new Response(response.body, {
    status: response.status,
    headers: responseHeaders,
  });
}
