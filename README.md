# AgentKeys — Open-Source Security Core

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

This repository contains the **open-source security core of [AgentKeys](https://agentkeys.io)** — the exact code responsible for encrypting credentials at rest and transmitting them securely through the proxy.

We believe encryption and proxy code should be **publicly auditable**. If you're trusting AgentKeys to handle your API keys, you should be able to read every line of code that touches those secrets.

---

## What's in this repo

### `packages/crypto` — AES-256-GCM Encryption

The cryptographic primitives that protect credentials at rest.

**Files:**
- `src/aes.ts` — Core AES-256-GCM encrypt/decrypt using Node.js `node:crypto`
- `src/dek.ts` — Envelope encryption: Data Encryption Key (DEK) generation, wrapping, and unwrapping
- `src/key-provider.ts` — `KeyProvider` interface for pluggable key backends
- `src/local-key-provider.ts` — Development provider: derives per-tenant keys via SHA-256
- `src/aws-kms-provider.ts` — AWS KMS provider stub (pending implementation)

### `proxy/` — Credential Injection Proxy

A lightweight [Hono](https://hono.dev)-based HTTP proxy that decrypts credentials on the fly and injects them into outbound requests — so AI agents never see the raw secret.

**Files:**
- `src/index.ts` — Hono app setup, CORS, rate limiting, `/v1/proxy` route
- `src/handlers/proxy.ts` — Main proxy handler: auth, rate limit enforcement, upstream forwarding, audit logging, credential health tracking
- `src/services/credential-injector.ts` — Injects decrypted credentials into request headers/query params by credential type
- `src/services/token-resolver.ts` — Resolves proxy tokens (`pxr_`) or API keys (`ak_ws_`) to decrypted credentials
- `src/middleware/rate-limit.ts` — In-memory sliding-window rate limiter (120 req/min per token, 30/min per IP)

---

## What's NOT included

The commercial product at [agentkeys.io](https://agentkeys.io) includes additional layers that are **not open-sourced**:

- **Dashboard** — React web UI for managing agents, credentials, and workspaces
- **OAuth & authentication** — User login, session management, social auth
- **Billing** — Subscription management, plan enforcement, Stripe integration
- **Team management** — Workspaces, roles, invitations, access control
- **Database schema & migrations** — Prisma schema, seeds
- **API server** — REST API for the dashboard (separate from the proxy)

---

## How encryption works

AgentKeys uses **envelope encryption** — a standard pattern where each credential is encrypted with its own key, and that key is itself encrypted with a master key.

### Encrypt (storing a credential)

```
plaintext credential (e.g. "sk-abc123")
         │
         ▼
  generateDek() → random 256-bit DEK
         │
         ├──► encryptWithDek(plaintext, dek)
         │         │
         │         └──► AES-256-GCM(plaintext, dek, randomIV)
         │                    └──► { ciphertext, iv, authTag }  ← stored in DB
         │
         └──► wrapDek(dek, masterKey)
                   │
                   └──► AES-256-GCM(dek.hex, masterKey, randomIV)
                              └──► { encryptedDek, iv, authTag }  ← stored in DB
```

### Decrypt (serving a proxy request)

```
  unwrapDek(encryptedDek, masterKey)
         │
         └──► AES-256-GCM decrypt → original DEK
                   │
                   ▼
  decryptWithDek(ciphertext, dek)
         │
         └──► AES-256-GCM decrypt → plaintext credential
```

**Key properties:**
- Every credential has its own unique DEK — compromise of one DEK doesn't affect others
- Every encryption operation uses a fresh random 96-bit IV
- AES-256-GCM provides both confidentiality and integrity (auth tag detects tampering)
- In production, master keys are managed by AWS KMS (the `AwsKmsProvider` stub in this repo)

### Proxy flow

```
AI Agent
  │
  ├──► POST /v1/proxy
  │      Headers:
  │        Authorization: Bearer pxr_<proxy_token>   (or ak_ws_ API key)
  │        X-Target-Url: https://api.openai.com/v1/chat/completions
  │
  ▼
AgentKeys Proxy
  ├── 1. Verify token / API key
  ├── 2. Check rate limit (120 req/min per token)
  ├── 3. Decrypt credential from DB (envelope decrypt)
  ├── 4. Inject credential into headers / query params
  ├── 5. Forward request to target URL
  ├── 6. Log audit record + update credential health
  └── 7. Return upstream response to agent
         (credential never leaves the proxy)
```

**Supported credential injection types:** `API_KEY`, `OAUTH`, `SESSION` (Bearer header), `BASIC_AUTH`, `CUSTOM_HEADER`, `QUERY_PARAM`, `COOKIE`

---

## Running the crypto package

```bash
cd packages/crypto
npm install
npm test        # vitest — runs AES and DEK tests
npm run lint    # tsc --noEmit
```

## Running the proxy

The proxy depends on `@agentkeys/db` (Prisma client) and `@agentkeys/shared` (plan limits) from the private monorepo. You'll need a `.env` with:

```env
ENCRYPTION_MASTER_KEY=<64 hex chars — 32-byte AES-256 key>
PROXY_PORT=3001
CORS_ORIGINS=*
```

---

## Security notes

- **`LocalKeyProvider`** derives per-tenant keys via `SHA-256(masterKey || keyId)`. It's suitable for development but **not recommended for production** — use AWS KMS or similar.
- **`AwsKmsProvider`** is a stub awaiting implementation. Production deployments use KMS-backed key management.
- The proxy never logs or returns credential values. Auth headers (`Authorization`, `X-Target-Url`, `X-Credential-Name`) are stripped before forwarding.
- Rate limiting is in-memory and per-process. For multi-instance deployments, use Redis-backed rate limiting.

---

## Links

- 🌐 **Product:** [agentkeys.io](https://agentkeys.io)
- 📖 **Docs:** [agentkeys.io/docs](https://agentkeys.io/docs)
- 🐛 **Issues:** [github.com/agentkeys-io/core/issues](https://github.com/agentkeys-io/core/issues)

---

## License

[MIT](LICENSE) — Copyright (c) 2026 AgentKeys
