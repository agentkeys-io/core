import { config } from "dotenv";
import { resolve } from "path";
config({ path: resolve(__dirname, "../../../.env") });
import { Hono } from "hono";
import { cors } from "hono/cors";
import { logger } from "hono/logger";
import { serve } from "@hono/node-server";
import { handleProxy } from "./handlers/proxy";
import { rateLimiter } from "./middleware/rate-limit";

const app = new Hono();

const allowedOrigins = process.env.CORS_ORIGINS
  ? process.env.CORS_ORIGINS.split(",").map((o) => o.trim())
  : ["*"];

app.use(
  "*",
  cors({
    origin: allowedOrigins.includes("*") ? "*" : allowedOrigins,
    allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowHeaders: ["Authorization", "Content-Type", "X-Target-Url", "X-Target-Method", "X-Credential-Name"],
  }),
);
app.use("*", logger());
app.use("/v1/*", rateLimiter());

app.get("/health", (c) => c.json({ status: "ok" }));

// Main proxy endpoint
app.all("/v1/proxy", handleProxy);

const port = parseInt(process.env.PROXY_PORT || "3001");

serve({ fetch: app.fetch, port }, () => {
  console.log(`AgentKeys Proxy running on http://localhost:${port}`);
});
