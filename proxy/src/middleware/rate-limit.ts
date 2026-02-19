import type { Context, Next } from "hono";

interface RateBucket {
  count: number;
  resetAt: number;
}

const buckets = new Map<string, RateBucket>();

// Cleanup stale buckets every 5 minutes
setInterval(() => {
  const now = Date.now();
  for (const [key, bucket] of buckets) {
    if (bucket.resetAt <= now) buckets.delete(key);
  }
}, 5 * 60_000);

/**
 * Simple in-memory sliding-window rate limiter.
 * Per proxy token: 120 req/min (enough for normal use, blocks abuse).
 * Per IP (no token): 30 req/min (unauthenticated / brute-force protection).
 */
export function rateLimiter(opts?: { tokenRpm?: number; ipRpm?: number }) {
  const tokenRpm = opts?.tokenRpm ?? 120;
  const ipRpm = opts?.ipRpm ?? 30;

  return async (c: Context, next: Next) => {
    const authHeader = c.req.header("authorization") || "";
    const token = authHeader.startsWith("Bearer pxr_") ? authHeader.slice(7) : null;

    const ip =
      c.req.header("x-forwarded-for")?.split(",")[0]?.trim() ||
      c.req.header("x-real-ip") ||
      "unknown";

    const key = token ? `tok:${token}` : `ip:${ip}`;
    const limit = token ? tokenRpm : ipRpm;
    const windowMs = 60_000;

    const now = Date.now();
    let bucket = buckets.get(key);

    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + windowMs };
      buckets.set(key, bucket);
    }

    bucket.count++;

    c.header("X-RateLimit-Limit", String(limit));
    c.header("X-RateLimit-Remaining", String(Math.max(0, limit - bucket.count)));
    c.header("X-RateLimit-Reset", String(Math.ceil(bucket.resetAt / 1000)));

    if (bucket.count > limit) {
      return c.json(
        { error: "Rate limit exceeded", retryAfterMs: bucket.resetAt - now },
        429,
      );
    }

    await next();
  };
}
