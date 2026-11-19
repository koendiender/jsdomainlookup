// Per-client fixed-window rate limiting.
//
// State lives in memory, so the limit applies per Functions instance: it stops
// a single client from hammering one instance, but is not a global quota. A
// platform-level limit (e.g. Azure Front Door) is still needed for that.

const { TtlCache } = require('./ttlCache');

class RateLimiter {
  // `limit` requests (or units of cost) per `windowMs` per key.
  constructor({ limit, windowMs, maxKeys = 10000, clock = Date.now }) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.clock = clock;
    this.windows = new TtlCache(maxKeys, clock);
  }

  // Record a request of the given cost. Returns { allowed, retryAfterSeconds }.
  take(key, cost = 1) {
    // Without a client address, all callers would share one bucket and be
    // throttled together; better to not limit than to block everyone.
    if (!key || key === 'unknown') return { allowed: true, retryAfterSeconds: 0 };
    const t = this.clock();
    let w = this.windows.get(key);
    if (!w) {
      w = { start: t, used: 0 };
      this.windows.set(key, w, this.windowMs);
    }
    if (w.used + cost > this.limit) {
      return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((w.start + this.windowMs - t) / 1000)) };
    }
    w.used += cost;
    return { allowed: true, retryAfterSeconds: 0 };
  }
}

// Best-effort client IP. Static Web Apps / Front Door put the caller first in
// X-Forwarded-For; the value may carry a port ("1.2.3.4:5678").
function clientKey(request) {
  const headers = request.headers;
  const raw = headers.get('x-azure-clientip')
    || (headers.get('x-forwarded-for') || '').split(',')[0]
    || headers.get('x-client-ip')
    || 'unknown';
  const ip = raw.trim();
  // Strip a port from IPv4 "a.b.c.d:port" or bracketed IPv6 "[::1]:port".
  const bracketed = ip.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketed) return bracketed[1];
  const v4port = ip.match(/^(\d+\.\d+\.\d+\.\d+):\d+$/);
  return v4port ? v4port[1] : ip;
}

module.exports = { RateLimiter, clientKey };
