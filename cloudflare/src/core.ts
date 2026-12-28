export const SERVICE_NAME = "tapdesk-relay";
export const VERSION = "3.1.0";

// Relay Protocol v3 custom WebSocket close codes
export const CLOSE_REPLACED = 4000;
export const CLOSE_BAD_REQUEST = 4400;
export const CLOSE_UNAUTHORIZED = 4401;
export const CLOSE_NOT_FOUND = 4404;
export const CLOSE_JOIN_TIMEOUT = 4408;
export const CLOSE_TOO_MANY_REQUESTS = 4429;

export const DEFAULT_SHARD_COUNT = 16;
export const MAX_SHARD_COUNT = 256;
export const MAX_HOST_ID_LENGTH = 128;
export const DEFAULT_MAX_TUNNEL_BYTES_PER_SEC = 2_621_440; // 2.5 MiB/s matching Terms
export const DEFAULT_BANDWIDTH_WINDOW_MS = 10_000; // 10s sliding window => 25 MiB burst-tolerant budget
export const DEFAULT_BANDWIDTH_BUCKET_SPAN_MS = 200; // 50 sub-buckets across 10s (O(1) memory)
export const HOST_ROUTE_TTL_MS = 15 * 60_000; // 15m TTL for legacy non-canonical host route pointers
export const HOST_ROUTE_REFRESH_INTERVAL_MS = 5 * 60_000; // Throttle cross-DO route refreshes to once per 5m
export const DEFAULT_HOST_RATE_LIMIT_PER_MIN = 30;
export const DEFAULT_TUNNEL_RATE_LIMIT_PER_MIN = 60;
export const DEFAULT_PAIR_RATE_LIMIT_PER_MIN = 10;
export const ATTACHMENT_PERSIST_INTERVAL_MS = 30_000;

export interface RelayLimits {
  shardCount: number;
  maxRegisteredHosts: number;
  maxActiveTunnels: number;
  maxTunnelsPerHost: number;
  maxTunnelBytesPerSec: number;
  maxControlTextBytes: number;
  maxBinaryFrameBytes: number;
  pairRateLimitPerMin: number;
  hostRateLimitPerMin: number;
  tunnelRateLimitPerMin: number;
  hostHeartbeatTTLSec: number;
  pairJoinTimeoutMs: number;
  pairIdleTimeoutMs: number;
  tunnelJoinTimeoutMs: number;
  tunnelIdleTimeoutMs: number;
}

export interface RelayEnvVars {
  SHARD_COUNT?: string;
  MAX_REGISTERED_HOSTS?: string;
  MAX_ACTIVE_TUNNELS?: string;
  MAX_TUNNELS_PER_HOST?: string;
  MAX_TUNNEL_BYTES_PER_SEC?: string;
  MAX_CONTROL_TEXT_BYTES?: string;
  MAX_BINARY_FRAME_BYTES?: string;
  PAIR_RATE_LIMIT_PER_MIN?: string;
  HOST_RATE_LIMIT_PER_MIN?: string;
  TUNNEL_RATE_LIMIT_PER_MIN?: string;
  HOST_HEARTBEAT_TTL_SEC?: string;
  PAIR_JOIN_TIMEOUT_MS?: string;
  PAIR_IDLE_TIMEOUT_MS?: string;
  TUNNEL_JOIN_TIMEOUT_MS?: string;
  TUNNEL_IDLE_TIMEOUT_MS?: string;
  HEALTH_ADMIN_TOKEN?: string;
}

export function parsePosInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

export function loadLimits(env: RelayEnvVars): RelayLimits {
  const rawShards = parsePosInt(env.SHARD_COUNT, DEFAULT_SHARD_COUNT);
  const shardCount = Math.min(Math.max(1, rawShards), MAX_SHARD_COUNT);
  return {
    shardCount,
    maxRegisteredHosts: parsePosInt(env.MAX_REGISTERED_HOSTS, 1000),
    maxActiveTunnels: parsePosInt(env.MAX_ACTIVE_TUNNELS, 50),
    maxTunnelsPerHost: parsePosInt(env.MAX_TUNNELS_PER_HOST, 4),
    maxTunnelBytesPerSec: parsePosInt(
      env.MAX_TUNNEL_BYTES_PER_SEC,
      DEFAULT_MAX_TUNNEL_BYTES_PER_SEC
    ),
    maxControlTextBytes: parsePosInt(env.MAX_CONTROL_TEXT_BYTES, 64 * 1024),
    maxBinaryFrameBytes: parsePosInt(env.MAX_BINARY_FRAME_BYTES, 4 * 1024 * 1024),
    pairRateLimitPerMin: parsePosInt(
      env.PAIR_RATE_LIMIT_PER_MIN,
      DEFAULT_PAIR_RATE_LIMIT_PER_MIN
    ),
    hostRateLimitPerMin: parsePosInt(
      env.HOST_RATE_LIMIT_PER_MIN,
      DEFAULT_HOST_RATE_LIMIT_PER_MIN
    ),
    tunnelRateLimitPerMin: parsePosInt(
      env.TUNNEL_RATE_LIMIT_PER_MIN,
      DEFAULT_TUNNEL_RATE_LIMIT_PER_MIN
    ),
    hostHeartbeatTTLSec: parsePosInt(env.HOST_HEARTBEAT_TTL_SEC, 75),
    pairJoinTimeoutMs: parsePosInt(env.PAIR_JOIN_TIMEOUT_MS, 8000),
    pairIdleTimeoutMs: parsePosInt(env.PAIR_IDLE_TIMEOUT_MS, 120000),
    tunnelJoinTimeoutMs: parsePosInt(env.TUNNEL_JOIN_TIMEOUT_MS, 10000),
    tunnelIdleTimeoutMs: parsePosInt(env.TUNNEL_IDLE_TIMEOUT_MS, 600000),
  };
}

/**
 * Deterministic 32-bit FNV-1a hash for shard & pairing-directory bucket routing.
 */
export function fnv1a32(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

/**
 * Canonicalizes a hostId to trimmed UPPERCASE so lowercase (e.g. Windows v1.1.0),
 * mixed-case, and uppercase (Mac / iOS) UUIDs route to the exact same shard and
 * match identically across all lookups, SQLite directories, and tunnel limits.
 * Returns "" for empty, whitespace-only, non-string, oversized, or control/whitespace-containing IDs.
 */
export function normalizeHostId(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_HOST_ID_LENGTH) return "";
  if (/[\s\u0000-\u001f\u007f-\u009f]/.test(trimmed)) return "";
  const upper = trimmed.toUpperCase();
  if (upper.length > MAX_HOST_ID_LENGTH) return "";
  return upper;
}

export function shardForHostId(hostId: string, shardCount: number): number {
  const count = Math.max(1, Math.min(shardCount, MAX_SHARD_COUNT));
  return fnv1a32(normalizeHostId(hostId)) % count;
}

export function pairDirBucketForSlot(slot: string, bucketCount: number): number {
  const count = Math.max(1, Math.min(bucketCount, MAX_SHARD_COUNT));
  return fnv1a32(slot) % count;
}

export function shardDOName(shardIndex: number): string {
  return `shard-${shardIndex}`;
}

export function pairDirDOName(bucketIndex: number): string {
  return `pair-dir-${bucketIndex}`;
}

export function encodeShardedSessionId(shardIndex: number, uuid: string): string {
  return `s${shardIndex}-${uuid}`;
}

export function parseSessionShard(sessionId: string, shardCount: number): number | null {
  const match = /^s(\d+)-/.exec(sessionId);
  if (!match) return null;
  const idx = Number.parseInt(match[1], 10);
  if (!Number.isFinite(idx) || idx < 0 || idx >= shardCount) {
    return null;
  }
  return idx;
}

export function isWireCloseCode(code: number): boolean {
  return (
    code >= 1000 &&
    code <= 4999 &&
    code !== 1004 &&
    code !== 1005 &&
    code !== 1006 &&
    code !== 1015
  );
}

export async function constantTimeTokenEqual(a: string, b: string): Promise<boolean> {
  if (!a || !b) return false;
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const [haBuf, hbBuf] = await Promise.all([
    crypto.subtle.digest("SHA-256", ab),
    crypto.subtle.digest("SHA-256", bb),
  ]);
  const ha = new Uint8Array(haBuf);
  const hb = new Uint8Array(hbBuf);
  let diff = ha.length ^ hb.length;
  for (let i = 0; i < ha.length; i++) {
    diff |= ha[i] ^ hb[i];
  }
  const maxLen = Math.max(ab.length, bb.length);
  let rawDiff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i++) {
    rawDiff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return (diff | rawDiff) === 0;
}

export function extractBearerToken(authHeader: string | null): string {
  if (!authHeader) return "";
  const trimmed = authHeader.trim();
  if (!trimmed.toLowerCase().startsWith("bearer ")) return "";
  return trimmed.slice(7).trim();
}

export async function isAuthorizedHealthRequest(
  authHeader: string | null,
  adminToken: string | undefined
): Promise<boolean> {
  const expected = adminToken?.trim() ?? "";
  if (!expected) return false;
  const presented = extractBearerToken(authHeader);
  if (!presented) return false;
  return constantTimeTokenEqual(presented, expected);
}

export function extractClientIP(request: Request): string {
  const cfIP = request.headers.get("CF-Connecting-IP")?.trim();
  if (cfIP) return cfIP;
  const xri = request.headers.get("X-Real-IP")?.trim();
  if (xri) return xri;
  const xff = request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim();
  if (xff) return xff;
  return "unknown";
}

interface TokenBucketEntry {
  tokens: number;
  lastRefillMs: number;
}

/**
 * Lightweight 100% in-memory per-IP token-bucket rate limiter.
 * Zero SQLite reads/writes on floods; lazily prunes stale entries to cap RAM.
 */
export class TokenBucketRateLimiter {
  private readonly refillPerMs: number;
  private readonly capacity: number;
  private readonly maxEntries: number;
  private readonly buckets = new Map<string, TokenBucketEntry>();
  private ops = 0;

  constructor(maxPerMinute: number, capacity?: number, maxEntries = 4096) {
    const rate = Math.max(1, maxPerMinute);
    this.capacity = Math.max(1, capacity ?? rate);
    this.refillPerMs = rate / 60_000;
    this.maxEntries = Math.max(64, maxEntries);
  }

  allow(ip: string, nowMs = Date.now()): boolean {
    const key = ip || "unknown";
    this.ops++;
    if (this.ops % 256 === 0 || this.buckets.size > this.maxEntries) {
      this.prune(nowMs);
    }

    let entry = this.buckets.get(key);
    if (!entry) {
      if (this.buckets.size >= this.maxEntries) {
        this.prune(nowMs, true);
      }
      entry = { tokens: this.capacity, lastRefillMs: nowMs };
      this.buckets.set(key, entry);
    } else {
      const elapsed = Math.max(0, nowMs - entry.lastRefillMs);
      if (elapsed > 0) {
        entry.tokens = Math.min(this.capacity, entry.tokens + elapsed * this.refillPerMs);
        entry.lastRefillMs = nowMs;
      }
    }

    if (entry.tokens < 1) {
      return false;
    }
    entry.tokens -= 1;
    return true;
  }

  size(): number {
    return this.buckets.size;
  }

  private prune(nowMs: number, forceEvictOldest = false): void {
    const fullRefillMs = this.capacity / this.refillPerMs;
    for (const [k, entry] of this.buckets) {
      if (nowMs - entry.lastRefillMs >= fullRefillMs) {
        this.buckets.delete(k);
      }
    }
    if (forceEvictOldest && this.buckets.size >= this.maxEntries) {
      const toRemove = Math.ceil(this.maxEntries * 0.1);
      let removed = 0;
      for (const k of this.buckets.keys()) {
        this.buckets.delete(k);
        removed++;
        if (removed >= toRemove) break;
      }
    }
  }
}

interface ByteBucket {
  ts: number;
  bytes: number;
}

/**
 * Per-tunnel sliding-window byte-rate limiter (default 2.5 MiB/s over a 10s / 25 MiB
 * burst-tolerant sliding window, matching Terms without killing 4K/Retina IDR keyframes).
 * Aggregates frames into 200ms sub-buckets so 60fps streams stay O(1) memory (<= 50 buckets).
 */
export class SlidingWindowByteLimiter {
  private readonly maxBytesInWindow: number;
  private readonly windowMs: number;
  private readonly bucketSpanMs: number;
  private readonly buckets: ByteBucket[] = [];
  private totalBytes = 0;

  constructor(
    maxBytesPerSec: number,
    windowMs = DEFAULT_BANDWIDTH_WINDOW_MS,
    bucketSpanMs = DEFAULT_BANDWIDTH_BUCKET_SPAN_MS
  ) {
    this.windowMs = Math.max(100, windowMs);
    this.bucketSpanMs = Math.max(10, bucketSpanMs);
    this.maxBytesInWindow = Math.max(1, Math.ceil((maxBytesPerSec * this.windowMs) / 1000));
  }

  limitBytes(): number {
    return this.maxBytesInWindow;
  }

  consume(bytes: number, nowMs = Date.now()): { allowed: boolean; windowBytes: number } {
    if (bytes <= 0) {
      return { allowed: true, windowBytes: this.totalBytes };
    }
    this.evictExpired(nowMs);
    if (this.totalBytes + bytes > this.maxBytesInWindow) {
      return { allowed: false, windowBytes: this.totalBytes };
    }
    const last = this.buckets[this.buckets.length - 1];
    if (last && nowMs - last.ts < this.bucketSpanMs) {
      last.bytes += bytes;
    } else {
      this.buckets.push({ ts: nowMs, bytes });
    }
    this.totalBytes += bytes;
    return { allowed: true, windowBytes: this.totalBytes };
  }

  currentBytes(nowMs = Date.now()): number {
    this.evictExpired(nowMs);
    return this.totalBytes;
  }

  private evictExpired(nowMs: number): void {
    const cutoff = nowMs - this.windowMs;
    while (this.buckets.length > 0 && this.buckets[0].ts <= cutoff) {
      const removed = this.buckets.shift()!;
      this.totalBytes -= removed.bytes;
    }
    if (this.totalBytes < 0) {
      this.totalBytes = 0;
    }
  }
}

export function shouldPersistActivity(
  lastPersistedMs: number,
  nowMs: number,
  intervalMs = ATTACHMENT_PERSIST_INTERVAL_MS
): boolean {
  return nowMs - lastPersistedMs >= intervalMs;
}

export function shouldRefreshHostRoute(
  lastRefreshedMs: number,
  nowMs: number,
  intervalMs = HOST_ROUTE_REFRESH_INTERVAL_MS
): boolean {
  return lastRefreshedMs <= 0 || nowMs - lastRefreshedMs >= intervalMs;
}

/**
 * Guards pair_slots DELETE so a disconnecting old socket (stale connId) cannot delete
 * a pairing slot that has already been re-registered by a newer connection for the same hostId.
 */
export function canDeletePairSlot(
  existing: { hostId: string; connId: string },
  reqHostId: string,
  reqConnId: string
): boolean {
  const canonicalReq = normalizeHostId(reqHostId);
  const canonicalExisting = normalizeHostId(existing.hostId);
  if (!canonicalReq || canonicalExisting !== canonicalReq) {
    return false;
  }
  if (!reqConnId) {
    return true;
  }
  return existing.connId === "" || existing.connId === reqConnId;
}

/**
 * Removes expired entries (expiresAt <= nowMs) from an in-memory directory Map.
 */
export function sweepExpiredMap<T extends { expiresAt: number }>(
  map: Map<string, T>,
  nowMs: number
): number {
  let removed = 0;
  for (const [key, entry] of map) {
    if (entry.expiresAt <= nowMs) {
      map.delete(key);
      removed++;
    }
  }
  return removed;
}
