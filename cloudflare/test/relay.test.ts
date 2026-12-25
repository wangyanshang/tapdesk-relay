import test from "node:test";
import assert from "node:assert/strict";
import {
  ATTACHMENT_PERSIST_INTERVAL_MS,
  DEFAULT_BANDWIDTH_WINDOW_MS,
  DEFAULT_MAX_TUNNEL_BYTES_PER_SEC,
  DEFAULT_SHARD_COUNT,
  HOST_ROUTE_REFRESH_INTERVAL_MS,
  HOST_ROUTE_TTL_MS,
  SlidingWindowByteLimiter,
  TokenBucketRateLimiter,
  VERSION,
  canDeletePairSlot,
  encodeShardedSessionId,
  fnv1a32,
  isAuthorizedHealthRequest,
  loadLimits,
  pairDirBucketForSlot,
  parseSessionShard,
  shardForHostId,
  shouldPersistActivity,
  shouldRefreshHostRoute,
  sweepExpiredMap,
} from "../src/core.ts";

test("version is bumped to 3.1.0 and limits load safe defaults", () => {
  assert.equal(VERSION, "3.1.0");
  const lim = loadLimits({});
  assert.equal(lim.shardCount, DEFAULT_SHARD_COUNT);
  assert.equal(lim.maxTunnelBytesPerSec, DEFAULT_MAX_TUNNEL_BYTES_PER_SEC);
  assert.equal(lim.hostRateLimitPerMin, 30);
  assert.equal(lim.tunnelRateLimitPerMin, 60);
  assert.equal(lim.pairRateLimitPerMin, 10);

  const custom = loadLimits({
    SHARD_COUNT: "32",
    MAX_ACTIVE_TUNNELS: "500",
    MAX_REGISTERED_HOSTS: "10000",
    MAX_TUNNEL_BYTES_PER_SEC: "1048576",
    HOST_RATE_LIMIT_PER_MIN: "15",
    TUNNEL_RATE_LIMIT_PER_MIN: "40",
  });
  assert.equal(custom.shardCount, 32);
  assert.equal(custom.maxActiveTunnels, 500);
  assert.equal(custom.maxRegisteredHosts, 10000);
  assert.equal(custom.maxTunnelBytesPerSec, 1048576);
  assert.equal(custom.hostRateLimitPerMin, 15);
  assert.equal(custom.tunnelRateLimitPerMin, 40);
});

test("deterministic shard routing distributes hosts and decodes session shards", () => {
  const shardCount = 16;
  const hostA = "550e8400-e29b-41d4-a716-446655440000";
  const s1 = shardForHostId(hostA, shardCount);
  const s2 = shardForHostId(hostA, shardCount);
  assert.equal(s1, s2);
  assert.ok(s1 >= 0 && s1 < shardCount);
  assert.equal(fnv1a32(hostA) % shardCount, s1);

  const seen = new Set<number>();
  for (let i = 0; i < 200; i++) {
    seen.add(shardForHostId(`host-${i}-uuid`, shardCount));
  }
  assert.ok(seen.size >= 12, `expected broad shard spread, got ${seen.size} shards`);

  const slot = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde";
  const b1 = pairDirBucketForSlot(slot, shardCount);
  const b2 = pairDirBucketForSlot(slot, shardCount);
  assert.equal(b1, b2);
  assert.ok(b1 >= 0 && b1 < shardCount);

  const sid = encodeShardedSessionId(11, "11111111-2222-4333-8444-555555555555");
  assert.equal(parseSessionShard(sid, shardCount), 11);
  assert.equal(parseSessionShard("s99-invalid", shardCount), null);
  assert.equal(parseSessionShard("plain-uuid-without-prefix", shardCount), null);
});

test("in-memory per-IP token bucket enforces /ws/host and /ws/tunnel flood limits with zero storage", () => {
  const hostRL = new TokenBucketRateLimiter(5);
  const t0 = 1_700_000_000_000;

  for (let i = 0; i < 5; i++) {
    assert.equal(hostRL.allow("203.0.113.10", t0 + i * 10), true);
  }
  assert.equal(hostRL.allow("203.0.113.10", t0 + 100), false);
  assert.equal(hostRL.allow("203.0.113.11", t0 + 100), true);
  assert.equal(hostRL.allow("203.0.113.10", t0 + 12_500), true);
  assert.equal(hostRL.allow("203.0.113.10", t0 + 12_500), false);
});

test("MAJOR #1: burst-tolerant 10s / 25 MiB sliding-window limiter allows IDR keyframe bursts while capping sustained >2.5 MiB/s", () => {
  assert.equal(DEFAULT_BANDWIDTH_WINDOW_MS, 10_000);
  const limiter = new SlidingWindowByteLimiter(DEFAULT_MAX_TUNNEL_BYTES_PER_SEC);
  assert.equal(limiter.limitBytes(), 25 * 1024 * 1024); // 26,214,400 bytes

  const t0 = 1_700_000_000_000;

  // Burst 6 MiB inside 200ms (e.g. 4K H.264 IDR keyframe + audio/input burst) -> ALLOWED!
  for (let i = 0; i < 6; i++) {
    const res = limiter.consume(1024 * 1024, t0 + i * 30);
    assert.equal(res.allowed, true, `burst MiB ${i + 1}/6 should pass 10s/25MiB window`);
  }

  // Send remaining 19 MiB over the next 5 seconds (total = 25 MiB) -> ALLOWED
  for (let i = 0; i < 19; i++) {
    const res = limiter.consume(1024 * 1024, t0 + 1000 + i * 250);
    assert.equal(res.allowed, true, `steady MiB ${i + 7}/25 should pass 10s/25MiB window`);
  }

  // Next 1 byte within the same 10s window exceeds 25 MiB sustained budget -> REJECTED
  const over = limiter.consume(1, t0 + 9_000);
  assert.equal(over.allowed, false);

  // Once the 10s window slides past t0 (+200ms bucket span), the initial 6 MiB expires -> ALLOWED again
  const afterSlide = limiter.consume(2 * 1024 * 1024, t0 + 10_250);
  assert.equal(afterSlide.allowed, true);
});

test("MAJOR #2: host_routes uses 15m TTL and throttles ping refreshes to once every 5m", () => {
  assert.equal(HOST_ROUTE_TTL_MS, 15 * 60_000);
  assert.equal(HOST_ROUTE_REFRESH_INTERVAL_MS, 5 * 60_000);

  const t0 = 1_700_000_000_000;
  // Never refreshed -> should refresh
  assert.equal(shouldRefreshHostRoute(0, t0), true);

  // Simulating 25s host pings for 4m35s (11 pings) -> ZERO redundant cross-DO route refreshes
  let refreshes = 0;
  let lastRefreshed = t0;
  for (let p = 1; p <= 11; p++) {
    const now = t0 + p * 25_000;
    if (shouldRefreshHostRoute(lastRefreshed, now)) {
      refreshes++;
      lastRefreshed = now;
    }
  }
  assert.equal(refreshes, 0);

  // At 5m00s (12th ping = 300s), exactly 1 refresh triggers (well before 15m TTL)
  assert.equal(shouldRefreshHostRoute(lastRefreshed, t0 + 300_000), true);
});

test("MAJOR #3: pair_slots DELETE enforces conn_id ownership guard against stale-disconnect races", () => {
  const newOwner = { hostId: "host-abc", connId: "conn-new-2" };

  // Old disconnecting socket for same hostId MUST NOT delete new connection's slot
  assert.equal(canDeletePairSlot(newOwner, "host-abc", "conn-old-1"), false);
  // Different hostId MUST NOT delete
  assert.equal(canDeletePairSlot(newOwner, "host-other", "conn-new-2"), false);
  // Matching hostId + connId CAN delete
  assert.equal(canDeletePairSlot(newOwner, "host-abc", "conn-new-2"), true);
  // Legacy empty conn_id row remains safely cleanable
  assert.equal(canDeletePairSlot({ hostId: "host-abc", connId: "" }, "host-abc", "conn-new-2"), true);
  // Unscoped cleanup (empty reqConnId) for matching hostId is allowed
  assert.equal(canDeletePairSlot(newOwner, "host-abc", ""), true);
});

test("MINOR #1: sweepExpiredMap evicts expired pair_slots and host_routes entries cleanly", () => {
  const t0 = 1_700_000_000_000;
  const map = new Map<string, { val: string; expiresAt: number }>([
    ["expired-1", { val: "a", expiresAt: t0 - 1000 }],
    ["expired-boundary", { val: "b", expiresAt: t0 }],
    ["live-1", { val: "c", expiresAt: t0 + 60_000 }],
  ]);

  const removed = sweepExpiredMap(map, t0);
  assert.equal(removed, 2);
  assert.equal(map.size, 1);
  assert.equal(map.has("live-1"), true);
});

test("activity persistence throttle prevents per-frame serializeAttachment storms on 60fps video", () => {
  const t0 = 1_700_000_000_000;
  let lastPersisted = t0;
  let persistCalls = 0;

  for (let frame = 1; frame <= 600; frame++) {
    const now = t0 + Math.floor((frame * 1000) / 60);
    if (shouldPersistActivity(lastPersisted, now)) {
      persistCalls++;
      lastPersisted = now;
    }
  }
  assert.equal(persistCalls, 0);
  assert.equal(shouldPersistActivity(lastPersisted, t0 + ATTACHMENT_PERSIST_INTERVAL_MS), true);
});

test("health authorization gates detailed metrics behind HEALTH_ADMIN_TOKEN", async () => {
  assert.equal(await isAuthorizedHealthRequest(null, undefined), false);
  assert.equal(await isAuthorizedHealthRequest("Bearer secret-token", undefined), false);
  assert.equal(await isAuthorizedHealthRequest(null, "secret-token"), false);
  assert.equal(await isAuthorizedHealthRequest("Bearer wrong-token", "secret-token"), false);
  assert.equal(await isAuthorizedHealthRequest("Basic secret-token", "secret-token"), false);
  assert.equal(await isAuthorizedHealthRequest("Bearer secret-token", "secret-token"), true);
  assert.equal(await isAuthorizedHealthRequest("bearer   secret-token  ", "secret-token"), true);
});
