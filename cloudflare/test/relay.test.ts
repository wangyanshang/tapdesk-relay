import test from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import {
  ATTACHMENT_PERSIST_INTERVAL_MS,
  CLOSE_BAD_REQUEST,
  CLOSE_NOT_FOUND,
  CLOSE_REPLACED,
  CLOSE_TOO_MANY_REQUESTS,
  DEFAULT_BANDWIDTH_WINDOW_MS,
  DEFAULT_MAX_TUNNEL_BYTES_PER_SEC,
  DEFAULT_SHARD_COUNT,
  HOST_ROUTE_REFRESH_INTERVAL_MS,
  HOST_ROUTE_TTL_MS,
  MAX_HOST_ID_LENGTH,
  SlidingWindowByteLimiter,
  TokenBucketRateLimiter,
  VERSION,
  canDeletePairSlot,
  encodeShardedSessionId,
  fnv1a32,
  isAuthorizedHealthRequest,
  loadLimits,
  normalizeHostId,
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

test("normalizeHostId canonicalizes case/whitespace and rejects empty or invalid hostIds", () => {
  const lower = "550e8400-e29b-41d4-a716-446655440000";
  const upper = "550E8400-E29B-41D4-A716-446655440000";
  const mixed = "  550e8400-E29B-41d4-A716-446655440000 \t ";

  assert.equal(normalizeHostId(lower), upper);
  assert.equal(normalizeHostId(upper), upper);
  assert.equal(normalizeHostId(mixed), upper);

  // Empty, whitespace-only, non-string, embedded whitespace, control chars (C0/DEL/C1),
  // oversized IDs, and Unicode case-expanding IDs exceeding MAX_HOST_ID_LENGTH are rejected
  assert.equal(normalizeHostId(""), "");
  assert.equal(normalizeHostId("   \t\r\n "), "");
  assert.equal(normalizeHostId(null), "");
  assert.equal(normalizeHostId(undefined), "");
  assert.equal(normalizeHostId(12345), "");
  assert.equal(normalizeHostId("bad host id"), "");
  assert.equal(normalizeHostId("bad\nhost"), "");
  assert.equal(normalizeHostId("bad\u0000host"), "");
  assert.equal(normalizeHostId("abc\u0085def"), "");
  assert.equal(normalizeHostId("abc\u0090def"), "");
  assert.equal(normalizeHostId("a".repeat(MAX_HOST_ID_LENGTH + 1)), "");
  assert.equal(normalizeHostId("a".repeat(MAX_HOST_ID_LENGTH)), "A".repeat(MAX_HOST_ID_LENGTH));
  assert.equal(normalizeHostId("ß".repeat(65)), "");
  assert.equal(normalizeHostId("ﬃ".repeat(50)), "");
  assert.equal(normalizeHostId("ß".repeat(64)), "SS".repeat(64));

  // Idempotency: normalizeHostId(normalizeHostId(x)) === normalizeHostId(x) across all vectors
  const idempotencyVectors: unknown[] = [
    lower,
    upper,
    mixed,
    "",
    "   \t\r\n ",
    null,
    undefined,
    12345,
    "bad host id",
    "bad\nhost",
    "bad\u0000host",
    "abc\u0085def",
    "abc\u0090def",
    "a".repeat(MAX_HOST_ID_LENGTH),
    "a".repeat(MAX_HOST_ID_LENGTH + 1),
    "ß".repeat(64),
    "ß".repeat(65),
    "ﬃ".repeat(42),
    "ﬃ".repeat(50),
    "my-Mac_Host.01:lab",
  ];
  for (const vec of idempotencyVectors) {
    const once = normalizeHostId(vec);
    assert.ok(once.length <= MAX_HOST_ID_LENGTH, `output exceeded MAX_HOST_ID_LENGTH for ${String(vec)}`);
    assert.equal(normalizeHostId(once), once, `normalizeHostId not idempotent for ${String(vec)}`);
  }

  // canDeletePairSlot matches hostId case-insensitively while rejecting empty/invalid hostId
  assert.equal(
    canDeletePairSlot({ hostId: lower, connId: "conn-1" }, upper, "conn-1"),
    true
  );
  assert.equal(
    canDeletePairSlot({ hostId: upper, connId: "conn-1" }, lower, "conn-1"),
    true
  );
  assert.equal(
    canDeletePairSlot({ hostId: upper, connId: "conn-1" }, "   ", "conn-1"),
    false
  );
});

test("shardForHostId matches across lower/UPPER/mixed case for SHARD_COUNT=16 and SHARD_COUNT=64 (preserving UPPERCASE continuity)", () => {
  const samples = [
    "550e8400-e29b-41d4-a716-446655440000",
    "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
    "deadbeef-cafe-4b00-9abc-1234567890ef",
    "f0e1d2c3-b4a5-4968-8776-554433221100",
  ];

  // Confirm raw FNV-1a DOES diverge at SHARD_COUNT=64 without normalization for at least one UUID
  let rawDivergedAt64 = false;
  for (const lower of samples) {
    const upper = lower.toUpperCase();
    const mixed = lower
      .split("")
      .map((ch, idx) => (idx % 2 === 0 ? ch.toUpperCase() : ch.toLowerCase()))
      .join("");

    if (fnv1a32(lower) % 64 !== fnv1a32(upper) % 64) {
      rawDivergedAt64 = true;
    }

    for (const shardCount of [16, 64]) {
      const expectedCanonical = fnv1a32(upper) % shardCount;
      assert.equal(shardForHostId(lower, shardCount), expectedCanonical);
      assert.equal(shardForHostId(upper, shardCount), expectedCanonical);
      assert.equal(shardForHostId(mixed, shardCount), expectedCanonical);
      assert.equal(shardForHostId(`  ${mixed}  `, shardCount), expectedCanonical);
    }
  }
  assert.equal(rawDivergedAt64, true, "expected raw FNV-1a % 64 to diverge across case on sample UUIDs");
});

// --- End-to-End Cloudflare Worker + Sharded Durable Object Harness ---

interface MockWSClose {
  code: number;
  reason: string;
}

class MockWebSocket {
  peer: MockWebSocket | null = null;
  readyState = 1; // OPEN
  received: (string | ArrayBuffer)[] = [];
  closed: MockWSClose | null = null;
  private attachment: unknown = null;
  private onPeerMessage: ((msg: string | ArrayBuffer) => void) | null = null;
  private onPeerClose: ((code: number, reason: string) => void) | null = null;

  bindServerHandler(
    onMessage: (msg: string | ArrayBuffer) => void,
    onClose: (code: number, reason: string) => void
  ): void {
    this.onPeerMessage = onMessage;
    this.onPeerClose = onClose;
  }

  accept(): void {}

  serializeAttachment(att: unknown): void {
    this.attachment = structuredClone(att);
  }

  deserializeAttachment(): unknown {
    return this.attachment === null ? null : structuredClone(this.attachment);
  }

  send(data: string | ArrayBuffer | ArrayBufferView): void {
    if (this.readyState !== 1) throw new Error("socket closed");
    const payload: string | ArrayBuffer =
      typeof data === "string"
        ? data
        : data instanceof ArrayBuffer
          ? data.slice(0)
          : data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
    if (!this.peer) return;
    if (this.peer.onPeerMessage) {
      this.peer.onPeerMessage(payload);
    } else {
      this.peer.received.push(payload);
    }
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closed = { code, reason };
    if (this.peer && this.peer.readyState !== 3) {
      this.peer.readyState = 3;
      this.peer.closed = { code, reason };
      if (this.peer.onPeerClose) {
        this.peer.onPeerClose(code, reason);
      }
    }
  }
}

class MockWebSocketPair {
  0: MockWebSocket;
  1: MockWebSocket;
  constructor() {
    const client = new MockWebSocket();
    const server = new MockWebSocket();
    client.peer = server;
    server.peer = client;
    this[0] = client;
    this[1] = server;
  }
}

class MockSqlStorage {
  pairSlots = new Map<
    string,
    { slot: string; host_id: string; conn_id: string; shard: number; expires_at: number }
  >();
  hostRoutes = new Map<
    string,
    { host_id: string; shard: number; conn_id: string; expires_at: number }
  >();

  exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): { toArray(): T[] } {
    const q = query.trim().replace(/\s+/g, " ");
    if (q.startsWith("CREATE TABLE") || q.startsWith("ALTER TABLE")) {
      return { toArray: () => [] };
    }
    if (q === "DELETE FROM pair_slots WHERE expires_at <= ?") {
      const now = bindings[0] as number;
      for (const [k, v] of this.pairSlots) if (v.expires_at <= now) this.pairSlots.delete(k);
      return { toArray: () => [] };
    }
    if (q === "DELETE FROM host_routes WHERE expires_at <= ?") {
      const now = bindings[0] as number;
      for (const [k, v] of this.hostRoutes) if (v.expires_at <= now) this.hostRoutes.delete(k);
      return { toArray: () => [] };
    }
    if (q === "SELECT host_id, shard, conn_id, expires_at FROM host_routes WHERE host_id = ?") {
      const row = this.hostRoutes.get(bindings[0] as string);
      return { toArray: () => (row ? [row as unknown as T] : []) };
    }
    if (
      q ===
      "SELECT host_id, shard, conn_id, expires_at FROM host_routes WHERE UPPER(host_id) = ? ORDER BY expires_at DESC"
    ) {
      const target = (bindings[0] as string).toUpperCase();
      const matched = Array.from(this.hostRoutes.values())
        .filter((row) => row.host_id.toUpperCase() === target)
        .sort((a, b) => b.expires_at - a.expires_at);
      return { toArray: () => matched as unknown as T[] };
    }
    if (q === "DELETE FROM host_routes WHERE host_id = ?") {
      this.hostRoutes.delete(bindings[0] as string);
      return { toArray: () => [] };
    }
    if (q === "DELETE FROM host_routes WHERE UPPER(host_id) = ? AND host_id != ?") {
      const target = (bindings[0] as string).toUpperCase();
      const keep = bindings[1] as string;
      for (const [k, row] of this.hostRoutes) {
        if (row.host_id.toUpperCase() === target && row.host_id !== keep) {
          this.hostRoutes.delete(k);
        }
      }
      return { toArray: () => [] };
    }
    if (
      q ===
      "INSERT OR REPLACE INTO host_routes (host_id, shard, conn_id, expires_at) VALUES (?, ?, ?, ?)"
    ) {
      const [host_id, shard, conn_id, expires_at] = bindings as [string, number, string, number];
      this.hostRoutes.set(host_id, { host_id, shard, conn_id, expires_at });
      return { toArray: () => [] };
    }
    if (q === "DELETE FROM host_routes WHERE UPPER(host_id) = ? AND conn_id = ?") {
      const target = (bindings[0] as string).toUpperCase();
      const connId = bindings[1] as string;
      for (const [k, row] of this.hostRoutes) {
        if (row.host_id.toUpperCase() === target && row.conn_id === connId) {
          this.hostRoutes.delete(k);
        }
      }
      return { toArray: () => [] };
    }
    if (q === "DELETE FROM host_routes WHERE UPPER(host_id) = ?") {
      const target = (bindings[0] as string).toUpperCase();
      for (const [k, row] of this.hostRoutes) {
        if (row.host_id.toUpperCase() === target) this.hostRoutes.delete(k);
      }
      return { toArray: () => [] };
    }
    if (q === "SELECT host_id, conn_id, shard, expires_at FROM pair_slots WHERE slot = ?") {
      const row = this.pairSlots.get(bindings[0] as string);
      return { toArray: () => (row ? [row as unknown as T] : []) };
    }
    if (q === "DELETE FROM pair_slots WHERE slot = ?") {
      this.pairSlots.delete(bindings[0] as string);
      return { toArray: () => [] };
    }
    if (
      q ===
      "INSERT OR REPLACE INTO pair_slots (slot, host_id, conn_id, shard, expires_at) VALUES (?, ?, ?, ?, ?)"
    ) {
      const [slot, host_id, conn_id, shard, expires_at] = bindings as [
        string,
        string,
        string,
        number,
        number,
      ];
      this.pairSlots.set(slot, { slot, host_id, conn_id, shard, expires_at });
      return { toArray: () => [] };
    }
    if (
      q ===
      "DELETE FROM pair_slots WHERE slot = ? AND UPPER(host_id) = ? AND (conn_id = ? OR conn_id = '')"
    ) {
      const [slot, hostId, connId] = bindings as [string, string, string];
      const row = this.pairSlots.get(slot);
      if (
        row &&
        row.host_id.toUpperCase() === hostId.toUpperCase() &&
        (row.conn_id === connId || row.conn_id === "")
      ) {
        this.pairSlots.delete(slot);
      }
      return { toArray: () => [] };
    }
    if (q === "DELETE FROM pair_slots WHERE slot = ? AND UPPER(host_id) = ?") {
      const [slot, hostId] = bindings as [string, string];
      const row = this.pairSlots.get(slot);
      if (row && row.host_id.toUpperCase() === hostId.toUpperCase()) {
        this.pairSlots.delete(slot);
      }
      return { toArray: () => [] };
    }
    throw new Error(`Unhandled SQL in MockSqlStorage: ${q}`);
  }
}

let workerHooksInstalled = false;
async function loadWorkerModule(): Promise<{
  TapDeskRelayHub: new (ctx: unknown, env: unknown) => {
    fetch(req: Request): Promise<Response>;
    webSocketMessage(ws: MockWebSocket, msg: string | ArrayBuffer): Promise<void>;
    webSocketClose(ws: MockWebSocket, code: number, reason: string): Promise<void>;
  };
  default: { fetch(req: Request, env: unknown): Promise<Response> };
}> {
  if (!workerHooksInstalled) {
    workerHooksInstalled = true;
    registerHooks({
      resolve(specifier, context, nextResolve) {
        if (specifier === "cloudflare:workers") {
          return {
            shortCircuit: true,
            url: "data:text/javascript,export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
          };
        }
        if (specifier === "./core" && context.parentURL?.endsWith("/src/index.ts")) {
          return nextResolve("./core.ts", context);
        }
        return nextResolve(specifier, context);
      },
    });
  }
  return (await import("../src/index.ts")) as never;
}

class MockRelayCluster {
  private readonly hubs = new Map<
    string,
    {
      instance: {
        fetch(req: Request): Promise<Response>;
        webSocketMessage(ws: MockWebSocket, msg: string | ArrayBuffer): Promise<void>;
        webSocketClose(ws: MockWebSocket, code: number, reason: string): Promise<void>;
      };
      ctx: unknown;
      sql: MockSqlStorage;
      sockets: Map<MockWebSocket, Set<string>>;
      pendingWork: Promise<unknown>[];
    }
  >();
  readonly env: Record<string, unknown>;
  private readonly mod: Awaited<ReturnType<typeof loadWorkerModule>>;
  private readonly worker: { fetch(req: Request, env: unknown): Promise<Response> };

  constructor(
    mod: Awaited<ReturnType<typeof loadWorkerModule>>,
    envOverrides: Record<string, string> = {}
  ) {
    this.mod = mod;
    this.worker = mod.default;
    const hubs = this.hubs;
    const self = this;
    this.env = {
      SHARD_COUNT: "16",
      MAX_TUNNELS_PER_HOST: "2",
      HOST_RATE_LIMIT_PER_MIN: "1000",
      TUNNEL_RATE_LIMIT_PER_MIN: "1000",
      PAIR_RATE_LIMIT_PER_MIN: "1000",
      ...envOverrides,
      RELAY_HUB: {
        idFromName(name: string) {
          return name;
        },
        get(name: string) {
          let rec = hubs.get(name);
          if (!rec) {
            const sql = new MockSqlStorage();
            const sockets = new Map<MockWebSocket, Set<string>>();
            const pendingWork: Promise<unknown>[] = [];
            let alarm: number | null = null;
            const ctx = {
              storage: {
                sql,
                async getAlarm() {
                  return alarm;
                },
                async setAlarm(ts: number) {
                  alarm = ts;
                },
              },
              waitUntil(p: Promise<unknown>) {
                pendingWork.push(p);
              },
              acceptWebSocket(ws: MockWebSocket, tags: string[] = []) {
                sockets.set(ws, new Set(tags));
                ws.bindServerHandler(
                  (msg) => {
                    pendingWork.push(rec!.instance.webSocketMessage(ws, msg));
                  },
                  (code, reason) => {
                    pendingWork.push(rec!.instance.webSocketClose(ws, code, reason));
                  }
                );
              },
              getWebSockets(tag?: string) {
                const out: MockWebSocket[] = [];
                for (const [ws, tags] of sockets) {
                  if (ws.readyState === 3) continue;
                  if (!tag || tags.has(tag)) out.push(ws);
                }
                return out;
              },
            };
            const instance = new mod.TapDeskRelayHub(ctx, self.env);
            rec = { instance, ctx, sql, sockets, pendingWork };
            hubs.set(name, rec);
          }
          return {
            fetch: (reqOrUrl: Request | string, init?: RequestInit) => {
              const req =
                typeof reqOrUrl === "string" ? new Request(reqOrUrl, init) : reqOrUrl;
              return rec!.instance.fetch(req);
            },
          };
        },
      },
    };
  }

  getHub(name: string) {
    return this.hubs.get(name);
  }

  /** Simulates Durable Object hibernation wakeup by resetting in-memory state while keeping SQLite storage. */
  resetHubMemory(name: string): void {
    const rec = this.hubs.get(name);
    if (!rec) throw new Error(`hub not found: ${name}`);
    rec.instance = new this.mod.TapDeskRelayHub(rec.ctx, this.env);
  }

  async flush(): Promise<void> {
    for (let round = 0; round < 5; round++) {
      const work: Promise<unknown>[] = [];
      for (const rec of this.hubs.values()) {
        if (rec.pendingWork.length > 0) {
          work.push(...rec.pendingWork.splice(0));
        }
      }
      if (work.length === 0) break;
      await Promise.all(work);
    }
  }

  async wsConnect(pathAndQuery: string, ip = "198.51.100.10"): Promise<MockWebSocket> {
    const req = new Request(`https://relay.example.com${pathAndQuery}`, {
      headers: {
        Upgrade: "websocket",
        "CF-Connecting-IP": ip,
      },
    });
    const resp = (await this.worker.fetch(req, this.env)) as Response & {
      webSocket?: MockWebSocket;
    };
    assert.equal(resp.status, 101, `expected 101 upgrade for ${pathAndQuery}, got ${resp.status}`);
    assert.ok(resp.webSocket, "expected webSocket on 101 response");
    return resp.webSocket;
  }
}

async function withMockWorkersRuntime(fn: () => Promise<void>): Promise<void> {
  const OrigResponse = globalThis.Response;
  const OrigWSPair = (globalThis as Record<string, unknown>).WebSocketPair;

  class MockWorkersResponse extends OrigResponse {
    webSocket?: MockWebSocket;
    constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: MockWebSocket }) {
      if (init?.status === 101) {
        super(null, { status: 200 });
        Object.defineProperty(this, "status", { value: 101 });
        this.webSocket = init.webSocket;
      } else {
        super(body, init);
      }
    }
  }

  (globalThis as Record<string, unknown>).Response = MockWorkersResponse;
  (globalThis as Record<string, unknown>).WebSocketPair = MockWebSocketPair;
  try {
    await fn();
  } finally {
    (globalThis as Record<string, unknown>).Response = OrigResponse;
    if (OrigWSPair === undefined) {
      delete (globalThis as Record<string, unknown>).WebSocketPair;
    } else {
      (globalThis as Record<string, unknown>).WebSocketPair = OrigWSPair;
    }
  }
}

async function openWorkerTunnelAndVerifyBinary(
  cluster: MockRelayCluster,
  hostCtrl: MockWebSocket,
  clientHostId: string,
  authToken: string,
  target: "rfb" | "companion" = "rfb"
): Promise<{ tunClient: MockWebSocket; tunHost: MockWebSocket }> {
  const tunClient = await cluster.wsConnect(
    `/ws/tunnel?role=client&hostId=${encodeURIComponent(clientHostId)}&auth=${encodeURIComponent(authToken)}&target=${target}`
  );
  await cluster.flush();
  assert.equal(tunClient.closed, null, `tunnel client unexpectedly closed: ${JSON.stringify(tunClient.closed)}`);

  const incomingRaw = hostCtrl.received.pop();
  assert.equal(typeof incomingRaw, "string", "expected host.tunnel_incoming text frame");
  const incoming = JSON.parse(incomingRaw as string) as {
    type: string;
    sessionId: string;
    target: string;
  };
  assert.equal(incoming.type, "host.tunnel_incoming");
  assert.equal(incoming.target, target);
  assert.ok(incoming.sessionId);

  const tunHost = await cluster.wsConnect(
    `/ws/tunnel?role=host&session=${encodeURIComponent(incoming.sessionId)}&auth=${encodeURIComponent(authToken)}`
  );
  await cluster.flush();

  const readyClient = JSON.parse(tunClient.received.pop() as string) as {
    type: string;
    sessionId: string;
    target: string;
  };
  const readyHost = JSON.parse(tunHost.received.pop() as string) as {
    type: string;
    sessionId: string;
    target: string;
  };
  assert.equal(readyClient.type, "tunnel.ready");
  assert.equal(readyHost.type, "tunnel.ready");
  assert.equal(readyClient.sessionId, incoming.sessionId);

  // Verify bidirectional binary forwarding (MT3E opaque bytes)
  const c2h = new Uint8Array([0x4d, 0x54, 0x33, 0x45, 0x01, 0x02]).buffer;
  const h2c = new Uint8Array([0x4d, 0x54, 0x33, 0x45, 0x09, 0x08]).buffer;
  tunClient.send(c2h);
  tunHost.send(h2c);
  await cluster.flush();

  assert.deepEqual(new Uint8Array(tunHost.received.pop() as ArrayBuffer), new Uint8Array(c2h));
  assert.deepEqual(new Uint8Array(tunClient.received.pop() as ArrayBuffer), new Uint8Array(h2c));
  return { tunClient, tunHost };
}

test("Cloudflare Worker E2E: case-insensitive hostId tunnel matrix (lower/UPPER/mixed) at SHARD_COUNT=16 and SHARD_COUNT=64", async () => {
  const mod = await loadWorkerModule();
  await withMockWorkersRuntime(async () => {
    const lowerUUID = "550e8400-e29b-41d4-a716-446655440000";
    const upperUUID = lowerUUID.toUpperCase();
    const mixedHost = "550e8400-E29B-41d4-A716-446655440000";
    const mixedClient = "550E8400-e29b-41D4-a716-446655440000";
    const auth = "auth-token-case-matrix-v3";

    const cases: Array<{ name: string; hostId: string; clientId: string; shardCount: string }> = [
      // Exact Windows 1.1.0 (lowercase) -> iOS 2.9.4 (UPPERCASE) bug at 16 and 64 shards
      { name: "lower host + UPPER client (16 shards)", hostId: lowerUUID, clientId: upperUUID, shardCount: "16" },
      { name: "lower host + UPPER client (64 shards)", hostId: lowerUUID, clientId: upperUUID, shardCount: "64" },
      // Reverse: UPPER host + lower client
      { name: "UPPER host + lower client (64 shards)", hostId: upperUUID, clientId: lowerUUID, shardCount: "64" },
      // Mixed-case host + mixed-case client
      { name: "mixed host + mixed client (64 shards)", hostId: mixedHost, clientId: mixedClient, shardCount: "64" },
      // Existing Mac UPPER <-> iOS UPPER unchanged
      { name: "UPPER host + UPPER client (16 shards)", hostId: upperUUID, clientId: upperUUID, shardCount: "16" },
    ];

    for (const tc of cases) {
      const cluster = new MockRelayCluster(mod, { SHARD_COUNT: tc.shardCount });
      const hostCtrl = await cluster.wsConnect(`/ws/host?hostId=${encodeURIComponent(tc.hostId)}`);
      hostCtrl.send(
        JSON.stringify({
          type: "host.register",
          hostId: tc.hostId,
          hostAuthToken: auth,
          companionVersion: "1.1.0",
        })
      );
      await cluster.flush();

      const regResp = JSON.parse(hostCtrl.received.pop() as string) as { type: string; ok: boolean };
      assert.equal(regResp.type, "host.registered", tc.name);
      assert.equal(regResp.ok, true, tc.name);

      const { tunClient, tunHost } = await openWorkerTunnelAndVerifyBinary(
        cluster,
        hostCtrl,
        tc.clientId,
        auth,
        "rfb"
      );
      tunClient.close(1000, "done");
      tunHost.close(1000, "done");
      hostCtrl.close(1000, "done");
      await cluster.flush();
    }
  });
});

test("Cloudflare Worker E2E: legacy intake host_routes, case-insensitive replacement, per-host tunnel limits, and invalid hostId rejection", async () => {
  const mod = await loadWorkerModule();
  await withMockWorkersRuntime(async () => {
    const lowerUUID = "deadbeef-cafe-4b00-9abc-1234567890ef";
    const upperUUID = lowerUUID.toUpperCase();
    const auth = "auth-token-guards-v3";
    const cluster = new MockRelayCluster(mod, { SHARD_COUNT: "64", MAX_TUNNELS_PER_HOST: "2" });

    // 1. Empty / whitespace / invalid / C1-control / Unicode-expanding hostId rejected on both /ws/host register and /ws/tunnel client
    for (const badId of [
      "",
      "   ",
      "bad host",
      "bad\nid",
      "abc\u0085def",
      "abc\u0090def",
      "x".repeat(MAX_HOST_ID_LENGTH + 1),
      "ß".repeat(65),
      "ﬃ".repeat(50),
    ]) {
      const badHost = await cluster.wsConnect("/ws/host");
      badHost.send(JSON.stringify({ type: "host.register", hostId: badId, hostAuthToken: auth }));
      await cluster.flush();
      assert.equal(badHost.closed?.code, CLOSE_BAD_REQUEST);
      assert.equal(badHost.closed?.reason, "invalid_register");

      const badTun = await cluster.wsConnect(
        `/ws/tunnel?role=client&hostId=${encodeURIComponent(badId)}&auth=${encodeURIComponent(auth)}&target=rfb`
      );
      await cluster.flush();
      assert.equal(badTun.closed?.code, CLOSE_BAD_REQUEST);
      assert.equal(badTun.closed?.reason, "invalid_params");
    }

    // 2. Legacy host connects WITHOUT ?hostId= (random intake shard), registers lowercase + pair slot
    const slot = "slot-case-cleanup-test";
    const hostOld = await cluster.wsConnect("/ws/host");
    hostOld.send(
      JSON.stringify({
        type: "host.register",
        hostId: lowerUUID,
        hostAuthToken: auth,
        pairSlotHash: slot,
      })
    );
    await cluster.flush();
    assert.equal(JSON.parse(hostOld.received.pop() as string).type, "host.registered");

    // Client connects with UPPERCASE hostId -> routed to canonical shard -> forwarded via host_routes -> succeeds!
    const t1 = await openWorkerTunnelAndVerifyBinary(cluster, hostOld, upperUUID, auth, "rfb");
    const t2 = await openWorkerTunnelAndVerifyBinary(cluster, hostOld, lowerUUID, auth, "companion");

    // 3. Per-host tunnel limit (MAX_TUNNELS_PER_HOST=2) enforced across mixed case!
    const overLimit = await cluster.wsConnect(
      `/ws/tunnel?role=client&hostId=${encodeURIComponent("DeAdBeEf-CaFe-4B00-9aBc-1234567890Ef")}&auth=${encodeURIComponent(auth)}&target=rfb`
    );
    await cluster.flush();
    assert.equal(overLimit.closed?.code, CLOSE_TOO_MANY_REQUESTS);
    assert.equal(overLimit.closed?.reason, "tunnel_limit");

    t1.tunClient.close(1000, "done");
    t1.tunHost.close(1000, "done");
    t2.tunClient.close(1000, "done");
    t2.tunHost.close(1000, "done");
    await cluster.flush();

    // 4. Re-registering same UUID in UPPERCASE on canonical shard evicts old lowercase host with 4000 replaced
    const hostNew = await cluster.wsConnect(`/ws/host?hostId=${encodeURIComponent(upperUUID)}`);
    hostNew.send(
      JSON.stringify({
        type: "host.register",
        hostId: upperUUID,
        hostAuthToken: auth,
        pairSlotHash: slot,
      })
    );
    await cluster.flush();
    assert.equal(JSON.parse(hostNew.received.pop() as string).type, "host.registered");
    assert.equal(hostOld.closed?.code, CLOSE_REPLACED);

    // Disconnecting new host cleans up pair_slots so /ws/pair returns 4404 slot_not_found
    hostNew.close(1000, "bye");
    await cluster.flush();
    const pairAfterClose = await cluster.wsConnect(`/ws/pair?slot=${encodeURIComponent(slot)}`);
    await cluster.flush();
    assert.equal(pairAfterClose.closed?.code, CLOSE_NOT_FOUND);
    assert.equal(pairAfterClose.closed?.reason, "slot_not_found");
  });
});

test("Cloudflare Worker E2E: lookupLocalHostRoute prefers newer live case-variant row over older expired row", async () => {
  const mod = await loadWorkerModule();
  await withMockWorkersRuntime(async () => {
    const lowerUUID = "11223344-5566-4777-8888-99aabbccddee";
    const mixedUUID = "11223344-5566-4777-8888-99AaBbCcDdEe";
    const upperUUID = lowerUUID.toUpperCase();
    const auth = "auth-token-fallback-order-v3";
    const shardCount = 16;
    const canonicalShard = shardForHostId(upperUUID, shardCount);
    const remoteShard = (canonicalShard + 1) % shardCount;
    const deadShard = (canonicalShard + 2) % shardCount;

    const cluster = new MockRelayCluster(mod, { SHARD_COUNT: String(shardCount) });
    const relayHub = cluster.env.RELAY_HUB as {
      get(name: string): { fetch(req: Request): Promise<Response> };
    };

    // Connect host directly to a non-canonical remote shard and register it.
    const hostUpgradeResp = (await relayHub.get(`shard-${remoteShard}`).fetch(
      new Request("https://relay.example.com/ws/host", {
        headers: {
          Upgrade: "websocket",
          "CF-Connecting-IP": "198.51.100.20",
          "X-TapDesk-Shard": String(remoteShard),
        },
      })
    )) as Response & { webSocket?: MockWebSocket };
    assert.equal(hostUpgradeResp.status, 101);
    const hostCtrl = hostUpgradeResp.webSocket!;
    hostCtrl.send(
      JSON.stringify({
        type: "host.register",
        hostId: lowerUUID,
        hostAuthToken: auth,
      })
    );
    await cluster.flush();
    assert.equal(JSON.parse(hostCtrl.received.pop() as string).type, "host.registered");

    // Simulate cold canonical shard whose SQLite holds two pre-deploy non-canonical rows:
    // an OLDER EXPIRED lowercase row inserted first, and a NEWER LIVE mixed-case row inserted second.
    const canonicalName = `shard-${canonicalShard}`;
    const canonicalHub = cluster.getHub(canonicalName)!;
    const now = Date.now();
    canonicalHub.sql.hostRoutes.clear();
    canonicalHub.sql.hostRoutes.set(lowerUUID, {
      host_id: lowerUUID,
      shard: deadShard,
      conn_id: "conn-expired-old",
      expires_at: now - 60_000,
    });
    canonicalHub.sql.hostRoutes.set(mixedUUID, {
      host_id: mixedUUID,
      shard: remoteShard,
      conn_id: "conn-live-new",
      expires_at: now + 60_000,
    });
    cluster.resetHubMemory(canonicalName);

    // Client tunnel lookup hits canonical shard -> falls back to UPPER(host_id) = ? ORDER BY expires_at DESC
    // -> picks the newer live mixed-case row (remoteShard) instead of the older expired row -> tunnel succeeds!
    const { tunClient, tunHost } = await openWorkerTunnelAndVerifyBinary(
      cluster,
      hostCtrl,
      upperUUID,
      auth,
      "rfb"
    );
    tunClient.close(1000, "done");
    tunHost.close(1000, "done");
    hostCtrl.close(1000, "done");
    await cluster.flush();
  });
});
