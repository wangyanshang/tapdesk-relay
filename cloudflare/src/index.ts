import { DurableObject } from "cloudflare:workers";
import {
  ATTACHMENT_PERSIST_INTERVAL_MS,
  CLOSE_BAD_REQUEST,
  CLOSE_JOIN_TIMEOUT,
  CLOSE_NOT_FOUND,
  CLOSE_REPLACED,
  CLOSE_TOO_MANY_REQUESTS,
  CLOSE_UNAUTHORIZED,
  HOST_ROUTE_REFRESH_INTERVAL_MS,
  HOST_ROUTE_TTL_MS,
  type RelayEnvVars,
  type RelayLimits,
  SERVICE_NAME,
  SlidingWindowByteLimiter,
  TokenBucketRateLimiter,
  VERSION,
  canDeletePairSlot,
  constantTimeTokenEqual,
  encodeShardedSessionId,
  extractClientIP,
  isAuthorizedHealthRequest,
  isWireCloseCode,
  loadLimits,
  normalizeHostId,
  pairDirBucketForSlot,
  pairDirDOName,
  parseSessionShard,
  shardDOName,
  shardForHostId,
  shouldPersistActivity,
  shouldRefreshHostRoute,
  sweepExpiredMap,
} from "./core";

export interface Env extends RelayEnvVars {
  RELAY_HUB: DurableObjectNamespace<TapDeskRelayHub>;
}

type SocketRole = "host" | "pair_client" | "pair_host" | "tun_client" | "tun_host";

interface SocketAttachment {
  role: SocketRole;
  shardIndex?: number;
  connId?: string;
  registered?: boolean;
  hostId?: string;
  hostAuthToken?: string;
  pairSlotHash?: string;
  prevPairSlotHash?: string;
  ipv6Candidates?: string[];
  companionVersion?: string;
  sessionId?: string;
  target?: string;
  peerReady?: boolean;
  lastRouteRefreshAt?: number;
  createdAt: number;
  lastActivity: number;
}

interface SocketRuntime {
  attachment: SocketAttachment;
  lastActivity: number;
  lastPersistedActivity: number;
  lastRouteRefreshAt: number;
  byteLimiter?: SlidingWindowByteLimiter;
  bytesForwarded: number;
}

interface HostInboundMessage {
  type?: string;
  hostId?: string;
  hostAuthToken?: string;
  pairSlotHash?: string;
  prevPairSlotHash?: string;
  ipv6Candidates?: string[];
  companionVersion?: string;
  ts?: number;
}

interface PairSlotEntry {
  hostId: string;
  connId: string;
  shard: number;
  expiresAt: number;
}

interface HostRouteEntry {
  shard: number;
  connId: string;
  expiresAt: number;
}

interface ShardStats {
  registeredHosts: number;
  activeTunnels: number;
  uptimeSec: number;
}

function safeClose(ws: WebSocket, code?: number, reason?: string): void {
  try {
    if (code !== undefined && isWireCloseCode(code)) {
      ws.close(code, (reason ?? "").slice(0, 120));
    } else {
      ws.close(1000, "");
    }
  } catch {
    // Ignore already-closed sockets
  }
}

function rejectWithWSClose(code: number, reason: string): Response {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  safeClose(server, code, reason);
  return new Response(null, { status: 101, webSocket: client });
}

function rateLimitedResponse(): Response {
  return new Response(JSON.stringify({ ok: false, error: "rate_limited" }), {
    status: 429,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Retry-After": "60",
    },
  });
}

function cloneRequestWithHeaders(request: Request, extra: Record<string, string>): Request {
  const headers = new Headers(request.headers);
  for (const [k, v] of Object.entries(extra)) {
    headers.set(k, v);
  }
  return new Request(request.url, {
    method: request.method,
    headers,
  });
}

// Worker-isolate in-memory edge rate limiters (reject floods BEFORE waking any DO or touching SQLite).
interface EdgeLimiters {
  pairRate: number;
  hostRate: number;
  tunnelRate: number;
  pair: TokenBucketRateLimiter;
  host: TokenBucketRateLimiter;
  tunnel: TokenBucketRateLimiter;
}

let edgeLimiters: EdgeLimiters | null = null;

function getEdgeLimiters(limits: RelayLimits): EdgeLimiters {
  if (
    !edgeLimiters ||
    edgeLimiters.pairRate !== limits.pairRateLimitPerMin ||
    edgeLimiters.hostRate !== limits.hostRateLimitPerMin ||
    edgeLimiters.tunnelRate !== limits.tunnelRateLimitPerMin
  ) {
    edgeLimiters = {
      pairRate: limits.pairRateLimitPerMin,
      hostRate: limits.hostRateLimitPerMin,
      tunnelRate: limits.tunnelRateLimitPerMin,
      pair: new TokenBucketRateLimiter(limits.pairRateLimitPerMin),
      host: new TokenBucketRateLimiter(limits.hostRateLimitPerMin),
      tunnel: new TokenBucketRateLimiter(limits.tunnelRateLimitPerMin),
    };
  }
  return edgeLimiters;
}

/**
 * TapDeskRelayHub serves two logical roles using the SAME Durable Object class
 * (zero destructive DO migration from v3.0.0 `v1` SQLite class):
 *
 * 1. `shard-0` .. `shard-(SHARD_COUNT-1)`: Host control WebSockets, pairing bridges,
 *    and MT3E binary tunnel bridges partitioned deterministically by `fnv1a32(hostId) % SHARD_COUNT`.
 *    Legacy clients connecting to `/ws/host` without `?hostId=` are accepted on an intake shard
 *    and register a lightweight canonical-shard route pointer so `/ws/tunnel?hostId=...` forwards
 *    transparently with zero client changes.
 *
 * 2. `pair-dir-0` .. `pair-dir-(SHARD_COUNT-1)`: Lightweight pairing-code directory shards
 *    storing only short-lived `{slot -> hostId, shard, expiresAt}` entries so 6-digit pairing
 *    works cleanly across shards with zero loss.
 */
export class TapDeskRelayHub extends DurableObject<Env> {
  private readonly startTimeMs: number;
  private readonly limits: RelayLimits;
  private shardIndex = 0;

  // In-memory runtime state per socket (avoids per-frame ws.serializeAttachment storms)
  private readonly runtimes = new WeakMap<WebSocket, SocketRuntime>();
  // Per-host control message serialization chain (prevents update_code vs ping ordering races)
  private readonly hostMsgChains = new WeakMap<WebSocket, Promise<void>>();

  // In-memory defense-in-depth per-IP limiters (ZERO SQLite writes on floods)
  private readonly pairLimiter: TokenBucketRateLimiter;
  private readonly hostLimiter: TokenBucketRateLimiter;
  private readonly tunnelLimiter: TokenBucketRateLimiter;

  // Lightweight in-memory caches backed by SQLite only for registered host/slot directory entries
  private sqlInitialized = false;
  private readonly pairSlotsMem = new Map<string, PairSlotEntry>();
  private readonly hostRoutesMem = new Map<string, HostRouteEntry>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.startTimeMs = Date.now();
    this.limits = loadLimits(env);
    this.pairLimiter = new TokenBucketRateLimiter(this.limits.pairRateLimitPerMin);
    this.hostLimiter = new TokenBucketRateLimiter(this.limits.hostRateLimitPerMin);
    this.tunnelLimiter = new TokenBucketRateLimiter(this.limits.tunnelRateLimitPerMin);
  }

  private ensureDirectorySQL(): void {
    if (this.sqlInitialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS pair_slots (
        slot TEXT PRIMARY KEY,
        host_id TEXT NOT NULL,
        conn_id TEXT NOT NULL DEFAULT '',
        shard INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS host_routes (
        host_id TEXT PRIMARY KEY,
        shard INTEGER NOT NULL,
        conn_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
    `);
    // Safe idempotent upgrade for any existing pair_slots table created before conn_id column existed.
    try {
      this.ctx.storage.sql.exec(
        "ALTER TABLE pair_slots ADD COLUMN conn_id TEXT NOT NULL DEFAULT ''"
      );
    } catch {
      // Column already exists
    }
    this.sqlInitialized = true;
  }

  private sweepExpiredDirectories(nowMs: number): void {
    sweepExpiredMap(this.pairSlotsMem, nowMs);
    sweepExpiredMap(this.hostRoutesMem, nowMs);
    if (this.sqlInitialized) {
      this.ctx.storage.sql.exec("DELETE FROM pair_slots WHERE expires_at <= ?", nowMs);
      this.ctx.storage.sql.exec("DELETE FROM host_routes WHERE expires_at <= ?", nowMs);
    }
  }

  private getRuntime(ws: WebSocket): SocketRuntime | null {
    const cached = this.runtimes.get(ws);
    if (cached) return cached;
    try {
      const att = ws.deserializeAttachment() as SocketAttachment | null;
      if (!att || typeof att !== "object") return null;
      if (att.hostId) {
        const canonical = normalizeHostId(att.hostId);
        if (canonical) att.hostId = canonical;
      }
      const rt: SocketRuntime = {
        attachment: att,
        lastActivity: att.lastActivity,
        lastPersistedActivity: att.lastActivity,
        lastRouteRefreshAt: att.lastRouteRefreshAt ?? 0,
        bytesForwarded: 0,
      };
      if (att.role === "tun_client" || att.role === "tun_host" || att.role === "pair_client" || att.role === "pair_host") {
        rt.byteLimiter = new SlidingWindowByteLimiter(this.limits.maxTunnelBytesPerSec);
      }
      this.runtimes.set(ws, rt);
      return rt;
    } catch {
      return null;
    }
  }

  private persistAttachment(ws: WebSocket, att: SocketAttachment, nowMs = Date.now()): void {
    att.lastActivity = nowMs;
    try {
      ws.serializeAttachment(att);
    } catch {
      // Ignore if socket closed concurrently
    }
    const existing = this.runtimes.get(ws);
    if (existing) {
      existing.attachment = att;
      existing.lastActivity = nowMs;
      existing.lastPersistedActivity = nowMs;
      if (att.lastRouteRefreshAt !== undefined) {
        existing.lastRouteRefreshAt = att.lastRouteRefreshAt;
      }
    } else {
      const rt: SocketRuntime = {
        attachment: att,
        lastActivity: nowMs,
        lastPersistedActivity: nowMs,
        lastRouteRefreshAt: att.lastRouteRefreshAt ?? 0,
        bytesForwarded: 0,
      };
      if (att.role === "tun_client" || att.role === "tun_host" || att.role === "pair_client" || att.role === "pair_host") {
        rt.byteLimiter = new SlidingWindowByteLimiter(this.limits.maxTunnelBytesPerSec);
      }
      this.runtimes.set(ws, rt);
    }
  }

  private touchRuntimeActivity(ws: WebSocket, rt: SocketRuntime, nowMs: number): void {
    rt.lastActivity = nowMs;
    rt.attachment.lastActivity = nowMs;
    // Persist sparingly (at most once per 30s) so 60fps binary video incurs ZERO per-frame serializeAttachment storm.
    if (shouldPersistActivity(rt.lastPersistedActivity, nowMs, ATTACHMENT_PERSIST_INTERVAL_MS)) {
      this.persistAttachment(ws, rt.attachment, nowMs);
    }
  }

  private findHostById(hostId: string): { ws: WebSocket; rt: SocketRuntime } | null {
    const canonical = normalizeHostId(hostId);
    if (!canonical) return null;
    for (const ws of this.ctx.getWebSockets("host")) {
      const rt = this.getRuntime(ws);
      if (
        rt &&
        rt.attachment.registered &&
        normalizeHostId(rt.attachment.hostId) === canonical
      ) {
        return { ws, rt };
      }
    }
    return null;
  }

  private findHostBySlot(slot: string): { ws: WebSocket; rt: SocketRuntime } | null {
    if (!slot) return null;
    let graceMatch: { ws: WebSocket; rt: SocketRuntime } | null = null;
    for (const ws of this.ctx.getWebSockets("host")) {
      const rt = this.getRuntime(ws);
      if (!rt || !rt.attachment.registered) continue;
      if (rt.attachment.pairSlotHash && rt.attachment.pairSlotHash === slot) {
        return { ws, rt };
      }
      if (!graceMatch && rt.attachment.prevPairSlotHash && rt.attachment.prevPairSlotHash === slot) {
        graceMatch = { ws, rt };
      }
    }
    return graceMatch;
  }

  private countRegisteredHosts(): number {
    let n = 0;
    for (const ws of this.ctx.getWebSockets("host")) {
      const rt = this.getRuntime(ws);
      if (rt?.attachment.registered) n++;
    }
    return n;
  }

  private countTunnels(hostId?: string): { total: number; forHost: number; active: number } {
    const canonical = hostId !== undefined ? normalizeHostId(hostId) : "";
    let total = 0;
    let forHost = 0;
    let active = 0;
    for (const ws of this.ctx.getWebSockets("tun_client")) {
      const rt = this.getRuntime(ws);
      if (!rt || rt.attachment.role !== "tun_client") continue;
      total++;
      if (canonical && normalizeHostId(rt.attachment.hostId) === canonical) forHost++;
      if (rt.attachment.peerReady) active++;
    }
    return { total, forHost, active };
  }

  private async scheduleWatchdog(delayMs: number): Promise<void> {
    const target = Date.now() + Math.max(1000, delayMs);
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null || existing > target) {
      await this.ctx.storage.setAlarm(target);
    }
  }

  async alarm(): Promise<void> {
    const now = Date.now();
    this.ensureDirectorySQL();
    this.sweepExpiredDirectories(now);
    let nextCheckMs: number | null = null;
    const consider = (ms: number) => {
      if (ms <= 0) return;
      if (nextCheckMs === null || ms < nextCheckMs) nextCheckMs = ms;
    };

    for (const ws of this.ctx.getWebSockets()) {
      const rt = this.getRuntime(ws);
      if (!rt) continue;
      const att = rt.attachment;
      const lastAct = Math.max(att.lastActivity, rt.lastActivity);

      // Flush deferred in-memory lastActivity during periodic alarm so hibernation stays accurate.
      if (lastAct > rt.lastPersistedActivity) {
        this.persistAttachment(ws, att, lastAct);
      }

      if (att.role === "host") {
        if (!att.registered) {
          const age = now - att.createdAt;
          if (age >= 15_000) {
            safeClose(ws, CLOSE_BAD_REQUEST, "invalid_register");
          } else {
            consider(15_000 - age);
          }
        } else {
          const idle = now - lastAct;
          const ttlMs = this.limits.hostHeartbeatTTLSec * 1000;
          if (idle >= ttlMs) {
            this.cleanupHostExternalIndexes(att);
            safeClose(ws, 1001, "heartbeat_timeout");
          } else {
            consider(ttlMs - idle);
          }
        }
      } else if (att.role === "pair_client") {
        if (!att.peerReady) {
          const age = now - att.createdAt;
          if (age >= this.limits.pairJoinTimeoutMs) {
            safeClose(ws, CLOSE_JOIN_TIMEOUT, "host_join_timeout");
          } else {
            consider(this.limits.pairJoinTimeoutMs - age);
          }
        } else {
          const idle = now - lastAct;
          if (idle >= this.limits.pairIdleTimeoutMs) {
            this.closePeerGroup(`pair:${att.sessionId}`, 1001, "idle_timeout");
          } else {
            consider(this.limits.pairIdleTimeoutMs - idle);
          }
        }
      } else if (att.role === "tun_client") {
        if (!att.peerReady) {
          const age = now - att.createdAt;
          if (age >= this.limits.tunnelJoinTimeoutMs) {
            safeClose(ws, CLOSE_JOIN_TIMEOUT, "host_join_timeout");
          } else {
            consider(this.limits.tunnelJoinTimeoutMs - age);
          }
        } else {
          const idle = now - lastAct;
          if (idle >= this.limits.tunnelIdleTimeoutMs) {
            this.closePeerGroup(`tun:${att.sessionId}`, 1001, "idle_timeout");
          } else {
            consider(this.limits.tunnelIdleTimeoutMs - idle);
          }
        }
      }
    }

    if (nextCheckMs !== null) {
      await this.ctx.storage.setAlarm(Date.now() + Math.max(1000, nextCheckMs));
    }
  }

  private closePeerGroup(tag: string, code: number, reason: string): void {
    for (const s of this.ctx.getWebSockets(tag)) {
      safeClose(s, code, reason);
    }
  }

  // --- Pairing Directory & Canonical Host Route RPC helpers ---

  private getPairDirStub(slot: string): DurableObjectStub<TapDeskRelayHub> {
    const bucket = pairDirBucketForSlot(slot, this.limits.shardCount);
    return this.env.RELAY_HUB.get(this.env.RELAY_HUB.idFromName(pairDirDOName(bucket)));
  }

  private getShardStub(shardIndex: number): DurableObjectStub<TapDeskRelayHub> {
    return this.env.RELAY_HUB.get(this.env.RELAY_HUB.idFromName(shardDOName(shardIndex)));
  }

  private async upsertPairSlotRemote(
    slot: string,
    hostId: string,
    connId: string,
    shard: number
  ): Promise<void> {
    const canonicalHostId = normalizeHostId(hostId);
    if (!slot || !canonicalHostId || this.limits.shardCount <= 1) return;
    const ttlMs = Math.max(this.limits.hostHeartbeatTTLSec * 1000 + 30_000, 120_000);
    const stub = this.getPairDirStub(slot);
    await stub.fetch("https://internal/_internal/slot", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        slot,
        hostId: canonicalHostId,
        connId,
        shard,
        expiresAt: Date.now() + ttlMs,
      }),
    });
  }

  private async deletePairSlotRemote(
    slot: string,
    hostId: string,
    connId: string
  ): Promise<void> {
    const canonicalHostId = normalizeHostId(hostId);
    if (!slot || !canonicalHostId || this.limits.shardCount <= 1) return;
    const stub = this.getPairDirStub(slot);
    await stub.fetch("https://internal/_internal/slot", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ slot, hostId: canonicalHostId, connId }),
    });
  }

  private async syncHostSlotsRemote(
    hostId: string,
    connId: string,
    shard: number,
    oldCurrent: string,
    oldPrev: string,
    newCurrent: string,
    newPrev: string
  ): Promise<void> {
    const canonicalHostId = normalizeHostId(hostId);
    if (!canonicalHostId || this.limits.shardCount <= 1) return;
    const keep = new Set<string>();
    if (newCurrent) keep.add(newCurrent);
    if (newPrev) keep.add(newPrev);

    const tasks: Promise<void>[] = [];
    for (const oldSlot of [oldCurrent, oldPrev]) {
      if (oldSlot && !keep.has(oldSlot)) {
        tasks.push(
          this.deletePairSlotRemote(oldSlot, canonicalHostId, connId).catch(() => undefined)
        );
      }
    }
    for (const slot of keep) {
      tasks.push(
        this.upsertPairSlotRemote(slot, canonicalHostId, connId, shard).catch(() => undefined)
      );
    }
    if (tasks.length > 0) {
      await Promise.all(tasks);
    }
  }

  private async registerCanonicalHostRoute(
    hostId: string,
    actualShard: number,
    connId: string
  ): Promise<void> {
    const canonicalHostId = normalizeHostId(hostId);
    if (!canonicalHostId || this.limits.shardCount <= 1) return;
    const canonicalShard = shardForHostId(canonicalHostId, this.limits.shardCount);
    const ttlMs = Math.max(this.limits.hostHeartbeatTTLSec * 2000, HOST_ROUTE_TTL_MS);
    if (canonicalShard === actualShard) {
      // Check if an older connection for this hostId lived on another shard and evict it.
      const prev = this.lookupLocalHostRoute(canonicalHostId);
      if (prev && prev.shard !== actualShard) {
        this.deleteLocalHostRoute(canonicalHostId, prev.connId);
        await this.evictRemoteHost(prev.shard, canonicalHostId, connId).catch(() => undefined);
      }
      return;
    }
    const canonicalStub = this.getShardStub(canonicalShard);
    await canonicalStub.fetch("https://internal/_internal/host-route", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hostId: canonicalHostId,
        shard: actualShard,
        connId,
        expiresAt: Date.now() + ttlMs,
      }),
    });
  }

  private async deleteCanonicalHostRoute(
    hostId: string,
    actualShard: number,
    connId: string
  ): Promise<void> {
    const canonicalHostId = normalizeHostId(hostId);
    if (!canonicalHostId || this.limits.shardCount <= 1) return;
    const canonicalShard = shardForHostId(canonicalHostId, this.limits.shardCount);
    if (canonicalShard === actualShard) return;
    const canonicalStub = this.getShardStub(canonicalShard);
    await canonicalStub.fetch("https://internal/_internal/host-route", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hostId: canonicalHostId, connId }),
    });
  }

  private async evictRemoteHost(
    targetShard: number,
    hostId: string,
    exceptConnId: string
  ): Promise<void> {
    const canonicalHostId = normalizeHostId(hostId);
    if (!canonicalHostId) return;
    const stub = this.getShardStub(targetShard);
    await stub.fetch("https://internal/_internal/evict-host", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hostId: canonicalHostId, exceptConnId }),
    });
  }

  private lookupLocalHostRoute(hostId: string): HostRouteEntry | null {
    const canonical = normalizeHostId(hostId);
    if (!canonical) return null;
    const now = Date.now();
    const mem = this.hostRoutesMem.get(canonical);
    if (mem) {
      if (mem.expiresAt > now) return mem;
      this.hostRoutesMem.delete(canonical);
    }
    this.ensureDirectorySQL();
    let rows = this.ctx.storage.sql
      .exec<{ host_id: string; shard: number; conn_id: string; expires_at: number }>(
        "SELECT host_id, shard, conn_id, expires_at FROM host_routes WHERE host_id = ?",
        canonical
      )
      .toArray();
    if (rows.length === 0) {
      // Seamless fallback for any pre-normalization lowercase rows persisted before deploy.
      rows = this.ctx.storage.sql
        .exec<{ host_id: string; shard: number; conn_id: string; expires_at: number }>(
          "SELECT host_id, shard, conn_id, expires_at FROM host_routes WHERE UPPER(host_id) = ? ORDER BY expires_at DESC",
          canonical
        )
        .toArray();
    }
    if (rows.length === 0) return null;
    const row = rows[0];
    if (row.expires_at <= now) {
      this.ctx.storage.sql.exec("DELETE FROM host_routes WHERE host_id = ?", row.host_id);
      return null;
    }
    const entry: HostRouteEntry = {
      shard: row.shard,
      connId: row.conn_id,
      expiresAt: row.expires_at,
    };
    this.hostRoutesMem.set(canonical, entry);
    return entry;
  }

  private saveLocalHostRoute(hostId: string, entry: HostRouteEntry): void {
    const canonical = normalizeHostId(hostId);
    if (!canonical) return;
    const now = Date.now();
    this.ensureDirectorySQL();
    sweepExpiredMap(this.hostRoutesMem, now);
    this.ctx.storage.sql.exec("DELETE FROM host_routes WHERE expires_at <= ?", now);
    this.ctx.storage.sql.exec(
      "DELETE FROM host_routes WHERE UPPER(host_id) = ? AND host_id != ?",
      canonical,
      canonical
    );
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO host_routes (host_id, shard, conn_id, expires_at) VALUES (?, ?, ?, ?)",
      canonical,
      entry.shard,
      entry.connId,
      entry.expiresAt
    );
    this.hostRoutesMem.set(canonical, entry);
  }

  private deleteLocalHostRoute(hostId: string, connId: string): void {
    const canonical = normalizeHostId(hostId);
    if (!canonical) return;
    const mem = this.hostRoutesMem.get(canonical);
    if (mem && (!connId || mem.connId === connId)) {
      this.hostRoutesMem.delete(canonical);
    }
    this.ensureDirectorySQL();
    if (connId) {
      this.ctx.storage.sql.exec(
        "DELETE FROM host_routes WHERE UPPER(host_id) = ? AND conn_id = ?",
        canonical,
        connId
      );
    } else {
      this.ctx.storage.sql.exec("DELETE FROM host_routes WHERE UPPER(host_id) = ?", canonical);
    }
  }

  private cleanupHostExternalIndexes(att: SocketAttachment): void {
    const hostId = normalizeHostId(att.hostId);
    if (!hostId || this.limits.shardCount <= 1) return;
    const shard = att.shardIndex ?? this.shardIndex;
    const connId = att.connId ?? "";
    const slots = [att.pairSlotHash ?? "", att.prevPairSlotHash ?? ""].filter(Boolean);
    const work = Promise.all([
      ...slots.map((slot) => this.deletePairSlotRemote(slot, hostId, connId).catch(() => undefined)),
      this.deleteCanonicalHostRoute(hostId, shard, connId).catch(() => undefined),
    ]);
    this.ctx.waitUntil(work);
  }

  // --- Internal RPC Handlers ---

  private async handleInternalSlot(request: Request, url: URL): Promise<Response> {
    this.ensureDirectorySQL();
    const now = Date.now();

    if (request.method === "GET") {
      const slot = url.searchParams.get("slot") ?? "";
      if (!slot) {
        return Response.json({ found: false });
      }
      const mem = this.pairSlotsMem.get(slot);
      if (mem) {
        if (mem.expiresAt > now) {
          return Response.json({ found: true, hostId: mem.hostId, shard: mem.shard });
        }
        this.pairSlotsMem.delete(slot);
      }
      const rows = this.ctx.storage.sql
        .exec<{ host_id: string; conn_id: string; shard: number; expires_at: number }>(
          "SELECT host_id, conn_id, shard, expires_at FROM pair_slots WHERE slot = ?",
          slot
        )
        .toArray();
      if (rows.length === 0) {
        return Response.json({ found: false });
      }
      const row = rows[0];
      if (row.expires_at <= now) {
        this.ctx.storage.sql.exec("DELETE FROM pair_slots WHERE slot = ?", slot);
        return Response.json({ found: false });
      }
      const entry: PairSlotEntry = {
        hostId: normalizeHostId(row.host_id) || row.host_id,
        connId: row.conn_id ?? "",
        shard: row.shard,
        expiresAt: row.expires_at,
      };
      this.pairSlotsMem.set(slot, entry);
      return Response.json({ found: true, hostId: entry.hostId, shard: entry.shard });
    }

    if (request.method === "POST") {
      const body = (await request.json()) as {
        slot?: string;
        hostId?: string;
        connId?: string;
        shard?: number;
        expiresAt?: number;
      };
      const hostId = normalizeHostId(body.hostId);
      if (!body.slot || !hostId || typeof body.shard !== "number") {
        return new Response("bad request", { status: 400 });
      }
      const connId = body.connId ?? "";
      const expiresAt = body.expiresAt ?? now + 120_000;
      sweepExpiredMap(this.pairSlotsMem, now);
      this.ctx.storage.sql.exec("DELETE FROM pair_slots WHERE expires_at <= ?", now);
      this.ctx.storage.sql.exec(
        "INSERT OR REPLACE INTO pair_slots (slot, host_id, conn_id, shard, expires_at) VALUES (?, ?, ?, ?, ?)",
        body.slot,
        hostId,
        connId,
        body.shard,
        expiresAt
      );
      this.pairSlotsMem.set(body.slot, {
        hostId,
        connId,
        shard: body.shard,
        expiresAt,
      });
      await this.scheduleWatchdog(Math.max(60_000, expiresAt - now + 5_000));
      return Response.json({ ok: true });
    }

    if (request.method === "DELETE") {
      const body = (await request.json()) as {
        slot?: string;
        hostId?: string;
        connId?: string;
      };
      const hostId = normalizeHostId(body.hostId);
      if (body.slot && hostId) {
        const reqConnId = body.connId ?? "";
        const mem = this.pairSlotsMem.get(body.slot);
        if (mem && canDeletePairSlot(mem, hostId, reqConnId)) {
          this.pairSlotsMem.delete(body.slot);
        }
        if (reqConnId) {
          this.ctx.storage.sql.exec(
            "DELETE FROM pair_slots WHERE slot = ? AND UPPER(host_id) = ? AND (conn_id = ? OR conn_id = '')",
            body.slot,
            hostId,
            reqConnId
          );
        } else {
          this.ctx.storage.sql.exec(
            "DELETE FROM pair_slots WHERE slot = ? AND UPPER(host_id) = ?",
            body.slot,
            hostId
          );
        }
      }
      return Response.json({ ok: true });
    }

    return new Response("method not allowed", { status: 405 });
  }

  private async handleInternalHostRoute(request: Request): Promise<Response> {
    if (request.method === "POST") {
      const body = (await request.json()) as {
        hostId?: string;
        shard?: number;
        connId?: string;
        expiresAt?: number;
      };
      const hostId = normalizeHostId(body.hostId);
      if (!hostId || typeof body.shard !== "number" || !body.connId) {
        return new Response("bad request", { status: 400 });
      }

      // Evict any local connection on this canonical shard for the same hostId
      const localExisting = this.findHostById(hostId);
      if (localExisting && localExisting.rt.attachment.connId !== body.connId) {
        localExisting.rt.attachment.registered = false;
        this.persistAttachment(localExisting.ws, localExisting.rt.attachment);
        safeClose(localExisting.ws, CLOSE_REPLACED, "replaced");
      }

      // Evict any prior remote shard holding this hostId
      const prev = this.lookupLocalHostRoute(hostId);
      if (prev && prev.shard !== body.shard) {
        await this.evictRemoteHost(prev.shard, hostId, body.connId).catch(() => undefined);
      }

      this.saveLocalHostRoute(hostId, {
        shard: body.shard,
        connId: body.connId,
        expiresAt: body.expiresAt ?? Date.now() + HOST_ROUTE_TTL_MS,
      });
      await this.scheduleWatchdog(
        Math.max(60_000, (body.expiresAt ?? Date.now() + HOST_ROUTE_TTL_MS) - Date.now() + 5_000)
      );
      return Response.json({ ok: true });
    }

    if (request.method === "DELETE") {
      const body = (await request.json()) as { hostId?: string; connId?: string };
      const hostId = normalizeHostId(body.hostId);
      if (hostId) {
        this.deleteLocalHostRoute(hostId, body.connId ?? "");
      }
      return Response.json({ ok: true });
    }

    return new Response("method not allowed", { status: 405 });
  }

  private async handleInternalEvictHost(request: Request): Promise<Response> {
    if (request.method !== "POST") {
      return new Response("method not allowed", { status: 405 });
    }
    const body = (await request.json()) as { hostId?: string; exceptConnId?: string };
    const hostId = normalizeHostId(body.hostId);
    if (hostId) {
      const existing = this.findHostById(hostId);
      if (existing && existing.rt.attachment.connId !== body.exceptConnId) {
        existing.rt.attachment.registered = false;
        this.persistAttachment(existing.ws, existing.rt.attachment);
        safeClose(existing.ws, CLOSE_REPLACED, "replaced");
      }
    }
    return Response.json({ ok: true });
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    const shardHdr = request.headers.get("X-TapDesk-Shard");
    if (shardHdr !== null) {
      const parsed = Number.parseInt(shardHdr, 10);
      if (Number.isFinite(parsed) && parsed >= 0 && parsed < this.limits.shardCount) {
        this.shardIndex = parsed;
      }
    }

    // Internal DO-to-DO control endpoints
    if (path === "/_internal/slot") {
      return this.handleInternalSlot(request, url);
    }
    if (path === "/_internal/host-route") {
      return this.handleInternalHostRoute(request);
    }
    if (path === "/_internal/evict-host") {
      return this.handleInternalEvictHost(request);
    }
    if (path === "/_internal/stats") {
      const tunnels = this.countTunnels();
      const stats: ShardStats = {
        registeredHosts: this.countRegisteredHosts(),
        activeTunnels: tunnels.active,
        uptimeSec: Math.floor((Date.now() - this.startTimeMs) / 1000),
      };
      return Response.json(stats);
    }

    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }

    switch (path) {
      case "/ws/host":
        return this.handleWSHost(request);
      case "/ws/pair":
        return this.handleWSPairClient(request, url);
      case "/ws/pair-host":
        return this.handleWSPairHost(url);
      case "/ws/tunnel":
        return this.handleWSTunnel(request, url);
      default:
        return new Response("Not Found", { status: 404 });
    }
  }

  private async handleWSHost(request: Request): Promise<Response> {
    const ip = extractClientIP(request);
    if (!this.hostLimiter.allow(ip)) {
      return rateLimitedResponse();
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["host"]);
    this.persistAttachment(
      server,
      {
        role: "host",
        shardIndex: this.shardIndex,
        connId: crypto.randomUUID(),
        registered: false,
        createdAt: now,
        lastActivity: now,
      },
      now
    );
    await this.scheduleWatchdog(15_000);
    return new Response(null, { status: 101, webSocket: client });
  }

  private async handleWSPairClient(request: Request, url: URL): Promise<Response> {
    const ip = extractClientIP(request);
    if (!this.pairLimiter.allow(ip)) {
      return rateLimitedResponse();
    }

    const slot = url.searchParams.get("slot") ?? "";
    if (!slot) {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "slot_not_found");
    }

    const host = this.findHostBySlot(slot);
    if (!host) {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "slot_not_found");
    }

    const sessionId = encodeShardedSessionId(this.shardIndex, crypto.randomUUID());
    try {
      host.ws.send(JSON.stringify({ type: "host.pair_incoming", sessionId }));
    } catch {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "slot_not_found");
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["pair_client", `pair:${sessionId}`]);
    this.persistAttachment(
      server,
      {
        role: "pair_client",
        shardIndex: this.shardIndex,
        sessionId,
        hostId: normalizeHostId(host.rt.attachment.hostId) || undefined,
        peerReady: false,
        createdAt: now,
        lastActivity: now,
      },
      now
    );
    await this.scheduleWatchdog(this.limits.pairJoinTimeoutMs);
    return new Response(null, { status: 101, webSocket: client });
  }

  private async handleWSPairHost(url: URL): Promise<Response> {
    const sessionId = url.searchParams.get("session") ?? "";
    if (!sessionId) {
      return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_params");
    }

    const pending = this.ctx
      .getWebSockets(`pair:${sessionId}`)
      .map((ws) => ({ ws, rt: this.getRuntime(ws) }))
      .find((x) => x.rt?.attachment.role === "pair_client" && !x.rt.attachment.peerReady);

    if (!pending || !pending.rt) {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "session_not_found");
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["pair_host", `pair:${sessionId}`]);
    this.persistAttachment(
      server,
      {
        role: "pair_host",
        shardIndex: this.shardIndex,
        sessionId,
        hostId: normalizeHostId(pending.rt.attachment.hostId) || undefined,
        peerReady: true,
        createdAt: now,
        lastActivity: now,
      },
      now
    );

    pending.rt.attachment.peerReady = true;
    this.persistAttachment(pending.ws, pending.rt.attachment, now);

    const readyJSON = JSON.stringify({ type: "pair.ready", sessionId });
    try {
      server.send(readyJSON);
      pending.ws.send(readyJSON);
    } catch {
      safeClose(server, 1001, "write_failed");
      safeClose(pending.ws, 1001, "write_failed");
    }

    await this.scheduleWatchdog(this.limits.pairIdleTimeoutMs);
    return new Response(null, { status: 101, webSocket: client });
  }

  private async handleWSTunnel(request: Request, url: URL): Promise<Response> {
    const ip = extractClientIP(request);
    if (!this.tunnelLimiter.allow(ip)) {
      return rateLimitedResponse();
    }

    const role = url.searchParams.get("role") ?? "";
    if (role === "client") {
      return this.handleWSTunnelClient(request, url);
    }
    if (role === "host") {
      return this.handleWSTunnelHost(url);
    }
    return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_role");
  }

  private async handleWSTunnelClient(request: Request, url: URL): Promise<Response> {
    const hostId = normalizeHostId(url.searchParams.get("hostId"));
    const auth = url.searchParams.get("auth") ?? "";
    const target = url.searchParams.get("target") ?? "";
    if (!hostId || !auth || (target !== "rfb" && target !== "companion")) {
      return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_params");
    }

    const host = this.findHostById(hostId);
    if (!host || !host.rt.attachment.hostAuthToken) {
      // If a legacy host connected to a non-canonical intake shard, forward transparently once.
      if (this.limits.shardCount > 1 && request.headers.get("X-TapDesk-Forwarded") !== "1") {
        const route = this.lookupLocalHostRoute(hostId);
        if (route && route.shard !== this.shardIndex) {
          const forwarded = cloneRequestWithHeaders(request, {
            "X-TapDesk-Shard": String(route.shard),
            "X-TapDesk-Forwarded": "1",
          });
          return this.getShardStub(route.shard).fetch(forwarded);
        }
      }
      return rejectWithWSClose(CLOSE_NOT_FOUND, "host_offline");
    }

    const authOK = await constantTimeTokenEqual(auth, host.rt.attachment.hostAuthToken);
    if (!authOK) {
      return rejectWithWSClose(CLOSE_UNAUTHORIZED, "unauthorized");
    }

    const counts = this.countTunnels(hostId);
    if (counts.total >= this.limits.maxActiveTunnels || counts.forHost >= this.limits.maxTunnelsPerHost) {
      return rejectWithWSClose(CLOSE_TOO_MANY_REQUESTS, "tunnel_limit");
    }

    const sessionId = encodeShardedSessionId(this.shardIndex, crypto.randomUUID());
    try {
      host.ws.send(JSON.stringify({ type: "host.tunnel_incoming", sessionId, target }));
    } catch {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "host_offline");
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["tun_client", `tun:${sessionId}`]);
    this.persistAttachment(
      server,
      {
        role: "tun_client",
        shardIndex: this.shardIndex,
        sessionId,
        hostId,
        hostAuthToken: host.rt.attachment.hostAuthToken,
        target,
        peerReady: false,
        createdAt: now,
        lastActivity: now,
      },
      now
    );
    await this.scheduleWatchdog(this.limits.tunnelJoinTimeoutMs);
    return new Response(null, { status: 101, webSocket: client });
  }

  private async handleWSTunnelHost(url: URL): Promise<Response> {
    const sessionId = url.searchParams.get("session") ?? "";
    const auth = url.searchParams.get("auth") ?? "";
    if (!sessionId || !auth) {
      return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_params");
    }

    const pending = this.ctx
      .getWebSockets(`tun:${sessionId}`)
      .map((ws) => ({ ws, rt: this.getRuntime(ws) }))
      .find((x) => x.rt?.attachment.role === "tun_client" && !x.rt.attachment.peerReady);

    if (!pending || !pending.rt || !pending.rt.attachment.hostAuthToken) {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "session_not_found");
    }

    // Wrong host auth must NOT cancel the pending client session (matches Go relay contract)
    const authOK = await constantTimeTokenEqual(auth, pending.rt.attachment.hostAuthToken);
    if (!authOK) {
      return rejectWithWSClose(CLOSE_UNAUTHORIZED, "unauthorized");
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["tun_host", `tun:${sessionId}`]);
    this.persistAttachment(
      server,
      {
        role: "tun_host",
        shardIndex: this.shardIndex,
        sessionId,
        hostId: normalizeHostId(pending.rt.attachment.hostId) || undefined,
        target: pending.rt.attachment.target,
        peerReady: true,
        createdAt: now,
        lastActivity: now,
      },
      now
    );

    pending.rt.attachment.peerReady = true;
    this.persistAttachment(pending.ws, pending.rt.attachment, now);

    const readyJSON = JSON.stringify({
      type: "tunnel.ready",
      sessionId,
      target: pending.rt.attachment.target,
    });
    try {
      server.send(readyJSON);
      pending.ws.send(readyJSON);
    } catch {
      safeClose(server, 1001, "write_failed");
      safeClose(pending.ws, 1001, "write_failed");
    }

    await this.scheduleWatchdog(this.limits.tunnelIdleTimeoutMs);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const rt = this.getRuntime(ws);
    if (!rt) {
      safeClose(ws, CLOSE_BAD_REQUEST, "unknown_socket");
      return;
    }

    const att = rt.attachment;
    if (att.shardIndex !== undefined) {
      this.shardIndex = att.shardIndex;
    }

    if (att.role === "host") {
      // Serialize host control messages per socket so host.update_code completes before subsequent ping/pong.
      const prev = this.hostMsgChains.get(ws) ?? Promise.resolve();
      const next = prev
        .catch(() => undefined)
        .then(() => this.handleHostMessage(ws, rt, message));
      this.hostMsgChains.set(ws, next);
      await next;
      return;
    }

    // Paired binary relay (pair_client <-> pair_host, tun_client <-> tun_host)
    // Strictly forward Binary (ArrayBuffer) frames only without inspecting payload bytes.
    if (!(message instanceof ArrayBuffer)) {
      return;
    }
    if (message.byteLength > this.limits.maxBinaryFrameBytes) {
      safeClose(ws, 1009, "frame_too_large");
      return;
    }
    if (!att.sessionId || !att.peerReady) {
      return;
    }

    const now = Date.now();
    const prefix = att.role.startsWith("pair_") ? "pair" : "tun";

    // Per-tunnel sliding-window byte-rate limiter (2.5 MiB/s matching Terms).
    if (!rt.byteLimiter) {
      rt.byteLimiter = new SlidingWindowByteLimiter(this.limits.maxTunnelBytesPerSec);
    }
    const rateCheck = rt.byteLimiter.consume(message.byteLength, now);
    if (!rateCheck.allowed) {
      this.closePeerGroup(`${prefix}:${att.sessionId}`, CLOSE_TOO_MANY_REQUESTS, "bandwidth_limit");
      return;
    }

    const peers = this.ctx.getWebSockets(`${prefix}:${att.sessionId}`);
    for (const peer of peers) {
      if (peer === ws) continue;
      try {
        peer.send(message);
        const peerRt = this.getRuntime(peer);
        if (peerRt) {
          // Update activity in memory ONLY — zero per-frame serializeAttachment() storm!
          this.touchRuntimeActivity(peer, peerRt, now);
        }
      } catch {
        safeClose(ws, 1001, "peer_write_failed");
        safeClose(peer, 1001, "peer_write_failed");
      }
    }
    rt.bytesForwarded += message.byteLength;
    this.touchRuntimeActivity(ws, rt, now);
  }

  private async handleHostMessage(
    ws: WebSocket,
    rt: SocketRuntime,
    message: string | ArrayBuffer
  ): Promise<void> {
    const att = rt.attachment;
    const now = Date.now();

    if (typeof message !== "string") {
      if (!att.registered) {
        safeClose(ws, CLOSE_BAD_REQUEST, "invalid_register");
      }
      return;
    }
    if (message.length > this.limits.maxControlTextBytes) {
      safeClose(ws, 1009, "message_too_big");
      return;
    }

    let msg: HostInboundMessage;
    try {
      msg = JSON.parse(message) as HostInboundMessage;
    } catch {
      if (!att.registered) {
        safeClose(ws, CLOSE_BAD_REQUEST, "invalid_register");
      }
      return;
    }

    if (!att.registered) {
      const hostId = normalizeHostId(msg.hostId);
      if (msg.type !== "host.register" || !hostId || !msg.hostAuthToken) {
        safeClose(ws, CLOSE_BAD_REQUEST, "invalid_register");
        return;
      }

      const existing = this.findHostById(hostId);
      if (!existing && this.countRegisteredHosts() >= this.limits.maxRegisteredHosts) {
        safeClose(ws, CLOSE_TOO_MANY_REQUESTS, "host_limit");
        return;
      }
      if (existing && existing.ws !== ws) {
        existing.rt.attachment.registered = false;
        this.persistAttachment(existing.ws, existing.rt.attachment, now);
        safeClose(existing.ws, CLOSE_REPLACED, "replaced");
      }

      const shardIdx = att.shardIndex ?? this.shardIndex;
      const connId = att.connId ?? crypto.randomUUID();
      att.registered = true;
      att.shardIndex = shardIdx;
      att.connId = connId;
      att.hostId = hostId;
      att.hostAuthToken = msg.hostAuthToken;
      att.pairSlotHash = msg.pairSlotHash ?? "";
      att.prevPairSlotHash = msg.prevPairSlotHash ?? "";
      att.ipv6Candidates = msg.ipv6Candidates ?? [];
      att.companionVersion = msg.companionVersion ?? "";
      att.lastRouteRefreshAt = now;
      this.persistAttachment(ws, att, now);

      await Promise.all([
        this.registerCanonicalHostRoute(hostId, shardIdx, connId),
        this.syncHostSlotsRemote(
          hostId,
          connId,
          shardIdx,
          "",
          "",
          att.pairSlotHash,
          att.prevPairSlotHash
        ),
      ]);

      ws.send(
        JSON.stringify({
          type: "host.registered",
          ok: true,
          ttlSec: this.limits.hostHeartbeatTTLSec,
        })
      );
      await this.scheduleWatchdog(this.limits.hostHeartbeatTTLSec * 1000);
      return;
    }

    switch (msg.type) {
      case "ping": {
        // Persist lastActivity on every low-frequency control ping (~1/25s) so DO hibernation
        // always wakes with an exact heartbeat timestamp (unlike 60fps binary video frames).
        const lastRefreshed = Math.max(att.lastRouteRefreshAt ?? 0, rt.lastRouteRefreshAt);
        const hostId = normalizeHostId(att.hostId);
        if (hostId && att.hostId !== hostId) {
          att.hostId = hostId;
        }
        if (hostId && att.connId && this.limits.shardCount > 1) {
          const shardIdx = att.shardIndex ?? this.shardIndex;
          if (
            shardForHostId(hostId, this.limits.shardCount) !== shardIdx &&
            shouldRefreshHostRoute(lastRefreshed, now, HOST_ROUTE_REFRESH_INTERVAL_MS)
          ) {
            att.lastRouteRefreshAt = now;
            rt.lastRouteRefreshAt = now;
            this.ctx.waitUntil(
              this.registerCanonicalHostRoute(hostId, shardIdx, att.connId).catch(
                () => undefined
              )
            );
          }
        }
        this.persistAttachment(ws, att, now);
        ws.send(JSON.stringify({ type: "pong", ts: msg.ts ?? 0 }));
        break;
      }
      case "host.update_code": {
        const oldCurrent = att.pairSlotHash ?? "";
        const oldPrev = att.prevPairSlotHash ?? "";
        const hostId = normalizeHostId(att.hostId);
        if (hostId && att.hostId !== hostId) {
          att.hostId = hostId;
        }
        att.pairSlotHash = msg.pairSlotHash ?? "";
        att.prevPairSlotHash = msg.prevPairSlotHash ?? "";
        this.persistAttachment(ws, att, now);
        if (hostId) {
          await this.syncHostSlotsRemote(
            hostId,
            att.connId ?? "",
            att.shardIndex ?? this.shardIndex,
            oldCurrent,
            oldPrev,
            att.pairSlotHash,
            att.prevPairSlotHash
          );
        }
        break;
      }
      default:
        this.touchRuntimeActivity(ws, rt, now);
        break;
    }
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    this.handleSocketTeardown(ws, code, reason);
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    this.handleSocketTeardown(ws, 1011, "socket_error");
  }

  private handleSocketTeardown(ws: WebSocket, code: number, reason: string): void {
    const rt = this.getRuntime(ws);
    if (!rt) return;
    const att = rt.attachment;

    if (att.role === "host") {
      const wasRegistered = Boolean(att.registered);
      att.registered = false;
      this.persistAttachment(ws, att);
      if (wasRegistered) {
        this.cleanupHostExternalIndexes(att);
      }
      safeClose(ws, code, reason);
      return;
    }

    // Persist final activity snapshot on close
    this.persistAttachment(ws, att, rt.lastActivity);

    if (att.sessionId) {
      const prefix = att.role.startsWith("pair_") ? "pair" : "tun";
      for (const peer of this.ctx.getWebSockets(`${prefix}:${att.sessionId}`)) {
        if (peer === ws) continue;
        safeClose(peer, isWireCloseCode(code) ? code : 1000, reason);
      }
    }
    safeClose(ws, code, reason);
  }
}

async function handleHealthRequest(
  request: Request,
  env: Env,
  limits: RelayLimits
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("method not allowed", { status: 405 });
  }

  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  };

  const authed = await isAuthorizedHealthRequest(
    request.headers.get("Authorization"),
    env.HEALTH_ADMIN_TOKEN
  );

  if (!authed) {
    // Minimal public /health — zero DO wakeups, zero live user-count disclosure.
    const body = JSON.stringify({
      ok: true,
      service: SERVICE_NAME,
      version: VERSION,
    });
    return new Response(request.method === "HEAD" ? null : body, { status: 200, headers });
  }

  // Admin-authenticated /health aggregates live counters across all shards.
  const shardQueries: Promise<ShardStats>[] = [];
  for (let i = 0; i < limits.shardCount; i++) {
    const stub = env.RELAY_HUB.get(env.RELAY_HUB.idFromName(shardDOName(i)));
    shardQueries.push(
      stub
        .fetch("https://internal/_internal/stats")
        .then((r) => r.json() as Promise<ShardStats>)
        .catch(() => ({ registeredHosts: 0, activeTunnels: 0, uptimeSec: 0 }))
    );
  }
  const results = await Promise.all(shardQueries);
  let registeredHosts = 0;
  let activeTunnels = 0;
  let maxUptimeSec = 0;
  for (const s of results) {
    registeredHosts += s.registeredHosts;
    activeTunnels += s.activeTunnels;
    if (s.uptimeSec > maxUptimeSec) maxUptimeSec = s.uptimeSec;
  }

  const body = JSON.stringify({
    ok: true,
    service: SERVICE_NAME,
    version: VERSION,
    shards: limits.shardCount,
    registeredHosts,
    activeTunnels,
    memoryAllocBytes: 0,
    uptimeSec: maxUptimeSec,
  });
  return new Response(request.method === "HEAD" ? null : body, { status: 200, headers });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const limits = loadLimits(env);
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (path === "/health") {
      return handleHealthRequest(request, env, limits);
    }

    if (path === "/") {
      return new Response(
        `TapDesk Zero-Knowledge Relay v${VERSION} (Cloudflare Workers + Sharded Durable Objects). Docs: https://github.com/wangyanshang/tapdesk-relay\n`,
        { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8" } }
      );
    }

    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }

    const ip = extractClientIP(request);
    const edge = getEdgeLimiters(limits);

    switch (path) {
      case "/ws/host": {
        if (!edge.host.allow(ip)) {
          return rateLimitedResponse();
        }
        const hostIdHint = normalizeHostId(url.searchParams.get("hostId"));
        const shardIdx = hostIdHint
          ? shardForHostId(hostIdHint, limits.shardCount)
          : Math.floor(Math.random() * limits.shardCount);
        const stub = env.RELAY_HUB.get(env.RELAY_HUB.idFromName(shardDOName(shardIdx)));
        return stub.fetch(
          cloneRequestWithHeaders(request, { "X-TapDesk-Shard": String(shardIdx) })
        );
      }

      case "/ws/pair": {
        if (!edge.pair.allow(ip)) {
          return rateLimitedResponse();
        }
        const slot = url.searchParams.get("slot") ?? "";
        if (!slot) {
          return rejectWithWSClose(CLOSE_NOT_FOUND, "slot_not_found");
        }
        let targetShard = 0;
        if (limits.shardCount > 1) {
          const bucket = pairDirBucketForSlot(slot, limits.shardCount);
          const dirStub = env.RELAY_HUB.get(env.RELAY_HUB.idFromName(pairDirDOName(bucket)));
          const lookupResp = await dirStub.fetch(
            `https://internal/_internal/slot?slot=${encodeURIComponent(slot)}`
          );
          const lookup = (await lookupResp.json()) as {
            found?: boolean;
            shard?: number;
          };
          if (!lookup.found || typeof lookup.shard !== "number") {
            return rejectWithWSClose(CLOSE_NOT_FOUND, "slot_not_found");
          }
          targetShard = lookup.shard;
        }
        const stub = env.RELAY_HUB.get(env.RELAY_HUB.idFromName(shardDOName(targetShard)));
        return stub.fetch(
          cloneRequestWithHeaders(request, { "X-TapDesk-Shard": String(targetShard) })
        );
      }

      case "/ws/pair-host": {
        if (!edge.tunnel.allow(ip)) {
          return rateLimitedResponse();
        }
        const sessionId = url.searchParams.get("session") ?? "";
        if (!sessionId) {
          return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_params");
        }
        const shardIdx =
          limits.shardCount === 1
            ? 0
            : parseSessionShard(sessionId, limits.shardCount);
        if (shardIdx === null) {
          return rejectWithWSClose(CLOSE_NOT_FOUND, "session_not_found");
        }
        const stub = env.RELAY_HUB.get(env.RELAY_HUB.idFromName(shardDOName(shardIdx)));
        return stub.fetch(
          cloneRequestWithHeaders(request, { "X-TapDesk-Shard": String(shardIdx) })
        );
      }

      case "/ws/tunnel": {
        if (!edge.tunnel.allow(ip)) {
          return rateLimitedResponse();
        }
        const role = url.searchParams.get("role") ?? "";
        let shardIdx: number | null = null;
        if (role === "client") {
          const hostId = normalizeHostId(url.searchParams.get("hostId"));
          if (!hostId) {
            return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_params");
          }
          shardIdx = shardForHostId(hostId, limits.shardCount);
        } else if (role === "host") {
          const sessionId = url.searchParams.get("session") ?? "";
          if (!sessionId) {
            return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_params");
          }
          shardIdx =
            limits.shardCount === 1
              ? 0
              : parseSessionShard(sessionId, limits.shardCount);
          if (shardIdx === null) {
            return rejectWithWSClose(CLOSE_NOT_FOUND, "session_not_found");
          }
        } else {
          return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_role");
        }
        const stub = env.RELAY_HUB.get(env.RELAY_HUB.idFromName(shardDOName(shardIdx)));
        return stub.fetch(
          cloneRequestWithHeaders(request, { "X-TapDesk-Shard": String(shardIdx) })
        );
      }

      default:
        return new Response("Not Found", { status: 404 });
    }
  },
};
