import { DurableObject } from "cloudflare:workers";

export interface Env {
  RELAY_HUB: DurableObjectNamespace<TapDeskRelayHub>;
  MAX_REGISTERED_HOSTS?: string;
  MAX_ACTIVE_TUNNELS?: string;
  MAX_TUNNELS_PER_HOST?: string;
  MAX_CONTROL_TEXT_BYTES?: string;
  MAX_BINARY_FRAME_BYTES?: string;
  PAIR_RATE_LIMIT_PER_MIN?: string;
  HOST_HEARTBEAT_TTL_SEC?: string;
  PAIR_JOIN_TIMEOUT_MS?: string;
  PAIR_IDLE_TIMEOUT_MS?: string;
  TUNNEL_JOIN_TIMEOUT_MS?: string;
  TUNNEL_IDLE_TIMEOUT_MS?: string;
}

const SERVICE_NAME = "tapdesk-relay";
const VERSION = "3.0.0";

// Relay Protocol v3 custom WebSocket close codes
const CLOSE_REPLACED = 4000;
const CLOSE_BAD_REQUEST = 4400;
const CLOSE_UNAUTHORIZED = 4401;
const CLOSE_NOT_FOUND = 4404;
const CLOSE_JOIN_TIMEOUT = 4408;
const CLOSE_TOO_MANY_REQUESTS = 4429;

type SocketRole = "host" | "pair_client" | "pair_host" | "tun_client" | "tun_host";

interface SocketAttachment {
  role: SocketRole;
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
  createdAt: number;
  lastActivity: number;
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

interface RelayLimits {
  maxRegisteredHosts: number;
  maxActiveTunnels: number;
  maxTunnelsPerHost: number;
  maxControlTextBytes: number;
  maxBinaryFrameBytes: number;
  pairRateLimitPerMin: number;
  hostHeartbeatTTLSec: number;
  pairJoinTimeoutMs: number;
  pairIdleTimeoutMs: number;
  tunnelJoinTimeoutMs: number;
  tunnelIdleTimeoutMs: number;
}

function parsePosInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function loadLimits(env: Env): RelayLimits {
  return {
    maxRegisteredHosts: parsePosInt(env.MAX_REGISTERED_HOSTS, 1000),
    maxActiveTunnels: parsePosInt(env.MAX_ACTIVE_TUNNELS, 50),
    maxTunnelsPerHost: parsePosInt(env.MAX_TUNNELS_PER_HOST, 4),
    maxControlTextBytes: parsePosInt(env.MAX_CONTROL_TEXT_BYTES, 64 * 1024),
    maxBinaryFrameBytes: parsePosInt(env.MAX_BINARY_FRAME_BYTES, 4 * 1024 * 1024),
    pairRateLimitPerMin: parsePosInt(env.PAIR_RATE_LIMIT_PER_MIN, 10),
    hostHeartbeatTTLSec: parsePosInt(env.HOST_HEARTBEAT_TTL_SEC, 75),
    pairJoinTimeoutMs: parsePosInt(env.PAIR_JOIN_TIMEOUT_MS, 8000),
    pairIdleTimeoutMs: parsePosInt(env.PAIR_IDLE_TIMEOUT_MS, 120000),
    tunnelJoinTimeoutMs: parsePosInt(env.TUNNEL_JOIN_TIMEOUT_MS, 10000),
    tunnelIdleTimeoutMs: parsePosInt(env.TUNNEL_IDLE_TIMEOUT_MS, 600000),
  };
}

function isWireCloseCode(code: number): boolean {
  return (
    code >= 1000 &&
    code <= 4999 &&
    code !== 1004 &&
    code !== 1005 &&
    code !== 1006 &&
    code !== 1015
  );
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

async function constantTimeTokenEqual(a: string, b: string): Promise<boolean> {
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

function extractClientIP(request: Request): string {
  const cfIP = request.headers.get("CF-Connecting-IP")?.trim();
  if (cfIP) return cfIP;
  const xri = request.headers.get("X-Real-IP")?.trim();
  if (xri) return xri;
  const xff = request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim();
  if (xff) return xff;
  return "unknown";
}

function rejectWithWSClose(code: number, reason: string): Response {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  safeClose(server, code, reason);
  return new Response(null, { status: 101, webSocket: client });
}

export class TapDeskRelayHub extends DurableObject<Env> {
  private readonly startTimeMs: number;
  private readonly limits: RelayLimits;
  private sqlInitialized = false;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.startTimeMs = Date.now();
    this.limits = loadLimits(env);
  }

  private ensureSQL(): void {
    if (this.sqlInitialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS pair_rate_hits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        ts INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_pair_rate_ip_ts ON pair_rate_hits(ip, ts);
    `);
    this.sqlInitialized = true;
  }

  private allowPairIP(ip: string): boolean {
    this.ensureSQL();
    const now = Date.now();
    const cutoff = now - 60_000;
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM pair_rate_hits WHERE ts <= ?", cutoff);
    const row = sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM pair_rate_hits WHERE ip = ?", ip)
      .one();
    if ((row?.cnt ?? 0) >= this.limits.pairRateLimitPerMin) {
      return false;
    }
    sql.exec("INSERT INTO pair_rate_hits (ip, ts) VALUES (?, ?)", ip, now);
    return true;
  }

  private getAttachment(ws: WebSocket): SocketAttachment | null {
    try {
      const att = ws.deserializeAttachment() as SocketAttachment | null;
      return att && typeof att === "object" ? att : null;
    } catch {
      return null;
    }
  }

  private setAttachment(ws: WebSocket, att: SocketAttachment): void {
    try {
      ws.serializeAttachment(att);
    } catch {
      // Ignore if socket closed concurrently
    }
  }

  private findHostById(hostId: string): { ws: WebSocket; att: SocketAttachment } | null {
    for (const ws of this.ctx.getWebSockets("host")) {
      const att = this.getAttachment(ws);
      if (att && att.registered && att.hostId === hostId) {
        return { ws, att };
      }
    }
    return null;
  }

  private findHostBySlot(slot: string): { ws: WebSocket; att: SocketAttachment } | null {
    if (!slot) return null;
    let graceMatch: { ws: WebSocket; att: SocketAttachment } | null = null;
    for (const ws of this.ctx.getWebSockets("host")) {
      const att = this.getAttachment(ws);
      if (!att || !att.registered) continue;
      if (att.pairSlotHash && att.pairSlotHash === slot) {
        return { ws, att };
      }
      if (!graceMatch && att.prevPairSlotHash && att.prevPairSlotHash === slot) {
        graceMatch = { ws, att };
      }
    }
    return graceMatch;
  }

  private countRegisteredHosts(): number {
    let n = 0;
    for (const ws of this.ctx.getWebSockets("host")) {
      const att = this.getAttachment(ws);
      if (att?.registered) n++;
    }
    return n;
  }

  private countTunnels(hostId?: string): { total: number; forHost: number; active: number } {
    let total = 0;
    let forHost = 0;
    let active = 0;
    for (const ws of this.ctx.getWebSockets("tun_client")) {
      const att = this.getAttachment(ws);
      if (!att || att.role !== "tun_client") continue;
      total++;
      if (hostId && att.hostId === hostId) forHost++;
      if (att.peerReady) active++;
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
    let nextCheckMs: number | null = null;
    const consider = (ms: number) => {
      if (ms <= 0) return;
      if (nextCheckMs === null || ms < nextCheckMs) nextCheckMs = ms;
    };

    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (!att) continue;

      if (att.role === "host") {
        if (!att.registered) {
          const age = now - att.createdAt;
          if (age >= 15_000) {
            safeClose(ws, CLOSE_BAD_REQUEST, "invalid_register");
          } else {
            consider(15_000 - age);
          }
        } else {
          const idle = now - att.lastActivity;
          const ttlMs = this.limits.hostHeartbeatTTLSec * 1000;
          if (idle >= ttlMs) {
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
          const idle = now - att.lastActivity;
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
          const idle = now - att.lastActivity;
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

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (path === "/health") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return new Response("method not allowed", { status: 405 });
      }
      const tunnels = this.countTunnels();
      const body = JSON.stringify({
        ok: true,
        service: SERVICE_NAME,
        version: VERSION,
        registeredHosts: this.countRegisteredHosts(),
        activeTunnels: tunnels.active,
        memoryAllocBytes: 0,
        uptimeSec: Math.floor((Date.now() - this.startTimeMs) / 1000),
      });
      const headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      };
      return new Response(request.method === "HEAD" ? null : body, { status: 200, headers });
    }

    if (path === "/") {
      return new Response(
        "TapDesk Zero-Knowledge Relay v3 (Cloudflare Workers + Durable Objects). Docs: https://github.com/wangyanshang/tapdesk-relay\n",
        { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8" } }
      );
    }

    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }

    switch (path) {
      case "/ws/host":
        return this.handleWSHost();
      case "/ws/pair":
        return this.handleWSPairClient(request, url);
      case "/ws/pair-host":
        return this.handleWSPairHost(url);
      case "/ws/tunnel":
        return this.handleWSTunnel(url);
      default:
        return new Response("Not Found", { status: 404 });
    }
  }

  private async handleWSHost(): Promise<Response> {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["host"]);
    this.setAttachment(server, {
      role: "host",
      registered: false,
      createdAt: now,
      lastActivity: now,
    });
    await this.scheduleWatchdog(15_000);
    return new Response(null, { status: 101, webSocket: client });
  }

  private async handleWSPairClient(request: Request, url: URL): Promise<Response> {
    const ip = extractClientIP(request);
    if (!this.allowPairIP(ip)) {
      return new Response(JSON.stringify({ ok: false, error: "rate_limited" }), {
        status: 429,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Retry-After": "60",
        },
      });
    }

    const slot = url.searchParams.get("slot") ?? "";
    if (!slot) {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "slot_not_found");
    }

    const host = this.findHostBySlot(slot);
    if (!host) {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "slot_not_found");
    }

    const sessionId = crypto.randomUUID();
    try {
      host.ws.send(JSON.stringify({ type: "host.pair_incoming", sessionId }));
    } catch {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "slot_not_found");
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["pair_client", `pair:${sessionId}`]);
    this.setAttachment(server, {
      role: "pair_client",
      sessionId,
      hostId: host.att.hostId,
      peerReady: false,
      createdAt: now,
      lastActivity: now,
    });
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
      .map((ws) => ({ ws, att: this.getAttachment(ws) }))
      .find((x) => x.att?.role === "pair_client" && !x.att.peerReady);

    if (!pending || !pending.att) {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "session_not_found");
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["pair_host", `pair:${sessionId}`]);
    this.setAttachment(server, {
      role: "pair_host",
      sessionId,
      hostId: pending.att.hostId,
      peerReady: true,
      createdAt: now,
      lastActivity: now,
    });

    pending.att.peerReady = true;
    pending.att.lastActivity = now;
    this.setAttachment(pending.ws, pending.att);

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

  private async handleWSTunnel(url: URL): Promise<Response> {
    const role = url.searchParams.get("role") ?? "";
    if (role === "client") {
      return this.handleWSTunnelClient(url);
    }
    if (role === "host") {
      return this.handleWSTunnelHost(url);
    }
    return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_role");
  }

  private async handleWSTunnelClient(url: URL): Promise<Response> {
    const hostId = url.searchParams.get("hostId") ?? "";
    const auth = url.searchParams.get("auth") ?? "";
    const target = url.searchParams.get("target") ?? "";
    if (!hostId || !auth || (target !== "rfb" && target !== "companion")) {
      return rejectWithWSClose(CLOSE_BAD_REQUEST, "invalid_params");
    }

    const host = this.findHostById(hostId);
    if (!host || !host.att.hostAuthToken) {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "host_offline");
    }

    const authOK = await constantTimeTokenEqual(auth, host.att.hostAuthToken);
    if (!authOK) {
      return rejectWithWSClose(CLOSE_UNAUTHORIZED, "unauthorized");
    }

    const counts = this.countTunnels(hostId);
    if (counts.total >= this.limits.maxActiveTunnels || counts.forHost >= this.limits.maxTunnelsPerHost) {
      return rejectWithWSClose(CLOSE_TOO_MANY_REQUESTS, "tunnel_limit");
    }

    const sessionId = crypto.randomUUID();
    try {
      host.ws.send(JSON.stringify({ type: "host.tunnel_incoming", sessionId, target }));
    } catch {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "host_offline");
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["tun_client", `tun:${sessionId}`]);
    this.setAttachment(server, {
      role: "tun_client",
      sessionId,
      hostId,
      hostAuthToken: host.att.hostAuthToken,
      target,
      peerReady: false,
      createdAt: now,
      lastActivity: now,
    });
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
      .map((ws) => ({ ws, att: this.getAttachment(ws) }))
      .find((x) => x.att?.role === "tun_client" && !x.att.peerReady);

    if (!pending || !pending.att || !pending.att.hostAuthToken) {
      return rejectWithWSClose(CLOSE_NOT_FOUND, "session_not_found");
    }

    // Wrong host auth must NOT cancel the pending client session (matches Go relay contract)
    const authOK = await constantTimeTokenEqual(auth, pending.att.hostAuthToken);
    if (!authOK) {
      return rejectWithWSClose(CLOSE_UNAUTHORIZED, "unauthorized");
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, ["tun_host", `tun:${sessionId}`]);
    this.setAttachment(server, {
      role: "tun_host",
      sessionId,
      hostId: pending.att.hostId,
      target: pending.att.target,
      peerReady: true,
      createdAt: now,
      lastActivity: now,
    });

    pending.att.peerReady = true;
    pending.att.lastActivity = now;
    this.setAttachment(pending.ws, pending.att);

    const readyJSON = JSON.stringify({
      type: "tunnel.ready",
      sessionId,
      target: pending.att.target,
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
    const att = this.getAttachment(ws);
    if (!att) {
      safeClose(ws, CLOSE_BAD_REQUEST, "unknown_socket");
      return;
    }

    const now = Date.now();

    if (att.role === "host") {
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
        if (msg.type !== "host.register" || !msg.hostId || !msg.hostAuthToken) {
          safeClose(ws, CLOSE_BAD_REQUEST, "invalid_register");
          return;
        }

        const existing = this.findHostById(msg.hostId);
        if (!existing && this.countRegisteredHosts() >= this.limits.maxRegisteredHosts) {
          safeClose(ws, CLOSE_TOO_MANY_REQUESTS, "host_limit");
          return;
        }
        if (existing && existing.ws !== ws) {
          existing.att.registered = false;
          this.setAttachment(existing.ws, existing.att);
          safeClose(existing.ws, CLOSE_REPLACED, "replaced");
        }

        att.registered = true;
        att.hostId = msg.hostId;
        att.hostAuthToken = msg.hostAuthToken;
        att.pairSlotHash = msg.pairSlotHash ?? "";
        att.prevPairSlotHash = msg.prevPairSlotHash ?? "";
        att.ipv6Candidates = msg.ipv6Candidates ?? [];
        att.companionVersion = msg.companionVersion ?? "";
        att.lastActivity = now;
        this.setAttachment(ws, att);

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

      att.lastActivity = now;
      switch (msg.type) {
        case "ping":
          this.setAttachment(ws, att);
          ws.send(JSON.stringify({ type: "pong", ts: msg.ts ?? 0 }));
          break;
        case "host.update_code":
          att.pairSlotHash = msg.pairSlotHash ?? "";
          att.prevPairSlotHash = msg.prevPairSlotHash ?? "";
          this.setAttachment(ws, att);
          break;
        default:
          this.setAttachment(ws, att);
          break;
      }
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

    const prefix = att.role.startsWith("pair_") ? "pair" : "tun";
    const peers = this.ctx.getWebSockets(`${prefix}:${att.sessionId}`);
    for (const peer of peers) {
      if (peer === ws) continue;
      try {
        peer.send(message);
        const peerAtt = this.getAttachment(peer);
        if (peerAtt) {
          peerAtt.lastActivity = now;
          this.setAttachment(peer, peerAtt);
        }
      } catch {
        safeClose(ws, 1001, "peer_write_failed");
        safeClose(peer, 1001, "peer_write_failed");
      }
    }
    att.lastActivity = now;
    this.setAttachment(ws, att);
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    this.handleSocketTeardown(ws, code, reason);
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    this.handleSocketTeardown(ws, 1011, "socket_error");
  }

  private handleSocketTeardown(ws: WebSocket, code: number, reason: string): void {
    const att = this.getAttachment(ws);
    if (!att) return;

    if (att.role === "host") {
      att.registered = false;
      this.setAttachment(ws, att);
      safeClose(ws, code, reason);
      return;
    }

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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const id = env.RELAY_HUB.idFromName("global-v3");
    const stub = env.RELAY_HUB.get(id);
    return stub.fetch(request);
  },
};
