// ---------------------------------------------------------------------------
// Streamable HTTP transport, authentication, metrics and the web UI.
//
// Security posture:
//   - Binds 127.0.0.1 by default.
//   - Refuses to start on a non-loopback address without authentication
//     (unless http.allowInsecureNoAuth is set explicitly).
//   - Every request is authenticated (static bearer tokens or JWT), not only
//     the first one, and a session can only be used by the identity that
//     created it.
//   - Host and Origin headers are checked (DNS-rebinding protection).
// ---------------------------------------------------------------------------

import * as http from "http";
import * as crypto from "crypto";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { hasRoles, lookupRole, type HttpAuthSettings, type ServerSettings } from "./config.js";
import { metricsSnapshot, renderPrometheus, type Gauge } from "./telemetry.js";
import { UI_HTML } from "./ui.js";

export interface HttpIdentity {
  role: string | null;
  /** Display name for logs and the UI (may be a mutable claim such as preferred_username). */
  user: string | null;
  /**
   * Stable, issuer-scoped caller key that sessions, jobs, write-confirmation
   * tokens, On-Behalf-Of pools and the audit view are bound to. Two different
   * callers can share a display name; they never share a principal.
   */
  principal?: string | null;
  claims?: Record<string, unknown>;
  token?: string;
  transport: "stdio" | "http";
}

export interface HttpDeps {
  settings: () => ServerSettings;
  version: string;
  createMcpServer: (identity: HttpIdentity) => Server;
  runtimeStatus: (identity: HttpIdentity) => unknown;
  recentAudit: (identity: HttpIdentity, limit?: number) => unknown[];
  listTools: (identity: HttpIdentity) => Tool[];
  callTool: (
    identity: HttpIdentity,
    name: string,
    args: Record<string, unknown>
  ) => Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }>;
  gauges: () => Gauge[];
}

interface Session {
  transport: StreamableHTTPServerTransport;
  server: Server;
  identity: HttpIdentity;
  lastSeen: number;
}

class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
    public headers: Record<string, string> = {}
  ) {
    super(message);
  }
}

const LOOPBACK = new Set(["127.0.0.1", "::1", "localhost"]);

function sha256Hex(s: string): string {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}

function timingSafeEqualHex(a: string, b: string): boolean {
  const ba = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

// --- Authentication -----------------------------------------------------------

// jose is ESM-only, so it is loaded on demand (only JWT mode needs it).
interface JoseModule {
  createRemoteJWKSet(url: URL): unknown;
  jwtVerify(token: string, key: unknown, options?: unknown): Promise<{ payload: Record<string, unknown> }>;
}
let joseModule: JoseModule | null = null;
let remoteJwks: unknown = null;
let remoteJwksUri: string | null = null;

async function jose(): Promise<JoseModule> {
  if (!joseModule) joseModule = (await import("jose")) as unknown as JoseModule;
  return joseModule;
}

function bearerToken(req: http.IncomingMessage): string | null {
  const h = req.headers.authorization;
  if (!h) return null;
  const m = /^Bearer\s+(.+)$/i.exec(h.trim());
  return m ? m[1].trim() : null;
}

function resourceMetadataUrl(req: http.IncomingMessage): string {
  const host = req.headers.host ?? "localhost";
  const proto = (req.headers["x-forwarded-proto"] as string | undefined)?.split(",")[0] ?? "http";
  return `${proto}://${host}/.well-known/oauth-protected-resource`;
}

function unauthorized(req: http.IncomingMessage, auth: HttpAuthSettings | undefined, message: string): HttpError {
  const header =
    auth?.type === "jwt"
      ? `Bearer realm="mssql-mcp", resource_metadata="${resourceMetadataUrl(req)}", error="invalid_token", error_description="${message.replace(/"/g, "'")}"`
      : `Bearer realm="mssql-mcp"`;
  return new HttpError(401, message, { "WWW-Authenticate": header });
}

// Roles from the token's role claim.
//   - With a roleMap, ONLY mapped values count: the map is an allow-list. An
//     unmapped value used to pass through unchanged, so a token carrying the
//     literal role name "dba" got the dba role without the map granting it.
//   - Without a roleMap, a value must name a configured role (own property).
//   - Several matching values: the role listed FIRST in the configuration's
//     "roles" wins, so the result does not depend on the order the identity
//     provider emits claims in. Order roles from least to most privileged if
//     you want least privilege to win.
export function resolveRole(claims: Record<string, unknown>, auth: HttpAuthSettings, settings: ServerSettings): string | null {
  const claimName = auth.roleClaim ?? "roles";
  const raw = claims[claimName];
  const values = Array.isArray(raw) ? raw.map(String) : typeof raw === "string" ? raw.split(/[\s,]+/).filter(Boolean) : [];
  const map = auth.roleMap;
  const candidates = new Set<string>();
  for (const v of values) {
    const mapped = map ? (Object.prototype.hasOwnProperty.call(map, v) ? map[v] : undefined) : v;
    if (mapped && lookupRole(settings, mapped)) candidates.add(mapped);
  }
  for (const name of Object.keys(settings.roles ?? {})) if (candidates.has(name)) return name;
  return auth.defaultRole ?? settings.role ?? null;
}

async function authenticate(req: http.IncomingMessage, settings: ServerSettings, bind: { host: string }): Promise<HttpIdentity> {
  const auth = settings.http?.auth;
  if (!auth || auth.type === "none") {
    // The startup check refuses a public bind without auth, but the config can
    // be hot-reloaded afterwards: re-check on every request so a reload that
    // drops http.auth cannot open a public port to anonymous callers.
    if (!LOOPBACK.has(bind.host) && !settings.http?.allowInsecureNoAuth) {
      throw new HttpError(503, "HTTP authentication is not configured for a non-loopback bind (the configuration changed after startup); refusing requests.");
    }
    return { role: auth?.defaultRole ?? settings.role ?? null, user: "anonymous", principal: "anonymous", transport: "http" };
  }
  const token = bearerToken(req);
  if (!token) throw unauthorized(req, auth, "missing bearer token");

  if (auth.type === "bearer") {
    const digest = sha256Hex(token);
    for (const [i, t] of (auth.tokens ?? []).entries()) {
      const expected = t.sha256 ? t.sha256.toLowerCase() : t.token ? sha256Hex(t.token) : null;
      if (expected && /^[0-9a-f]{64}$/.test(expected) && timingSafeEqualHex(digest, expected)) {
        const role = t.role ?? auth.defaultRole ?? settings.role ?? null;
        if (role && !lookupRole(settings, role)) throw new HttpError(500, `token '${t.name ?? i + 1}' maps to unknown role '${role}'`);
        if (!role && hasRoles(settings)) throw new HttpError(403, `token '${t.name ?? i + 1}' has no role, and roles are configured on this server`);
        // The principal is the token's digest prefix: unique per token even
        // when two entries share a name.
        return { role, user: t.name ?? `token${i + 1}`, principal: `bearer:${expected.slice(0, 16)}`, transport: "http" };
      }
    }
    throw unauthorized(req, auth, "invalid token");
  }

  // JWT
  const j = await jose();
  let payload: Record<string, unknown>;
  try {
    // Config validation requires issuer and audience; refuse here as well so a
    // hot-reloaded configuration without them cannot accept arbitrary tokens.
    if (!auth.issuer || !auth.audience) throw new Error("server configuration lacks http.auth.issuer / audience");
    const opts = {
      issuer: auth.issuer,
      audience: auth.audience,
      algorithms: auth.algorithms ?? (auth.secret ? ["HS256"] : ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384"]),
      clockTolerance: 30,
      // A signed token without exp would never expire.
      requiredClaims: ["exp"],
    };
    if (auth.jwksUri) {
      // Rebuilt when a hot reload changes the key set URI.
      if (!remoteJwks || remoteJwksUri !== auth.jwksUri) {
        remoteJwks = j.createRemoteJWKSet(new URL(auth.jwksUri));
        remoteJwksUri = auth.jwksUri;
      }
      payload = (await j.jwtVerify(token, remoteJwks, opts)).payload as Record<string, unknown>;
    } else {
      payload = (await j.jwtVerify(token, new TextEncoder().encode(auth.secret ?? ""), opts)).payload as Record<string, unknown>;
    }
  } catch (err) {
    throw unauthorized(req, auth, `token rejected: ${(err as Error).message}`);
  }
  if (auth.requiredScopes && auth.requiredScopes.length > 0) {
    const scopes = new Set(String(payload.scp ?? payload.scope ?? "").split(/\s+/).filter(Boolean));
    const missing = auth.requiredScopes.filter((s) => !scopes.has(s));
    if (missing.length > 0) {
      throw new HttpError(403, `token lacks required scope(s): ${missing.join(", ")}`, {
        "WWW-Authenticate": `Bearer error="insufficient_scope", scope="${auth.requiredScopes.join(" ")}", resource_metadata="${resourceMetadataUrl(req)}"`,
      });
    }
  }
  const role = resolveRole(payload, auth, settings);
  if (hasRoles(settings) && !role) {
    throw new HttpError(403, "token carries no role that is configured on this server");
  }
  const userClaim = auth.userClaim;
  const user = String(
    (userClaim ? payload[userClaim] : undefined) ?? payload.preferred_username ?? payload.upn ?? payload.email ?? payload.oid ?? payload.sub ?? "unknown"
  );
  // Bound to issuer + tenant + immutable subject, never to a display claim.
  const principal = `jwt:${String(payload.iss)}|${String(payload.tid ?? "")}|${String(payload.oid ?? payload.sub ?? `user:${user}`)}`;
  return { role, user, principal, claims: payload, token, transport: "http" };
}

// --- Helpers ------------------------------------------------------------------

async function readBody(req: http.IncomingMessage, limit = 4 * 1024 * 1024): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > limit) throw new HttpError(413, "request body too large");
    chunks.push(chunk as Buffer);
  }
  if (size === 0) return undefined;
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "body is not valid JSON");
  }
}

function sendJson(res: http.ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const text = JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(text);
}

function isInitializeRequest(body: unknown): boolean {
  const msgs = Array.isArray(body) ? body : [body];
  return msgs.some((m) => m && typeof m === "object" && (m as { method?: unknown }).method === "initialize");
}

// --- Server -------------------------------------------------------------------

export async function startHttpServer(deps: HttpDeps): Promise<http.Server> {
  const s = deps.settings();
  const cfg = s.http ?? {};
  const host = cfg.host ?? "127.0.0.1";
  const port = cfg.port ?? 3000;
  const mcpPath = cfg.path ?? "/mcp";
  const authType = cfg.auth?.type ?? "none";

  if (authType === "none" && !LOOPBACK.has(host) && !cfg.allowInsecureNoAuth) {
    throw new Error(
      `Refusing to serve MCP over HTTP on ${host} without authentication: anyone who can reach the port could run SQL. ` +
        "Configure http.auth (bearer tokens or JWT), bind 127.0.0.1, or set http.allowInsecureNoAuth=true if a trusted proxy authenticates for you."
    );
  }

  const sessions = new Map<string, Session>();
  const idleMs = (cfg.sessionIdleSeconds ?? 1800) * 1000;
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [id, sess] of sessions) {
      if (now - sess.lastSeen > idleMs) {
        sessions.delete(id);
        sess.transport.close().catch(() => {});
      }
    }
  }, 60_000);
  sweep.unref();

  const allowedHosts = cfg.allowedHosts ?? (LOOPBACK.has(host) ? [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`] : undefined);
  const selfOrigins = new Set([`http://127.0.0.1:${port}`, `http://localhost:${port}`, `http://${host}:${port}`]);

  function checkHostAndOrigin(req: http.IncomingMessage): void {
    if (allowedHosts && !allowedHosts.includes(String(req.headers.host ?? ""))) {
      throw new HttpError(403, `Host '${req.headers.host}' is not allowed (DNS-rebinding protection; see http.allowedHosts).`);
    }
    const origin = req.headers.origin;
    if (origin && !selfOrigins.has(origin) && !(cfg.allowedOrigins ?? []).includes(origin)) {
      throw new HttpError(403, `Origin '${origin}' is not allowed (see http.allowedOrigins).`);
    }
  }

  const metricsCfg = cfg.metrics;
  const metricsEnabled = Boolean(metricsCfg);
  const metricsPublic = typeof metricsCfg === "object" && metricsCfg.public === true;

  async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");
    const settings = deps.settings();

    // Liveness: no auth, no details.
    if (url.pathname === "/healthz") return sendJson(res, 200, { status: "ok", version: deps.version });

    if (url.pathname === "/.well-known/oauth-protected-resource" || url.pathname === `/.well-known/oauth-protected-resource${mcpPath}`) {
      const a = settings.http?.auth;
      if (a?.type !== "jwt") return sendJson(res, 404, { error: "not_found" });
      const base = resourceMetadataUrl(req).replace(/\/\.well-known\/oauth-protected-resource$/, "");
      return sendJson(res, 200, {
        resource: a.resourceMetadata?.resource ?? `${base}${mcpPath}`,
        authorization_servers: a.resourceMetadata?.authorizationServers ?? (a.issuer ? [a.issuer] : []),
        scopes_supported: a.resourceMetadata?.scopesSupported ?? a.requiredScopes ?? [],
        bearer_methods_supported: ["header"],
        resource_name: "mssql-mcp-server",
      });
    }

    checkHostAndOrigin(req);

    if (url.pathname === "/metrics") {
      if (!metricsEnabled) return sendJson(res, 404, { error: "metrics disabled (set http.metrics)" });
      if (!metricsPublic) await authenticate(req, settings, { host });
      res.writeHead(200, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8", "Cache-Control": "no-store" });
      res.end(renderPrometheus(deps.gauges()));
      return;
    }

    if (url.pathname === "/ui" || url.pathname === "/ui/") {
      if (!settings.http?.ui) return sendJson(res, 404, { error: "web UI disabled (set http.ui)" });
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
      });
      res.end(UI_HTML);
      return;
    }

    if (url.pathname.startsWith("/ui/api/")) {
      if (!settings.http?.ui) return sendJson(res, 404, { error: "web UI disabled" });
      const identity = await authenticate(req, settings, { host });
      const route = url.pathname.slice("/ui/api/".length);
      if (req.method === "GET" && route === "status") return sendJson(res, 200, deps.runtimeStatus(identity));
      if (req.method === "GET" && route === "audit") return sendJson(res, 200, { entries: deps.recentAudit(identity, 200) });
      if (req.method === "GET" && route === "metrics") return sendJson(res, 200, metricsSnapshot());
      if (req.method === "GET" && route === "tools") {
        return sendJson(res, 200, { tools: deps.listTools(identity).map((t) => ({ name: t.name, description: t.description })) });
      }
      if (req.method === "POST" && route === "tool") {
        // The console runs tools through exactly the same dispatcher (guard,
        // policy, role, audit) as MCP clients do.
        const body = (await readBody(req, 1024 * 1024)) as { name?: unknown; arguments?: unknown } | undefined;
        if (!body || typeof body.name !== "string") throw new HttpError(400, "body must be {name, arguments}");
        const result = await deps.callTool(identity, body.name, (body.arguments ?? {}) as Record<string, unknown>);
        return sendJson(res, 200, { isError: Boolean(result.isError), text: result.content.map((c) => c.text).join("\n") });
      }
      return sendJson(res, 404, { error: "not_found" });
    }

    if (url.pathname !== mcpPath) return sendJson(res, 404, { error: "not_found" });

    // --- MCP endpoint ---
    const identity = await authenticate(req, settings, { host });
    const sessionId = req.headers["mcp-session-id"] as string | undefined;
    const body = req.method === "POST" ? await readBody(req) : undefined;

    if (sessionId) {
      const sess = sessions.get(sessionId);
      if (!sess) return sendJson(res, 404, { jsonrpc: "2.0", error: { code: -32001, message: "Session not found (expired or server restarted); re-initialize." }, id: null });
      if ((sess.identity.principal ?? sess.identity.user) !== (identity.principal ?? identity.user) || sess.identity.role !== identity.role) {
        throw new HttpError(403, "this session belongs to a different caller");
      }
      // Refresh the bearer token used for On-Behalf-Of exchange.
      if (identity.token) sess.identity.token = identity.token;
      sess.lastSeen = Date.now();
      await sess.transport.handleRequest(req, res, body);
      if (req.method === "DELETE") sessions.delete(sessionId);
      return;
    }

    if (req.method !== "POST" || !isInitializeRequest(body)) {
      return sendJson(res, 400, { jsonrpc: "2.0", error: { code: -32000, message: "No session: send an initialize request first." }, id: null });
    }

    const transport: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => crypto.randomUUID(),
      onsessioninitialized: (id) => {
        sessions.set(id, { transport, server, identity, lastSeen: Date.now() });
      },
    });
    transport.onclose = () => {
      if (transport.sessionId) sessions.delete(transport.sessionId);
    };
    const server = deps.createMcpServer(identity);
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  }

  const httpServer = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      const status = err instanceof HttpError ? err.status : 500;
      const headers = err instanceof HttpError ? err.headers : {};
      if (status >= 500) console.error(`[mssql-mcp] HTTP ${req.method} ${req.url} failed:`, err);
      if (!res.headersSent) sendJson(res, status, { error: err instanceof Error ? err.message : String(err) }, headers);
      else res.end();
    });
  });
  httpServer.requestTimeout = 0; // SSE streams are long-lived
  httpServer.headersTimeout = 60_000;

  await new Promise<void>((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(port, host, () => resolve());
  });
  console.error(
    `MS SQL Server MCP Server listening on http://${host}:${port}${mcpPath} (auth: ${authType}${cfg.ui ? `, UI: http://${host}:${port}/ui` : ""}${metricsEnabled ? `, metrics: /metrics${metricsPublic ? " (public)" : ""}` : ""})`
  );
  return httpServer;
}
