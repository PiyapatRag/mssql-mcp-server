// ---------------------------------------------------------------------------
// Settings: config file + environment + CLI flags.
//
// This module is deliberately free of any runtime dependency on `mssql` (types
// only), so it can be loaded and unit-tested without a driver.
//
// Precedence (highest first):
//   1. CLI flags            (--server, --read-only, --transport, ...)
//   2. Config file          (--config / MSSQL_CONFIG, JSON with // comments)
//   3. Environment / .env   (MSSQL_* — the original, still fully supported)
//
// When the config file defines `connections`, those are the connections. When
// it does not (or there is no file), a single connection named "default" is
// built from the MSSQL_* environment variables, exactly as in 2.x.
// ---------------------------------------------------------------------------

import type { HookSettings } from "./hooks.js";
import type { MaskingSettings } from "./masking.js";
import * as fs from "fs";
import * as path from "path";
import { parseArgs } from "util";

export type AuthType =
  | "sql"
  | "ntlm"
  | "windows" // Windows integrated (SSPI/Kerberos) via the optional msnodesqlv8 driver
  | "entra-password"
  | "entra-token"
  | "entra-default"
  | "entra-interactive"
  | "entra-device-code"
  | "entra-managed-identity"
  | "entra-service-principal"
  | "entra-obo"; // HTTP transport only: exchange the caller's token On-Behalf-Of

export const AUTH_TYPES: AuthType[] = [
  "sql",
  "ntlm",
  "windows",
  "entra-password",
  "entra-token",
  "entra-default",
  "entra-interactive",
  "entra-device-code",
  "entra-managed-identity",
  "entra-service-principal",
  "entra-obo",
];

export interface AuthSettings {
  type: AuthType;
  user?: string;
  password?: string;
  domain?: string;
  token?: string;
  tenantId?: string;
  clientId?: string;
  clientSecret?: string;
  certificatePath?: string;
}

export interface SshSettings {
  host: string;
  port?: number;
  username: string;
  password?: string;
  privateKeyPath?: string;
  passphrase?: string;
  agent?: string;
}

export interface PolicySettings {
  /** If set, ONLY these objects may be read/written. Patterns: db.schema.table, schema.table, schema.*, *.table */
  allow?: string[];
  /** Objects that may never be referenced. Same pattern syntax as allow. */
  deny?: string[];
  /** Columns that may never be referenced (selected, filtered, joined on). Patterns: schema.table.column, *.column */
  denyColumns?: string[];
  /** Allow catalog views / system objects (sys.*, INFORMATION_SCHEMA.*) even when an allow-list is set. Default true. */
  allowSystemObjects?: boolean;
}

export type WriteConfirmation = "off" | "token" | "elicit";

// Keys of mssql's sql.ISOLATION_LEVEL.
const ISOLATION_LEVELS = ["READ_UNCOMMITTED", "READ_COMMITTED", "REPEATABLE_READ", "SERIALIZABLE", "SNAPSHOT"] as const;
export type IsolationLevel = (typeof ISOLATION_LEVELS)[number];

/** Case-insensitive, spaces or underscores: "read uncommitted" -> READ_UNCOMMITTED. Undefined when not a level. */
export function parseIsolationLevel(v: unknown): IsolationLevel | undefined {
  const key = String(v).trim().toUpperCase().replace(/[\s_]+/g, "_");
  return ISOLATION_LEVELS.find((l) => l === key);
}

export interface ConnectionSettings {
  description?: string;
  connectionString?: string;
  server?: string;
  instance?: string;
  port?: number;
  database?: string;
  auth?: AuthSettings;
  // Shorthands (folded into auth when auth is absent)
  user?: string;
  password?: string;
  domain?: string;
  encrypt?: boolean;
  trustServerCertificate?: boolean;
  applicationIntent?: "ReadOnly" | "ReadWrite";
  multiSubnetFailover?: boolean;
  requestTimeout?: number;
  connectTimeout?: number;
  poolMax?: number;
  /** Isolation level of every query on the connection (see parseIsolationLevel). Default READ COMMITTED. */
  isolationLevel?: string;
  /** SET LOCK_TIMEOUT in ms for mssql_query and mssql_sample_data. 0 = fail at once, -1 = wait forever (default). */
  lockTimeout?: number;
  appName?: string;
  readOnly?: boolean;
  allowedProcedures?: string[];
  allowedDatabases?: string[];
  policy?: PolicySettings;
  sessionContext?: Record<string, string | number | boolean>;
  writeConfirmation?: WriteConfirmation;
  ssh?: SshSettings;
}

export interface ToolFilterSettings {
  enabled?: string[];
  disabled?: string[];
}

export interface RoleSettings {
  description?: string;
  /** Connection names this role may use. Omitted = all. */
  connections?: string[];
  /** Force read-only (a role can only tighten, never loosen, a connection). */
  readOnly?: boolean;
  tools?: ToolFilterSettings;
  policy?: PolicySettings;
  allowedDatabases?: string[];
  /** Extra session-context keys; values may use ${claim:name} on the HTTP transport. */
  sessionContext?: Record<string, string | number | boolean>;
}

export type CustomParamType =
  | "string"
  | "nvarchar"
  | "int"
  | "bigint"
  | "decimal"
  | "float"
  | "bit"
  | "boolean"
  | "date"
  | "datetime"
  | "datetime2"
  | "uniqueidentifier";

export interface CustomToolParam {
  name: string;
  type: CustomParamType;
  description?: string;
  required?: boolean;
  default?: string | number | boolean | null;
}

export interface CustomToolSettings {
  name: string;
  description: string;
  connection?: string;
  database?: string;
  sql: string;
  parameters?: CustomToolParam[];
  maxRows?: number;
}

export interface HttpTokenSettings {
  /** Plain token (prefer sha256 in files that may be shared). */
  token?: string;
  /** Hex SHA-256 of the token. */
  sha256?: string;
  role?: string;
  name?: string;
}

export interface HttpAuthSettings {
  type: "none" | "bearer" | "jwt";
  tokens?: HttpTokenSettings[];
  // JWT
  jwksUri?: string;
  issuer?: string;
  audience?: string | string[];
  /** HS256 shared secret (alternative to jwksUri). */
  secret?: string;
  algorithms?: string[];
  roleClaim?: string;
  roleMap?: Record<string, string>;
  defaultRole?: string;
  userClaim?: string;
  requiredScopes?: string[];
  /** RFC 9728 protected-resource metadata advertised at /.well-known/oauth-protected-resource */
  resourceMetadata?: {
    resource?: string;
    authorizationServers?: string[];
    scopesSupported?: string[];
  };
  /** Entra On-Behalf-Of: connections with auth.type "entra-obo" exchange the caller's token. */
  obo?: {
    tenantId: string;
    clientId: string;
    clientSecret?: string;
    certificatePath?: string;
  };
}

export interface HttpSettings {
  host?: string;
  port?: number;
  path?: string;
  auth?: HttpAuthSettings;
  allowedOrigins?: string[];
  allowedHosts?: string[];
  /** Expose Prometheus metrics at /metrics. true = behind the same auth; {public:true} = unauthenticated. */
  metrics?: boolean | { public?: boolean };
  /** Serve the built-in web UI at /ui (behind the same auth). */
  ui?: boolean;
  /** Required to bind a non-loopback address with auth.type "none". */
  allowInsecureNoAuth?: boolean;
  sessionIdleSeconds?: number;
}

export interface AuditSettings {
  enabled?: boolean;
  file?: string;
  maxBytes?: number;
  maxFiles?: number;
  logQueryText?: boolean;
}

export interface ServerSettings {
  defaultConnection?: string;
  connections?: Record<string, ConnectionSettings>;
  roles?: Record<string, RoleSettings>;
  /** Active role on the stdio transport (HTTP derives it per caller). */
  role?: string;
  tools?: ToolFilterSettings;
  customTools?: CustomToolSettings[];
  audit?: AuditSettings;
  export?: { dir?: string; maxRows?: number };
  /** Extra checks around tools that run SQL or return table data (see hooks.ts). They can only tighten access. */
  hooks?: {
    pre?: HookSettings;
    post?: HookSettings;
    /** Tool-name patterns that need the user's approval on every call (MCP elicitation). */
    askUser?: string[];
  };
  /** Hide personal data and secrets in results and logs (see masking.ts). `true` in a file means defaults. */
  masking?: MaskingSettings;
  jobs?: { maxConcurrent?: number; ttlSeconds?: number; maxRows?: number };
  transport?: "stdio" | "http";
  http?: HttpSettings;
  telemetry?: { tracing?: boolean; serviceName?: string };
  verboseErrors?: boolean;
  instructions?: string;
}

export interface CliOptions {
  config?: string;
  envFile?: string;
  connectionString?: string;
  server?: string;
  port?: number;
  database?: string;
  user?: string;
  auth?: string;
  readOnly?: boolean;
  transport?: "stdio" | "http";
  host?: string;
  httpPort?: number;
  role?: string;
  enableTools?: string[];
  disableTools?: string[];
  auditFile?: string;
  exportDir?: string;
  help?: boolean;
  version?: boolean;
  printConfig?: boolean;
  checkConfig?: boolean;
  watchConfig?: boolean;
}

export interface LoadedSettings {
  settings: ServerSettings;
  configPath: string | null;
  cli: CliOptions;
  warnings: string[];
}

export const HELP_TEXT = `mssql-mcp-server — secure MCP server for Microsoft SQL Server

Usage: mssql-mcp-server [options]

Configuration
  --config <file>             JSON config file (also MSSQL_CONFIG). Supports // comments,
                              \${env:NAME}, \${env:NAME:-default} and \${file:/path} secrets.
  --env-file <file>           Load MSSQL_* variables from this .env file first.
  --watch-config              Reload the config file when it changes (connections, roles,
                              policies, custom tools). Clients get tools/list_changed.
  --print-config              Print the effective configuration (secrets redacted) and exit.
  --check-config              Validate configuration, test every connection, and exit.

Single connection (when the config file has no "connections")
  --connection-string <str>   ADO-style connection string (also MSSQL_CONNECTION_STRING).
  --server <host[\\instance]>  Server host, optionally with a named instance.
  --port <n>                  TCP port (omit for a named instance).
  --database <name>           Default database.
  --user <name>               Login name. Passwords are never accepted on the command
                              line (they would show in the process list): use
                              MSSQL_PASSWORD, MSSQL_PASSWORD_FILE or the config file.
  --auth <type>               sql | ntlm | windows | entra-password | entra-token |
                              entra-default | entra-interactive | entra-device-code |
                              entra-managed-identity | entra-service-principal

Mode and access
  --read-only                 Force read-only mode on every connection (default).
  --write                     Allow writes (server-level statements stay blocked).
  --role <name>               Active role from the config file (stdio transport).
  --enable-tools <list>       Comma-separated tool names/patterns to expose (e.g. "mssql_query,mssql_get_*").
  --disable-tools <list>      Comma-separated tool names/patterns to hide and refuse.
  --audit-file <path>         Also append the audit trail (JSON lines) to this file.
  --export-dir <dir>          Enable mssql_export_query, writing files only under <dir>.

Transport
  --transport <stdio|http>    Default stdio. http serves Streamable HTTP MCP.
  --host <addr>               HTTP bind address (default 127.0.0.1).
  --http-port <n>             HTTP port (default 3000).

  --help, -h                  Show this help.
  --version, -v               Show the version.
`;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function truthy(v: string | undefined): boolean | undefined {
  if (v === undefined || v.trim() === "") return undefined;
  const s = v.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(s)) return true;
  if (["0", "false", "no", "off"].includes(s)) return false;
  return undefined;
}

function intOrUndefined(v: string | undefined, name: string, warnings: string[]): number | undefined {
  if (v === undefined || v.trim() === "") return undefined;
  const n = Number(v);
  if (!Number.isFinite(n)) {
    warnings.push(`${name}='${v}' is not a number; ignored.`);
    return undefined;
  }
  return Math.trunc(n);
}

function listOrUndefined(v: string | undefined): string[] | undefined {
  if (v === undefined) return undefined;
  const items = v
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return items.length > 0 ? items : undefined;
}

/** Read NAME, or the contents of the file named by NAME_FILE (Docker / Kubernetes secrets). */
export function envOrFile(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const direct = env[name];
  if (direct !== undefined && direct !== "") return direct;
  const file = env[`${name}_FILE`];
  if (file) {
    try {
      return fs.readFileSync(file, "utf8").replace(/\r?\n$/, "");
    } catch (err) {
      throw new Error(`${name}_FILE points to '${file}', which could not be read: ${(err as Error).message}`);
    }
  }
  return undefined;
}

/** Strip // and /* *\/ comments from JSON text without touching string contents. */
export function stripJsonComments(text: string): string {
  let out = "";
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (ch === "\\") {
        out += next ?? "";
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  // Allow trailing commas, a common hand-editing slip.
  return out.replace(/,(\s*[}\]])/g, "$1");
}

/**
 * Resolve ${env:NAME}, ${env:NAME:-default} and ${file:/path} references in
 * every string of a parsed config. ${claim:...} is left for the HTTP layer.
 * Secrets thus live in the environment or in mounted secret files rather than
 * in the config file itself.
 */
export function interpolateSecrets<T>(value: T, env: NodeJS.ProcessEnv, baseDir: string, trail = "$"): T {
  if (typeof value === "string") {
    const replaced = value.replace(/\$\{(env|file):([^}]*)\}/g, (_m, kind: string, ref: string) => {
      if (kind === "env") {
        const [name, ...rest] = ref.split(":-");
        const fallback = rest.length > 0 ? rest.join(":-") : undefined;
        const v = env[name.trim()];
        if (v !== undefined && v !== "") return v;
        if (fallback !== undefined) return fallback;
        throw new Error(`Config ${trail}: environment variable '${name.trim()}' is not set (\${env:${ref}}).`);
      }
      const file = path.isAbsolute(ref.trim()) ? ref.trim() : path.join(baseDir, ref.trim());
      try {
        return fs.readFileSync(file, "utf8").replace(/\r?\n$/, "");
      } catch (err) {
        throw new Error(`Config ${trail}: secret file '${file}' could not be read: ${(err as Error).message}`);
      }
    });
    return replaced as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map((v, i) => interpolateSecrets(v, env, baseDir, `${trail}[${i}]`)) as unknown as T;
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = interpolateSecrets(v, env, baseDir, `${trail}.${k}`);
    }
    return out as T;
  }
  return value;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

export function parseCli(argv: string[]): CliOptions {
  if (argv.some((a) => a === "--password" || a.startsWith("--password="))) {
    throw new Error(
      "--password is not accepted: command-line arguments are visible to every user in the process list. " +
        "Use MSSQL_PASSWORD, MSSQL_PASSWORD_FILE, or a ${file:...}/${env:...} reference in the config file."
    );
  }
  const { values } = parseArgs({
    args: argv,
    allowPositionals: false,
    strict: true,
    options: {
      config: { type: "string" },
      "env-file": { type: "string" },
      "connection-string": { type: "string" },
      server: { type: "string" },
      port: { type: "string" },
      database: { type: "string" },
      user: { type: "string" },
      auth: { type: "string" },
      "read-only": { type: "boolean" },
      write: { type: "boolean" },
      transport: { type: "string" },
      host: { type: "string" },
      "http-port": { type: "string" },
      role: { type: "string" },
      "enable-tools": { type: "string" },
      "disable-tools": { type: "string" },
      "audit-file": { type: "string" },
      "export-dir": { type: "string" },
      "print-config": { type: "boolean" },
      "check-config": { type: "boolean" },
      "watch-config": { type: "boolean" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean", short: "v" },
    },
  });

  if (values["read-only"] && values.write) {
    throw new Error("--read-only and --write are mutually exclusive.");
  }
  const transport = values.transport as string | undefined;
  if (transport !== undefined && transport !== "stdio" && transport !== "http") {
    throw new Error(`--transport must be 'stdio' or 'http' (got '${transport}').`);
  }
  const num = (v: string | undefined, flag: string): number | undefined => {
    if (v === undefined) return undefined;
    const n = Number(v);
    if (!Number.isInteger(n) || n <= 0 || n > 65535) throw new Error(`${flag} must be a port number (got '${v}').`);
    return n;
  };
  if (values.auth !== undefined && !AUTH_TYPES.includes(values.auth as AuthType)) {
    throw new Error(`--auth must be one of: ${AUTH_TYPES.join(", ")}.`);
  }

  return {
    config: values.config as string | undefined,
    envFile: values["env-file"] as string | undefined,
    connectionString: values["connection-string"] as string | undefined,
    server: values.server as string | undefined,
    port: num(values.port as string | undefined, "--port"),
    database: values.database as string | undefined,
    user: values.user as string | undefined,
    auth: values.auth as string | undefined,
    readOnly: values["read-only"] ? true : values.write ? false : undefined,
    transport: transport as "stdio" | "http" | undefined,
    host: values.host as string | undefined,
    httpPort: num(values["http-port"] as string | undefined, "--http-port"),
    role: values.role as string | undefined,
    enableTools: listOrUndefined(values["enable-tools"] as string | undefined),
    disableTools: listOrUndefined(values["disable-tools"] as string | undefined),
    auditFile: values["audit-file"] as string | undefined,
    exportDir: values["export-dir"] as string | undefined,
    printConfig: Boolean(values["print-config"]),
    checkConfig: Boolean(values["check-config"]),
    watchConfig: Boolean(values["watch-config"]),
    help: Boolean(values.help),
    version: Boolean(values.version),
  };
}

// ---------------------------------------------------------------------------
// Environment → single "default" connection
// ---------------------------------------------------------------------------

export function connectionFromEnv(env: NodeJS.ProcessEnv, warnings: string[]): ConnectionSettings {
  const conn: ConnectionSettings = {};
  const cs = envOrFile(env, "MSSQL_CONNECTION_STRING");
  if (cs) conn.connectionString = cs;

  if (env.MSSQL_SERVER) conn.server = env.MSSQL_SERVER;
  if (env.MSSQL_INSTANCE) conn.instance = env.MSSQL_INSTANCE;
  const port = intOrUndefined(env.MSSQL_PORT, "MSSQL_PORT", warnings);
  if (port !== undefined) conn.port = port;
  if (env.MSSQL_DATABASE) conn.database = env.MSSQL_DATABASE;

  const authType = env.MSSQL_AUTH?.trim().toLowerCase() as AuthType | undefined;
  if (authType && !AUTH_TYPES.includes(authType)) {
    throw new Error(`MSSQL_AUTH='${env.MSSQL_AUTH}' is not one of: ${AUTH_TYPES.join(", ")}.`);
  }
  const user = env.MSSQL_USER;
  const password = envOrFile(env, "MSSQL_PASSWORD");
  const domain = env.MSSQL_DOMAIN;
  const resolvedType: AuthType | undefined = authType ?? (domain ? "ntlm" : user || password ? "sql" : undefined);
  if (resolvedType) {
    conn.auth = {
      type: resolvedType,
      user,
      password,
      domain,
      token: envOrFile(env, "MSSQL_ACCESS_TOKEN"),
      tenantId: env.MSSQL_TENANT_ID,
      clientId: env.MSSQL_CLIENT_ID,
      clientSecret: envOrFile(env, "MSSQL_CLIENT_SECRET"),
      certificatePath: env.MSSQL_CLIENT_CERTIFICATE_PATH,
    };
  }

  const encrypt = truthy(env.MSSQL_ENCRYPT);
  if (encrypt !== undefined) conn.encrypt = encrypt;
  const trust = truthy(env.MSSQL_TRUST_CERT);
  if (trust !== undefined) conn.trustServerCertificate = trust;
  if (env.MSSQL_APPLICATION_INTENT) {
    const intent = env.MSSQL_APPLICATION_INTENT.trim().toLowerCase();
    if (intent === "readonly") conn.applicationIntent = "ReadOnly";
    else if (intent === "readwrite") conn.applicationIntent = "ReadWrite";
    else warnings.push(`MSSQL_APPLICATION_INTENT='${env.MSSQL_APPLICATION_INTENT}' must be ReadOnly or ReadWrite; ignored.`);
  }
  const msf = truthy(env.MSSQL_MULTI_SUBNET_FAILOVER);
  if (msf !== undefined) conn.multiSubnetFailover = msf;
  const rt = intOrUndefined(env.MSSQL_REQUEST_TIMEOUT, "MSSQL_REQUEST_TIMEOUT", warnings);
  if (rt !== undefined) conn.requestTimeout = rt;
  const ct = intOrUndefined(env.MSSQL_CONNECT_TIMEOUT, "MSSQL_CONNECT_TIMEOUT", warnings);
  if (ct !== undefined) conn.connectTimeout = ct;
  const pm = intOrUndefined(env.MSSQL_POOL_MAX, "MSSQL_POOL_MAX", warnings);
  if (pm !== undefined) conn.poolMax = pm;
  // Bad values for these two are errors (validateSettings), not warnings:
  // ignoring them would silently drop the protection they were set for.
  if (env.MSSQL_ISOLATION_LEVEL?.trim()) conn.isolationLevel = env.MSSQL_ISOLATION_LEVEL;
  if (env.MSSQL_LOCK_TIMEOUT?.trim()) conn.lockTimeout = Number(env.MSSQL_LOCK_TIMEOUT);
  if (env.MSSQL_APP_NAME) conn.appName = env.MSSQL_APP_NAME;

  // Read-only is the default; only a literal "false" disables it (as in 2.x).
  conn.readOnly = (env.MSSQL_READ_ONLY ?? "true").trim().toLowerCase() !== "false";
  const procs = listOrUndefined(env.MSSQL_ALLOWED_PROCEDURES);
  if (procs) conn.allowedProcedures = procs;
  const dbs = listOrUndefined(env.MSSQL_ALLOWED_DATABASES);
  if (dbs) conn.allowedDatabases = dbs;
  const wc = env.MSSQL_WRITE_CONFIRMATION?.trim().toLowerCase();
  if (wc) {
    if (wc === "off" || wc === "token" || wc === "elicit") conn.writeConfirmation = wc;
    else warnings.push(`MSSQL_WRITE_CONFIRMATION='${wc}' must be off, token or elicit; ignored.`);
  }

  const allow = listOrUndefined(env.MSSQL_ALLOW_OBJECTS);
  const deny = listOrUndefined(env.MSSQL_DENY_OBJECTS);
  const denyColumns = listOrUndefined(env.MSSQL_DENY_COLUMNS);
  if (allow || deny || denyColumns) conn.policy = { allow, deny, denyColumns };

  if (env.MSSQL_SESSION_CONTEXT) {
    try {
      const parsed = JSON.parse(env.MSSQL_SESSION_CONTEXT);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("must be a JSON object");
      conn.sessionContext = parsed;
    } catch (err) {
      throw new Error(`MSSQL_SESSION_CONTEXT must be a JSON object of key/value pairs: ${(err as Error).message}`);
    }
  }

  if (env.MSSQL_SSH_HOST) {
    conn.ssh = {
      host: env.MSSQL_SSH_HOST,
      port: intOrUndefined(env.MSSQL_SSH_PORT, "MSSQL_SSH_PORT", warnings),
      username: env.MSSQL_SSH_USER ?? "",
      password: envOrFile(env, "MSSQL_SSH_PASSWORD"),
      privateKeyPath: env.MSSQL_SSH_KEY,
      passphrase: envOrFile(env, "MSSQL_SSH_PASSPHRASE"),
      agent: env.MSSQL_SSH_AGENT,
    };
  }
  return conn;
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

const NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const TOOL_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * The role definition named `name`, or undefined. An own-property lookup: a
 * plain `roles[name]` also finds Object.prototype members, so a token whose
 * role claim is "constructor" or "__proto__" resolved to an empty — and
 * therefore unrestricted — "role".
 */
export function lookupRole(s: ServerSettings, name: string | null | undefined): RoleSettings | undefined {
  if (!name || !s.roles || !Object.prototype.hasOwnProperty.call(s.roles, name)) return undefined;
  return s.roles[name];
}

/** True when the configuration defines at least one role. */
export function hasRoles(s: ServerSettings): boolean {
  return Boolean(s.roles && Object.keys(s.roles).length > 0);
}

/** A typo here would show data that was meant to be hidden, so every key is checked. */
function validateMasking(s: ServerSettings, isTextList: (v: unknown) => v is string[]): string[] {
  const m: unknown = s.masking;
  if (m === undefined) return [];
  if (m === null || typeof m !== "object" || Array.isArray(m)) return ["masking must be true, false or an object."];
  const errors: string[] = [];
  for (const [key, value] of Object.entries(m)) {
    if (key === "enabled") {
      if (typeof value !== "boolean") errors.push("masking.enabled must be true or false.");
    } else if (key === "piiColumns" || key === "secretColumns" || key === "ignoreColumns") {
      if (!isTextList(value)) errors.push(`masking.${key} must be a list of column names.`);
      else for (const c of value) if (/[.\[\]]/.test(c)) errors.push(`masking.${key}: '${c}' must be a column name only, without table or brackets.`);
    } else if (key === "showTo") {
      if (value === null || typeof value !== "object" || Array.isArray(value)) {
        errors.push("masking.showTo must be an object with pii and/or secrets.");
        continue;
      }
      for (const [kind, who] of Object.entries(value)) {
        if (kind !== "pii" && kind !== "secrets") errors.push(`masking.showTo.${kind} is not a known setting (use pii or secrets).`);
        else if (!isTextList(who)) errors.push(`masking.showTo.${kind} must be a list of "role:<name>" or "user:<name>".`);
        else {
          for (const e of who) {
            if (!/^(?:role|user):\S/.test(e)) errors.push(`masking.showTo.${kind}: '${e}' must start with role: or user:.`);
            else if (e.startsWith("role:") && !lookupRole(s, e.slice(5))) errors.push(`masking.showTo.${kind}: role '${e.slice(5)}' is not defined under "roles".`);
          }
        }
      }
    } else errors.push(`masking.${key} is not a known setting.`);
  }
  return errors;
}

export function validateSettings(s: ServerSettings): string[] {
  const errors: string[] = [];
  const conns = s.connections ?? {};
  const names = Object.keys(conns);
  if (names.length === 0) errors.push("No connections are configured.");
  for (const name of names) {
    if (!NAME_RE.test(name)) errors.push(`Connection name '${name}' must match ${NAME_RE}.`);
    const c = conns[name];
    if (!c || typeof c !== "object") {
      errors.push(`Connection '${name}' must be an object.`);
      continue;
    }
    if (c.auth && !AUTH_TYPES.includes(c.auth.type)) {
      errors.push(`Connection '${name}': auth.type '${c.auth.type}' is not one of ${AUTH_TYPES.join(", ")}.`);
    }
    if (c.writeConfirmation && !["off", "token", "elicit"].includes(c.writeConfirmation)) {
      errors.push(`Connection '${name}': writeConfirmation must be off, token or elicit.`);
    }
    if (c.isolationLevel !== undefined && !parseIsolationLevel(c.isolationLevel)) {
      errors.push(`Connection '${name}': isolationLevel '${c.isolationLevel}' is not one of ${ISOLATION_LEVELS.join(", ").replace(/_/g, " ")}.`);
    }
    // Interpolated into SET LOCK_TIMEOUT, so it must really be an integer.
    if (c.lockTimeout !== undefined && !(Number.isInteger(c.lockTimeout) && c.lockTimeout >= -1 && c.lockTimeout <= 2147483647)) {
      errors.push(`Connection '${name}': lockTimeout must be a whole number of milliseconds (>= -1).`);
    }
    if (c.ssh && (!c.ssh.host || !c.ssh.username)) {
      errors.push(`Connection '${name}': ssh needs host and username.`);
    }
  }
  if (s.defaultConnection && !conns[s.defaultConnection]) {
    errors.push(`defaultConnection '${s.defaultConnection}' is not a configured connection.`);
  }
  for (const [roleName, role] of Object.entries(s.roles ?? {})) {
    if (!NAME_RE.test(roleName)) errors.push(`Role name '${roleName}' must match ${NAME_RE}.`);
    for (const c of role.connections ?? []) {
      if (!conns[c]) errors.push(`Role '${roleName}' references unknown connection '${c}'.`);
    }
  }
  if (s.role && !(s.roles ?? {})[s.role]) errors.push(`Active role '${s.role}' is not defined under "roles".`);
  const seen = new Set<string>();
  for (const t of s.customTools ?? []) {
    if (!t || typeof t !== "object") {
      errors.push("customTools entries must be objects.");
      continue;
    }
    if (!TOOL_NAME_RE.test(t.name ?? "")) errors.push(`Custom tool name '${t.name}' must match ${TOOL_NAME_RE}.`);
    if (t.name?.startsWith("mssql_")) errors.push(`Custom tool '${t.name}': the mssql_ prefix is reserved for built-in tools.`);
    if (seen.has(t.name)) errors.push(`Custom tool '${t.name}' is defined twice.`);
    seen.add(t.name);
    if (!t.description) errors.push(`Custom tool '${t.name}' needs a description.`);
    if (typeof t.sql !== "string" || !t.sql.trim()) errors.push(`Custom tool '${t.name}' needs sql.`);
    if (t.connection && !conns[t.connection]) errors.push(`Custom tool '${t.name}' references unknown connection '${t.connection}'.`);
    for (const p of t.parameters ?? []) {
      if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(p.name ?? "")) {
        errors.push(`Custom tool '${t.name}': parameter name '${p.name}' is invalid.`);
      }
    }
  }
  // A mistyped hook must stop the server from starting, not leave it unguarded.
  const isTextList = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === "string" && x !== "");
  const hooks: unknown = s.hooks ?? {};
  if (typeof hooks !== "object" || Array.isArray(hooks)) errors.push("hooks must be an object.");
  else {
    for (const [key, value] of Object.entries(hooks as Record<string, unknown>)) {
      if (key === "askUser") {
        if (!isTextList(value)) errors.push("hooks.askUser must be a list of tool names.");
        continue;
      }
      if (key !== "pre" && key !== "post") {
        errors.push(`hooks.${key} is not a known setting (use pre, post or askUser).`);
        continue;
      }
      const h = value as Partial<HookSettings> | null;
      if (!isTextList(h?.command)) errors.push(`hooks.${key}.command must be a list: the program, then its arguments.`);
      if (h?.tools !== undefined && !isTextList(h.tools)) errors.push(`hooks.${key}.tools must be a list of tool names.`);
      if (h?.timeoutMs !== undefined && !(Number.isInteger(h.timeoutMs) && h.timeoutMs >= 100 && h.timeoutMs <= 600_000)) {
        errors.push(`hooks.${key}.timeoutMs must be a whole number from 100 to 600000.`);
      }
    }
  }
  errors.push(...validateMasking(s, isTextList));
  const auth = s.http?.auth;
  if (auth && !["none", "bearer", "jwt"].includes(auth.type)) errors.push(`http.auth.type must be none, bearer or jwt.`);
  if (auth?.type === "bearer" && !(auth.tokens && auth.tokens.length > 0)) {
    errors.push("http.auth.type 'bearer' needs at least one entry in http.auth.tokens.");
  }
  if (auth?.type === "jwt" && !auth.jwksUri && !auth.secret) {
    errors.push("http.auth.type 'jwt' needs jwksUri (RS*/ES*/PS*) or secret (HS256).");
  }
  // Without issuer and audience, ANY token the keys verify is accepted:
  // Microsoft Entra signs tokens for every tenant and application with the
  // same keys, so a JWKS URI alone would admit tokens minted for other apps.
  if (auth?.type === "jwt" && !auth.issuer) {
    errors.push("http.auth.type 'jwt' needs issuer (MSSQL_HTTP_JWT_ISSUER); without it a token from any issuer the keys verify is accepted.");
  }
  if (auth?.type === "jwt" && (!auth.audience || (Array.isArray(auth.audience) && auth.audience.length === 0))) {
    errors.push("http.auth.type 'jwt' needs audience (MSSQL_HTTP_JWT_AUDIENCE); without it a token issued for any other API is accepted.");
  }
  if (auth?.type === "jwt" && auth.algorithms) {
    const okAlgs = new Set(["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "HS256", "HS384", "HS512"]);
    for (const a of auth.algorithms) if (!okAlgs.has(a)) errors.push(`http.auth.algorithms: '${a}' is not supported.`);
    const symmetric = auth.algorithms.some((a) => a.startsWith("HS"));
    if (symmetric && auth.jwksUri) errors.push("http.auth.algorithms: HS* algorithms cannot be used with jwksUri.");
    if (!symmetric && auth.secret) errors.push("http.auth.algorithms: a secret needs an HS* algorithm.");
  }
  // A bearer token without a role would be unrestricted while every JWT must
  // carry a configured role; require an explicit role (or a defaultRole).
  if (auth?.type === "bearer" && hasRoles(s) && !auth.defaultRole && !s.role) {
    for (const [i, t] of (auth.tokens ?? []).entries()) {
      if (!t.role) errors.push(`http.auth.tokens['${t.name ?? i + 1}'] needs a role: roles are configured, and a token without one would be unrestricted.`);
    }
  }
  for (const r of [auth?.defaultRole, ...(auth?.tokens ?? []).map((t) => t.role), ...Object.values(auth?.roleMap ?? {})]) {
    if (r && !lookupRole(s, r)) errors.push(`http.auth refers to role '${r}', which is not defined under "roles".`);
  }
  return errors;
}

// ---------------------------------------------------------------------------
// Load everything
// ---------------------------------------------------------------------------

export function readConfigFile(file: string, env: NodeJS.ProcessEnv): ServerSettings {
  let raw: string;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (err) {
    throw new Error(`Config file '${file}' could not be read: ${(err as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripJsonComments(raw.replace(/^﻿/, "")));
  } catch (err) {
    throw new Error(`Config file '${file}' is not valid JSON: ${(err as Error).message}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Config file '${file}' must contain a JSON object.`);
  }
  return interpolateSecrets(parsed as ServerSettings, env, path.dirname(path.resolve(file)));
}

export function loadSettings(cli: CliOptions, env: NodeJS.ProcessEnv): LoadedSettings {
  const warnings: string[] = [];
  const configPath = cli.config ?? env.MSSQL_CONFIG ?? null;
  const fromFile: ServerSettings = configPath ? readConfigFile(configPath, env) : {};
  const settings: ServerSettings = { ...fromFile };

  // Connections: file wins; otherwise one "default" connection from env + CLI.
  if (!settings.connections || Object.keys(settings.connections).length === 0) {
    const conn = connectionFromEnv(env, warnings);
    if (cli.connectionString) conn.connectionString = cli.connectionString;
    if (cli.server) conn.server = cli.server;
    if (cli.port !== undefined) conn.port = cli.port;
    if (cli.database) conn.database = cli.database;
    if (cli.user || cli.auth) {
      conn.auth = {
        ...(conn.auth ?? { type: "sql" }),
        ...(cli.user ? { user: cli.user } : {}),
        ...(cli.auth ? { type: cli.auth as AuthType } : {}),
      };
    }
    settings.connections = { default: conn };
    settings.defaultConnection = "default";
  } else if (cli.connectionString || cli.server || cli.database || cli.user) {
    warnings.push("--connection-string/--server/--database/--user are ignored because the config file defines connections.");
  }
  if (!settings.defaultConnection) settings.defaultConnection = Object.keys(settings.connections)[0];

  if (cli.readOnly !== undefined) {
    for (const c of Object.values(settings.connections)) c.readOnly = cli.readOnly;
  }

  // Global tool filter: env, then CLI on top.
  const tools: ToolFilterSettings = { ...(settings.tools ?? {}) };
  const envEnabled = listOrUndefined(env.MSSQL_TOOLS_ENABLED);
  const envDisabled = listOrUndefined(env.MSSQL_TOOLS_DISABLED);
  if (envEnabled && !tools.enabled) tools.enabled = envEnabled;
  if (envDisabled) tools.disabled = [...(tools.disabled ?? []), ...envDisabled];
  if (cli.enableTools) tools.enabled = cli.enableTools;
  if (cli.disableTools) tools.disabled = [...(tools.disabled ?? []), ...cli.disableTools];
  settings.tools = tools;

  const askUser = listOrUndefined(env.MSSQL_ASK_USER);
  if (askUser && !settings.hooks?.askUser) settings.hooks = { ...settings.hooks, askUser };

  // Masking: `true`/`false` is shorthand; anything unexpected is left for validateSettings to refuse.
  const flag = env.MSSQL_MASKING?.trim().toLowerCase();
  const wanted: unknown = settings.masking ?? (flag ? (({ true: true, "1": true, false: false, "0": false }) as Record<string, boolean>)[flag] ?? flag : undefined);
  if (typeof wanted === "boolean") settings.masking = { enabled: wanted };
  else if (wanted !== undefined) settings.masking = wanted as MaskingSettings;
  const showPii = listOrUndefined(env.MSSQL_MASK_SHOW_PII);
  const showSecrets = listOrUndefined(env.MSSQL_MASK_SHOW_SECRETS);
  if ((showPii || showSecrets) && settings.masking === undefined) {
    throw new Error("MSSQL_MASK_SHOW_PII / MSSQL_MASK_SHOW_SECRETS are set but masking is off. Set MSSQL_MASKING=true (or false to turn it off on purpose).");
  }
  if ((showPii || showSecrets) && typeof settings.masking === "object" && settings.masking !== null) {
    const showTo = settings.masking.showTo;
    settings.masking = { ...settings.masking, showTo: { ...(showPii ? { pii: showPii } : {}), ...(showSecrets ? { secrets: showSecrets } : {}), ...showTo } };
  }

  // Audit
  const audit: AuditSettings = { ...(settings.audit ?? {}) };
  if (audit.enabled === undefined) audit.enabled = (env.MSSQL_AUDIT_LOG ?? "true").trim().toLowerCase() !== "false";
  if (!audit.file && env.MSSQL_AUDIT_FILE) audit.file = env.MSSQL_AUDIT_FILE;
  if (cli.auditFile) audit.file = cli.auditFile;
  if (audit.maxBytes === undefined) audit.maxBytes = intOrUndefined(env.MSSQL_AUDIT_MAX_BYTES, "MSSQL_AUDIT_MAX_BYTES", warnings);
  settings.audit = audit;

  // Export
  const exp = { ...(settings.export ?? {}) };
  if (!exp.dir && env.MSSQL_EXPORT_DIR) exp.dir = env.MSSQL_EXPORT_DIR;
  if (cli.exportDir) exp.dir = cli.exportDir;
  if (exp.maxRows === undefined) exp.maxRows = intOrUndefined(env.MSSQL_EXPORT_MAX_ROWS, "MSSQL_EXPORT_MAX_ROWS", warnings);
  settings.export = exp;

  // Transport + HTTP
  settings.transport = cli.transport ?? settings.transport ?? ((env.MSSQL_TRANSPORT as "stdio" | "http") || "stdio");
  const http: HttpSettings = { ...(settings.http ?? {}) };
  if (cli.host) http.host = cli.host;
  else if (!http.host && env.MSSQL_HTTP_HOST) http.host = env.MSSQL_HTTP_HOST;
  if (cli.httpPort) http.port = cli.httpPort;
  else if (!http.port && env.MSSQL_HTTP_PORT) http.port = intOrUndefined(env.MSSQL_HTTP_PORT, "MSSQL_HTTP_PORT", warnings);
  if (!http.auth) {
    const tokens = listOrUndefined(envOrFile(env, "MSSQL_HTTP_TOKENS"));
    if (tokens) http.auth = { type: "bearer", tokens: tokens.map((t, i) => ({ token: t, name: `token${i + 1}` })) };
    else if (env.MSSQL_HTTP_JWKS_URI || env.MSSQL_HTTP_JWT_SECRET) {
      http.auth = {
        type: "jwt",
        jwksUri: env.MSSQL_HTTP_JWKS_URI,
        secret: envOrFile(env, "MSSQL_HTTP_JWT_SECRET"),
        issuer: env.MSSQL_HTTP_JWT_ISSUER,
        audience: env.MSSQL_HTTP_JWT_AUDIENCE,
      };
    }
  }
  if (http.ui === undefined) http.ui = truthy(env.MSSQL_HTTP_UI);
  if (http.metrics === undefined) http.metrics = truthy(env.MSSQL_HTTP_METRICS);
  settings.http = http;

  if (cli.role) settings.role = cli.role;
  else if (!settings.role && env.MSSQL_ROLE) settings.role = env.MSSQL_ROLE;

  if (settings.verboseErrors === undefined) {
    settings.verboseErrors = (env.MSSQL_VERBOSE_ERRORS ?? "false").trim().toLowerCase() === "true";
  }
  const tracing = truthy(env.MSSQL_OTEL_TRACING);
  if (tracing !== undefined) settings.telemetry = { ...(settings.telemetry ?? {}), tracing };

  const errors = validateSettings(settings);
  if (errors.length > 0) throw new Error(`Invalid configuration:\n  - ${errors.join("\n  - ")}`);
  return { settings, configPath, cli, warnings };
}

/** Deep copy with secret-looking fields replaced, for --print-config and the web UI. */
export function redactSettings(s: ServerSettings): unknown {
  const SECRET_KEYS = /pass(word|phrase)?|secret|token|sha256|connectionString|key$/i;
  const walk = (v: unknown, key = ""): unknown => {
    if (typeof v === "string") return SECRET_KEYS.test(key) && v ? "***" : v;
    if (Array.isArray(v)) return v.map((x) => walk(x, key));
    if (v && typeof v === "object") {
      const o: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) o[k] = walk(x, k);
      return o;
    }
    return v;
  };
  return walk(s);
}
