#!/usr/bin/env node

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListResourceTemplatesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
  Tool,
} from "@modelcontextprotocol/sdk/types.js";
import sql from "mssql";
import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";
import { AsyncLocalStorage } from "async_hooks";
import {
  type AuthType,
  type CliOptions,
  type ConnectionSettings,
  type CustomToolSettings,
  type PolicySettings,
  type ServerSettings,
  type WriteConfirmation,
  HELP_TEXT,
  loadSettings,
  lookupRole,
  parseCli,
  parseIsolationLevel,
  redactSettings,
} from "./config.js";
import { runHook } from "./hooks.js";
import {
  classifyColumn,
  errorForLog,
  errorMayQuoteData,
  hiddenAs,
  hiddenKinds,
  hideLiterals,
  markCompileError,
  maskRow,
  maskValue,
  scrub,
  scrubResult,
  BOTH_KINDS,
  type Masker,
  type MaskKind,
} from "./masking.js";
import { describePlan, extractPlanReferences, type PlanReferences, type PlanSummary } from "./plan.js";
import { recordAuditMetric, recordToolCall, startToolSpan } from "./telemetry.js";

// ---------------------------------------------------------------------------
// .env loading (no external dependency)
//
// Credentials should live in a .env file instead of being hard-coded in the
// MCP client's JSON config. Search order (first file found wins):
//   1. The file pointed to by MSSQL_ENV_FILE (explicit override)
//   2. .env in the current working directory
//   3. .env in the project root (one level above build/)
// Variables already present in process.env are NEVER overridden, so the JSON
// config's "env" block still takes precedence when both are set.
// ---------------------------------------------------------------------------
function loadEnvFile(explicitFile?: string): void {
  const candidates = explicitFile
    ? [explicitFile]
    : [process.env.MSSQL_ENV_FILE, path.join(process.cwd(), ".env"), path.join(__dirname, "..", ".env")].filter(
        (p): p is string => !!p
      );

  for (const file of candidates) {
    let raw: string;
    try {
      raw = fs.readFileSync(file, "utf8");
    } catch (err) {
      if (explicitFile) throw new Error(`--env-file '${file}' could not be read: ${(err as Error).message}`);
      continue; // not found — try the next candidate
    }

    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq <= 0) continue;
      const key = trimmed.slice(0, eq).trim();
      let value = trimmed.slice(eq + 1).trim();
      // Strip surrounding quotes and trailing inline comments (unquoted values)
      if (
        (value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'"))
      ) {
        value = value.slice(1, -1);
      } else {
        const hash = value.indexOf(" #");
        if (hash >= 0) value = value.slice(0, hash).trim();
      }
      if (!(key in process.env)) {
        process.env[key] = value;
      }
    }

    console.error(`[mssql-mcp] Loaded environment from ${file}`);
    return; // only the first file found is loaded
  }
}

loadEnvFile();

// ---------------------------------------------------------------------------
// Runtime settings
//
// Settings come from (highest precedence first) CLI flags, an optional JSON
// config file, and the MSSQL_* environment — see src/config.ts. Without a
// config file the server behaves exactly as 2.x: one connection named
// "default" built from MSSQL_*.
//
// READ_ONLY below is only the legacy env default. Each connection carries its
// own mode (connection.readOnly, narrowed further by the caller's role), and
// every guard decision reads the mode of the connection the current call is
// using — see currentProfile().
// ---------------------------------------------------------------------------
const READ_ONLY = (process.env.MSSQL_READ_ONLY ?? "true").trim().toLowerCase() !== "false";

let SETTINGS: ServerSettings | null = null;
let SETTINGS_SOURCE: { configPath: string | null; cli: CliOptions } = { configPath: null, cli: {} };

function settings(): ServerSettings {
  if (!SETTINGS) {
    const loaded = loadSettings({}, process.env);
    SETTINGS = loaded.settings;
    for (const w of loaded.warnings) console.error(`[mssql-mcp] WARNING: ${w}`);
  }
  return SETTINGS;
}

function connectionNames(): string[] {
  return Object.keys(settings().connections ?? {});
}

// ---------------------------------------------------------------------------
// Per-call context
//
// Every tool call runs inside an AsyncLocalStorage context that names the
// connection profile, database, caller identity and cancellation signal. The
// pool lookup (getPool), the guard (readOnly / allowed procedures / policy)
// and the audit trail all read it, so a handler never has to thread a
// connection argument through by hand — and can never accidentally use a
// different connection than the one the guard checked.
// ---------------------------------------------------------------------------
interface Identity {
  role: string | null;
  user: string | null;
  /** Stable caller key (see HttpIdentity.principal); per-caller state is bound to it. */
  principal?: string | null;
  claims?: Record<string, unknown>;
  /** Raw bearer token, kept only for Entra On-Behalf-Of exchange. */
  token?: string;
  transport: "stdio" | "http";
}

interface CompiledPattern {
  db: string | null;
  schema: string | null;
  table: string | null;
  column: string | null;
  source: string;
}

interface CompiledPolicy {
  /** Every list must match (connection allow-list AND role allow-list). Empty = no allow restriction. */
  allowLists: CompiledPattern[][];
  deny: CompiledPattern[];
  denyColumns: CompiledPattern[];
  allowSystemObjects: boolean;
}

interface Profile {
  name: string;
  conn: ConnectionSettings;
  readOnly: boolean;
  allowedProcedures: Set<string>;
  allowedDatabases: string[] | null;
  policy: CompiledPolicy | null;
  sessionContext: Record<string, string | number | boolean> | null;
  writeConfirmation: WriteConfirmation;
  /** Distinguishes pools: connection name, plus the user for On-Behalf-Of. */
  poolKey: string;
}

interface CallContext {
  profile: Profile;
  database: string | null;
  identity: Identity;
  signal?: AbortSignal;
  server?: Server;
  toolName?: string;
  /** What this caller may not see (masking). One object per call, shared by derived contexts. */
  mask?: MaskState;
}

interface MaskState {
  hide: ReadonlySet<MaskKind>;
  /** Set once the running statement is known to touch hidden data: its errors may quote it. */
  sensitive: boolean;
}

const callContext = new AsyncLocalStorage<CallContext>();

const STDIO_IDENTITY: Identity = { role: null, user: null, transport: "stdio" };

function currentCtx(): CallContext {
  const ctx = callContext.getStore();
  if (ctx) return ctx;
  const identity = { ...STDIO_IDENTITY, role: settings().role ?? null };
  return { profile: resolveProfile(settings().defaultConnection ?? "default", identity), database: null, identity };
}

function currentProfile(): Profile {
  return currentCtx().profile;
}

function isReadOnly(): boolean {
  return currentProfile().readOnly;
}

// --- Object-policy patterns ---------------------------------------------------
// "db.schema.table", "schema.table", "schema.*", "*.table", "table" for
// objects; one more part for columns ("schema.table.column", "*.Ssn").
// Matching is case-insensitive; '*' matches any one part.
function compilePattern(source: string, kind: "object" | "column"): CompiledPattern {
  const parts = source.split(".").map((p) => p.trim().replace(/^\[|\]$/g, ""));
  const max = kind === "object" ? 3 : 4;
  if (parts.length === 0 || parts.length > max || parts.some((p) => p === "")) {
    throw new Error(`Invalid ${kind} pattern '${source}'.`);
  }
  const norm = (p: string | undefined) => (p === undefined || p === "*" ? null : p.toLowerCase());
  if (kind === "column") {
    const column = parts.pop()!;
    const [a, b, c] = parts;
    const table = parts.length === 0 ? undefined : parts.length === 1 ? a : parts.length === 2 ? b : c;
    const schema = parts.length === 2 ? a : parts.length === 3 ? b : undefined;
    const db = parts.length === 3 ? a : undefined;
    return { db: norm(db), schema: norm(schema), table: norm(table), column: norm(column), source };
  }
  const [a, b, c] = parts;
  if (parts.length === 1) return { db: null, schema: null, table: norm(a), column: null, source };
  if (parts.length === 2) return { db: null, schema: norm(a), table: norm(b), column: null, source };
  return { db: norm(a), schema: norm(b), table: norm(c), column: null, source };
}

function compilePolicy(p: PolicySettings | undefined | null): CompiledPolicy | null {
  if (!p) return null;
  const allow = p.allow && p.allow.length > 0 ? p.allow.map((s) => compilePattern(s, "object")) : null;
  const deny = (p.deny ?? []).map((s) => compilePattern(s, "object"));
  const denyColumns = (p.denyColumns ?? []).map((s) => compilePattern(s, "column"));
  if (!allow && deny.length === 0 && denyColumns.length === 0) return null;
  return { allowLists: allow ? [allow] : [], deny, denyColumns, allowSystemObjects: p.allowSystemObjects !== false };
}

// A role can only narrow a connection: deny lists union, and every allow-list
// (the connection's and the role's) must match an object independently.
function mergePolicies(a: CompiledPolicy | null, b: CompiledPolicy | null): CompiledPolicy | null {
  if (!a) return b;
  if (!b) return a;
  return {
    allowLists: [...a.allowLists, ...b.allowLists],
    deny: [...a.deny, ...b.deny],
    denyColumns: [...a.denyColumns, ...b.denyColumns],
    allowSystemObjects: a.allowSystemObjects && b.allowSystemObjects,
  };
}

function intersect(a: string[] | null, b: string[] | undefined): string[] | null {
  if (!b || b.length === 0) return a;
  if (!a) return [...b];
  const lb = new Set(b.map((x) => x.toLowerCase()));
  return a.filter((x) => lb.has(x.toLowerCase()));
}

// ${claim:name} in role/connection session-context values is filled from the
// HTTP caller's verified token claims — the hook that ties native SQL Server
// Row-Level Security to the authenticated MCP user.
function resolveSessionContext(
  values: Record<string, string | number | boolean> | undefined,
  identity: Identity
): Record<string, string | number | boolean> {
  const out: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(values ?? {})) {
    if (typeof v === "string" && /\$\{claim:[^}]+\}/.test(v)) {
      const whole = /^\$\{claim:([^}]+)\}$/.exec(v);
      if (whole) {
        const claim = identity.claims?.[whole[1]];
        if (claim === undefined || claim === null) {
          throw new Error(`Session context '${k}' needs token claim '${whole[1]}', which the caller's token does not carry.`);
        }
        out[k] = typeof claim === "number" || typeof claim === "boolean" ? claim : String(claim);
      } else {
        out[k] = v.replace(/\$\{claim:([^}]+)\}/g, (_m, name: string) => {
          const claim = identity.claims?.[name];
          if (claim === undefined || claim === null) {
            throw new Error(`Session context '${k}' needs token claim '${name}', which the caller's token does not carry.`);
          }
          return String(claim);
        });
      }
    } else {
      out[k] = v;
    }
  }
  return out;
}

const PROFILE_CACHE = new Map<string, Profile>();

// Session context lives on the physical connection and survives its return to
// the pool. Every request of a profile with a session context re-sets ALL of
// its keys, so connections are only shared between profiles that set the same
// key set; profiles without a session context get pools of their own and can
// never inherit another caller's values (for example another tenant's id that
// a Row-Level Security policy reads).
function poolKeyFor(connectionName: string, oboUser: string, sessionContext: Record<string, unknown>): string {
  const keys = Object.keys(sessionContext).sort();
  const ctxPart = keys.length > 0 ? `#ctx:${crypto.createHash("sha256").update(JSON.stringify(keys)).digest("hex").slice(0, 12)}` : "";
  return `${connectionName}${oboUser ? `#obo:${oboUser}` : ""}${ctxPart}`;
}

/** The key per-caller state is bound to: the stable principal, else the display name. */
function callerKeyOf(identity: Identity): string {
  return identity.principal ?? identity.user ?? (identity.transport === "stdio" ? "local" : "anonymous");
}

function resolveProfile(connectionName: string, identity: Identity): Profile {
  const s = settings();
  const conn = (s.connections ?? {})[connectionName];
  if (!conn) {
    throw new Error(`Unknown connection '${connectionName}'. Available: ${connectionNames().join(", ")}.`);
  }
  const role = lookupRole(s, identity.role);
  if (identity.role && !role) throw new Error(`Unknown role '${identity.role}'.`);
  if (role?.connections && !role.connections.includes(connectionName)) {
    throw new Error(`Role '${identity.role}' may not use connection '${connectionName}'.`);
  }
  // On-Behalf-Of pools log in AS the caller, so they are keyed by the stable
  // principal, never by a display name two callers could share.
  const callerKey = callerKeyOf(identity);
  const oboUser = conn.auth?.type === "entra-obo" ? callerKey : "";
  const hasClaims = /\$\{claim:/.test(JSON.stringify({ a: conn.sessionContext ?? {}, b: role?.sessionContext ?? {} }));
  const cacheKey = `${connectionName}|${identity.role ?? ""}|${oboUser}|${hasClaims ? callerKey : ""}`;
  const cached = PROFILE_CACHE.get(cacheKey);
  if (cached && !hasClaims) return cached;

  const sessionContext = {
    ...resolveSessionContext(conn.sessionContext, identity),
    ...resolveSessionContext(role?.sessionContext, identity),
  };
  const profile: Profile = {
    name: connectionName,
    conn,
    readOnly: conn.readOnly !== false || role?.readOnly === true,
    allowedProcedures: new Set((conn.allowedProcedures ?? []).map(normalizeProcName)),
    allowedDatabases: intersect(conn.allowedDatabases && conn.allowedDatabases.length > 0 ? [...conn.allowedDatabases] : null, role?.allowedDatabases),
    policy: mergePolicies(compilePolicy(conn.policy), compilePolicy(role?.policy)),
    sessionContext: Object.keys(sessionContext).length > 0 ? sessionContext : null,
    writeConfirmation: conn.writeConfirmation ?? "off",
    poolKey: poolKeyFor(connectionName, oboUser, sessionContext),
  };
  if (!hasClaims) PROFILE_CACHE.set(cacheKey, profile);
  return profile;
}

// ---------------------------------------------------------------------------
// Audit logging
//
// Every tool invocation is logged to STDERR as a single JSON line. stdout is
// the MCP transport and must never be written to; stderr is what the MCP
// client captures into its server log, so that is the audit sink. Optionally
// (audit.file / MSSQL_AUDIT_FILE / --audit-file) the same lines are also
// appended to a file the server owns, with size-based rotation, so the trail
// survives the client discarding its log.
//
// Query text is truncated and can be disabled entirely (MSSQL_AUDIT_LOG=false)
// because a query may embed sensitive literals in its WHERE clause.
// ---------------------------------------------------------------------------
const AUDIT_LOG = (process.env.MSSQL_AUDIT_LOG ?? "true").trim().toLowerCase() !== "false";
const AUDIT_QUERY_MAX_CHARS = 500;
const RECENT_AUDIT: Array<Record<string, unknown>> = [];
const RECENT_AUDIT_MAX = 200;

function truncateForLog(text: string, max = AUDIT_QUERY_MAX_CHARS): string {
  const oneLine = (maskingOn() ? hideLiterals(text) : text).replace(/\s+/g, " ").trim();
  return oneLine.length > max ? `${oneLine.slice(0, max)}…[+${oneLine.length - max} chars]` : oneLine;
}

function rotateAuditFile(file: string, maxFiles: number): void {
  for (let i = maxFiles - 1; i >= 1; i--) {
    const from = `${file}.${i}`;
    if (fs.existsSync(from)) fs.renameSync(from, `${file}.${i + 1}`);
  }
  fs.renameSync(file, `${file}.1`);
}

function writeAuditFile(line: string): void {
  const audit = settings().audit ?? {};
  if (!audit.file) return;
  try {
    const max = audit.maxBytes ?? 10 * 1024 * 1024;
    try {
      if (fs.statSync(audit.file).size + line.length > max) rotateAuditFile(audit.file, audit.maxFiles ?? 5);
    } catch {
      // file does not exist yet
    }
    fs.appendFileSync(audit.file, line + "\n", { encoding: "utf8", mode: 0o600 });
  } catch (err) {
    console.error(`[mssql-mcp] audit file write failed: ${(err as Error).message}`);
  }
}

/** Logs are masked for everyone, including callers in masking.showTo: a log has other readers. */
function maskingOn(): boolean {
  return SETTINGS?.masking !== undefined && SETTINGS.masking.enabled !== false;
}

function maskStateFor(identity: Identity): MaskState | undefined {
  const masking = settings().masking;
  if (!masking || masking.enabled === false) return undefined;
  const hide = hiddenKinds(masking, identity);
  return hide.size > 0 ? { hide, sensitive: false } : undefined;
}

function auditLog(entry: Record<string, unknown>): void {
  const audit = SETTINGS?.audit;
  const enabled = audit ? audit.enabled !== false : AUDIT_LOG;
  if (!enabled) return;
  try {
    const ctx = callContext.getStore();
    const full: Record<string, unknown> = {
      ts: new Date().toISOString(),
      ...entry,
      ...(ctx
        ? {
            connection: ctx.profile.name,
            ...(ctx.database ? { database: ctx.database } : {}),
            ...(ctx.identity.role ? { role: ctx.identity.role } : {}),
            ...(ctx.identity.user ? { user: ctx.identity.user } : {}),
            ...(ctx.identity.principal ? { principal: ctx.identity.principal } : {}),
          }
        : {}),
    };
    if (audit?.logQueryText === false && "query" in full) full.query = "[redacted]";
    if (maskingOn()) {
      for (const key of ["error", "reason"]) if (typeof full[key] === "string") full[key] = scrub(full[key] as string, BOTH_KINDS);
    }
    const line = JSON.stringify(full);
    console.error(`[mssql-mcp][audit] ${line}`);
    writeAuditFile(line);
    RECENT_AUDIT.push(full);
    if (RECENT_AUDIT.length > RECENT_AUDIT_MAX) RECENT_AUDIT.shift();
    recordAuditMetric(full);
  } catch {
    // Logging must never be the reason a request fails.
  }
}

// ---------------------------------------------------------------------------
// Error reporting
//
// Driver errors carry server name, procedure name, line numbers and fragments
// of the executed statement. Handing that back verbatim turns any failing
// query into a schema/structure oracle, so the client gets a first-line,
// length-capped message while the full error goes to the stderr log where the
// operator (not the caller) can read it. MSSQL_VERBOSE_ERRORS=true opts out.
// ---------------------------------------------------------------------------
const VERBOSE_ERRORS = (process.env.MSSQL_VERBOSE_ERRORS ?? "false").trim().toLowerCase() === "true";
const ERROR_MESSAGE_MAX_CHARS = 300;

function describeError(error: unknown, mask = callContext.getStore()?.mask): string {
  if (mask?.sensitive && errorMayQuoteData(error)) {
    const number = (error as { number?: unknown }).number;
    return `The statement failed${typeof number === "number" ? ` [SQL error ${number}]` : ""}. The message is hidden because the statement uses hidden columns.`;
  }
  const text = error instanceof Error ? error.message : String(error);
  const raw = mask ? scrub(text, mask.hide) : text;
  if (SETTINGS?.verboseErrors ?? VERBOSE_ERRORS) return raw;

  const firstLine = raw.split(/\r?\n/)[0].trim();
  const clipped =
    firstLine.length > ERROR_MESSAGE_MAX_CHARS
      ? `${firstLine.slice(0, ERROR_MESSAGE_MAX_CHARS)}… (truncated)`
      : firstLine;

  // The SQL Server error number is a stable, non-revealing identifier that
  // still lets the caller (and the operator reading the log) correlate.
  const number = (error as { number?: unknown } | null)?.number;
  return typeof number === "number" ? `${clipped} [SQL error ${number}]` : clipped;
}

// ---------------------------------------------------------------------------
// Numeric tool arguments arrive as untyped JSON. A non-numeric value used to
// pass straight through Math.floor() as NaN and reach the driver (or a TOP (n)
// interpolation) as "NaN". Coerce and clamp in one place instead; only a value
// that cannot be a number at all is rejected outright.
// ---------------------------------------------------------------------------
function coerceInt(
  value: unknown,
  name: string,
  opts: { min: number; max: number; fallback: number }
): number {
  if (value === undefined || value === null) return opts.fallback;

  const n =
    typeof value === "number"
      ? value
      : typeof value === "string" && value.trim() !== ""
      ? Number(value)
      : NaN;

  if (!Number.isFinite(n)) {
    throw new Error(`'${name}' must be a number (received ${JSON.stringify(value)}).`);
  }

  return Math.max(opts.min, Math.min(Math.trunc(n), opts.max));
}

// Statement-leading keywords that are permitted. This is an ALLOW-LIST:
// a query is accepted only if its first significant keyword is one of these.
// Allow-listing the read-only entry points avoids the false positives a
// blocklist suffers (e.g. columns/aliases named "Create", "Update",
// "CreatedDate") while still rejecting every write/DDL statement.
//
//   SELECT / WITH      -> plain read (or CTE that ends in a SELECT)
//   DECLARE            -> a batch that builds a @table variable / #temp result
//                         then SELECTs from it; only allowed if it never writes
//                         to a PERSISTENT table (checked by the static analyzer)
//   INSERT             -> a batch that fills a LOCAL #temp table / @table
//                         variable (e.g. INSERT INTO #t SELECT ...); only
//                         allowed if every write target is session-local
//   CREATE             -> only as CREATE TABLE #localtemp — a batch that
//                         creates a LOCAL #temp table, fills it, and reads it
//   EXEC / EXECUTE     -> runs a stored procedure; only allowed if (a) the proc
//                         is on the optional whitelist and (b) its definition
//                         does not write to a persistent table
const ALLOWED_LEADING_KEYWORDS = ["SELECT", "WITH", "DECLARE", "EXEC", "EXECUTE", "INSERT", "CREATE"];

// Entry points that may legitimately contain multiple statements (build a
// temp result, then SELECT from it). SELECT / WITH / EXEC stay single-statement.
const MULTI_STATEMENT_KEYWORDS = ["DECLARE", "INSERT", "CREATE"];

// One part of a procedure name: a bracketed identifier (with ]] escapes) or a
// regular identifier in any script.
const PROC_NAME_PART = String.raw`(?:\[(?:[^\]]|\]\])+\]|[\p{L}\p{M}_#@$][\p{L}\p{M}\p{N}_#@$]*)`;

// What may follow `EXEC <proc>`: a comma-separated parameter list and an
// optional WITH RECOMPILE, on literal-blanked text (a literal reads as '').
// Bare words other than NULL / DEFAULT are refused: callers can quote them.
const EXEC_ARGUMENT_VALUE = String.raw`(?:N?\s*''|[-+]?\$?(?:\d+(?:\.\d*)?|\.\d+)(?:E[-+]?\d+)?|0x[0-9A-F]*|@[\p{L}\p{M}\p{N}_@#$]+|NULL|DEFAULT)`;
const EXEC_ARGUMENT = String.raw`(?:@[\p{L}\p{M}\p{N}_@#$]+\s*=\s*)?${EXEC_ARGUMENT_VALUE}(?:\s+OUT(?:PUT)?)?`;
const EXEC_ARGUMENTS_RE = new RegExp(
  String.raw`^(?:\s+${EXEC_ARGUMENT}(?:\s*,\s*${EXEC_ARGUMENT})*)?(?:\s+WITH\s+RECOMPILE)?\s*;?\s*$`,
  "iu"
);

// Optional whitelist of stored procedures the EXEC path may call, supplied via
// the MSSQL_ALLOWED_PROCEDURES env var as a comma-separated list of
// (optionally schema-qualified) names, e.g. "dbo.GetReport,dbo.GetCustomer".
// If unset/empty, NO procedure may be executed (EXEC is effectively disabled).
// Names are compared case-insensitively, with surrounding [] brackets stripped.
function normalizeProcName(name: string): string {
  return name
    .split(".")
    .map((part) => part.trim().replace(/^\[|\]$/g, ""))
    .filter((part) => part.length > 0)
    .join(".")
    .toUpperCase();
}

const ALLOWED_PROCEDURES = new Set(
  (process.env.MSSQL_ALLOWED_PROCEDURES || "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .map(normalizeProcName)
);

// Strip SQL comments and string literals so neither can be used to hide a
// second statement, push a disallowed keyword to the front, or smuggle a
// table name past the static analyzer (e.g. a literal containing "INSERT INTO").
//
// This MUST be a single left-to-right pass, not "strip comments, then strip
// literals" as two independent regex passes. A comment-stripping pass that
// doesn't track quote state treats a `--` INSIDE a string literal as a real
// comment marker and blanks everything after it — including a stacked write
// statement the literal was hiding, e.g. `SELECT 'a--'; DELETE FROM Users`.
// Scanning once means a token that opens a string/identifier consumes its own
// closing delimiter before the scanner ever looks for a comment marker inside
// it, so an embedded `--` or `;` in a literal can never smuggle anything.
//
// The scanner must agree with SQL Server's own tokenizer on where every
// comment, literal and delimited identifier ENDS, or a quote character the
// engine sees as data can open a fake "literal" in the analyzer that hides a
// real statement. Two T-SQL rules a regex scanner got wrong:
//   - block comments NEST: `/* /* */ ' */ UPDATE t SET a = 1 --'` is a comment
//     up to the second `*/` for SQL Server, so the UPDATE runs;
//   - `]]` inside a bracketed identifier is an escaped `]`: `[x]]'] , 1 UPDATE
//     t SET a = 1 --'` is the identifier `x]'` followed by a real UPDATE.
// An unterminated comment, literal or identifier runs to the end of the text.
type SqlToken = { type: "comment" | "squote" | "dquote" | "bracket" | "text"; value: string };

function scanSql(text: string): SqlToken[] {
  const tokens: SqlToken[] = [];
  const n = text.length;
  let i = 0;
  let textStart = 0;
  const push = (type: SqlToken["type"], start: number, end: number) => {
    if (start > textStart) tokens.push({ type: "text", value: text.slice(textStart, start) });
    tokens.push({ type, value: text.slice(start, end) });
    textStart = end;
  };
  // Delimited token closed by `close`, where a doubled `close` is an escape.
  const delimited = (start: number, close: string): number => {
    let j = start + 1;
    while (j < n) {
      if (text[j] === close) {
        if (text[j + 1] === close) {
          j += 2;
          continue;
        }
        return j + 1;
      }
      j++;
    }
    return n;
  };
  while (i < n) {
    const c = text[i];
    const next = text[i + 1];
    if (c === "-" && next === "-") {
      let j = i + 2;
      while (j < n && text[j] !== "\n" && text[j] !== "\r") j++;
      push("comment", i, j);
      i = j;
    } else if (c === "/" && next === "*") {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (text[j] === "/" && text[j + 1] === "*") {
          depth++;
          j += 2;
        } else if (text[j] === "*" && text[j + 1] === "/") {
          depth--;
          j += 2;
        } else j++;
      }
      push("comment", i, j);
      i = j;
    } else if (c === "'") {
      const j = delimited(i, "'");
      push("squote", i, j);
      i = j;
    } else if (c === '"') {
      const j = delimited(i, '"');
      push("dquote", i, j);
      i = j;
    } else if (c === "[") {
      const j = delimited(i, "]");
      push("bracket", i, j);
      i = j;
    } else i++;
  }
  if (textStart < n) tokens.push({ type: "text", value: text.slice(textStart) });
  return tokens;
}

// Characters SQL Server's tokenizer treats as a separator between keywords but
// that JavaScript's \s does NOT match, so `KEYWORD​KEYWORD` would reach the
// analyzer as one token and slip past patterns like /BULK\s+INSERT/ or the
// leading-keyword allow-list, while SQL Server still parses it as two keywords
// and executes it. Confirmed live: `CREATE​LOGIN` and `DROP​DATABASE`
// ran despite the guard. These are zero-width / format / unusual-space code
// points; none belong inside a real SQL keyword. They are normalized to a plain
// space in the ANALYSIS copy only (the executed query is never rewritten), so
// the analyzer sees the same token boundaries the engine does — and only inside
// plain text, never inside string literals or quoted/bracketed identifiers,
// where such a code point could be legitimate data or part of a name.
//
// C0 control characters (U+0000\u2013U+001F) and DEL are included: SQL Server treats
// them as whitespace between tokens, but JavaScript's \s matches only tab, LF,
// VT, FF and CR among them, so `DROP\u0001DATABASE` or `SELECT 1 AS a
// INTO\u0001T` reached every pattern as a single token.
//
// The analysis copy is also NFKC-normalized. Under the default width-insensitive
// collations SQL Server resolves a full-width identifier such as
// `[\uFF58\uFF50\uFF3F\uFF43\uFF4D\uFF44\uFF53\uFF48\uFF45\uFF4C\uFF4C]` to the same object as its ASCII form, so the
// blocklist must compare the ASCII form.
const INVISIBLE_SEPARATORS =
  /[\u0000-\u0008\u000E-\u001F\u007F\u0085\u00A0\u180E\u1680\u2000-\u200D\u2028\u2029\u202F\u205F\u2060\u3000\uFEFF]/g;

function neutralizeSeparators(text: string): string {
  return text.replace(INVISIBLE_SEPARATORS, " ");
}

// Plain text for keyword/target analysis: separators neutralized and
// NFKC-folded. Delimiters that NFKC produces from full-width forms (［ ］ ＂ ＇)
// are not delimiters to SQL Server, so they must not become ones here.
function analysisText(text: string): string {
  return neutralizeSeparators(text.normalize("NFKC")).replace(/[[\]'"]/g, " ");
}

// Comments removed, everything else left verbatim (quotes included) — needed
// where a caller must see the original quoting, e.g. detecting a leading
// string/variable right after EXEC (dynamic SQL). Invisible separators in plain
// text are normalized so a zero-width space cannot hide the leading keyword.
function stripCommentsOnly(query: string): string {
  return scanSql(query)
    .map((t) => (t.type === "comment" ? " " : t.type === "text" ? neutralizeSeparators(t.value) : t.value))
    .join("");
}

// Fully sanitized for keyword/target analysis: comments removed, single-quoted
// literal content blanked, and double-quoted identifiers normalized to
// bracket form. The connection runs with QUOTED_IDENTIFIER ON (the
// tedious/SQL Server default), so `"Table"` is an OBJECT NAME, not a string
// literal — blanking it the way a real literal is blanked would erase the
// very table name the write-target checks below rely on, letting
// `UPDATE "Users" SET ...` or `DROP TABLE "Users"` slip past undetected.
function sanitizeForAnalysis(query: string): string {
  return scanSql(query)
    .map((t) => {
      if (t.type === "comment") return " ";
      if (t.type === "squote") return " '' ";
      if (t.type === "dquote") return `[${unescapeDelimited(t.value, '"').normalize("NFKC").replace(/]/g, "]]")}]`;
      if (t.type === "text") return analysisText(t.value); // collapse invisible separators, fold widths
      // Bracketed identifier — preserved, width-folded and re-escaped so a
      // folded ］ cannot close the identifier early.
      return `[${unescapeDelimited(t.value, "]").normalize("NFKC").replace(/]/g, "]]")}]`;
    })
    .join("");
}

/** Content of a delimited token without its delimiters, doubled closers unescaped. */
function unescapeDelimited(raw: string, close: string): string {
  const inner = raw.endsWith(close) && raw.length >= 2 ? raw.slice(1, -1) : raw.slice(1);
  return inner.split(close + close).join(close);
}

// The same analysis text with every bracketed identifier replaced by a neutral
// placeholder, for keyword scans: a column named [Drop] or "Commit" must not
// look like a statement.
function sanitizeForKeywordScan(query: string): string {
  return sanitizeForAnalysis(query).replace(/\[(?:[^\]]|\]\])*\]?/g, "[x]");
}

// Result of classifying a query's entry point.
type QueryClassification =
  | { kind: "read" } // SELECT / WITH / DECLARE-batch — validated by analyzer
  | { kind: "exec"; procName: string } // EXEC <proc> — needs definition check
  | { kind: "rejected"; reason: string };

// Names matching a SESSION-LOCAL temporary object: a #local temp table or an
// @table variable. Writes to these are session-scoped and never touch
// persistent data, so they are allowed. GLOBAL ##temp tables are visible to
// every session on the server and are therefore treated as persistent
// (##global is NEVER allowed as a write target).
//
// A BRACKETED name starting with @ — `[@evil]` — is an ordinary identifier,
// not a table variable: `SELECT 1 AS a INTO [@evil]` creates a persistent
// table. Only an unbracketed @name is a variable. (A bracketed #name is still
// a temporary table.)
function isTemporaryTarget(name: string): boolean {
  const t = name.trim();
  if (t.startsWith("@")) return true;
  const n = t.replace(/^\[/, "");
  return n.startsWith("#") && !n.startsWith("##");
}

/** Lower-cased name without brackets, for comparing a target with aliases and CTE names. */
function bareName(name: string): string {
  return name.trim().replace(/^\[|\]$/g, "").replace(/\]\]/g, "]").toLowerCase();
}

// Words that may legitimately precede a table name. Any other identifier (or
// AS, or a closing parenthesis) right before a name makes that name an ALIAS.
const KEYWORDS_BEFORE_TABLE = new Set([
  "FROM", "JOIN", "UPDATE", "DELETE", "INTO", "TABLE", "APPLY", "INSERT", "EXISTS", "ON", "AND", "OR", "WHERE",
  "SELECT", "BY", "SET", "VALUES", "OUTPUT", "IN", "NOT", "THEN", "ELSE", "WHEN", "RETURN", "BEGIN", "END", "IF",
  "WHILE", "TOP", "DISTINCT", "IS", "LIKE", "BETWEEN", "CASE", "UNION", "ALL", "ANY", "SOME", "EXCEPT", "INTERSECT",
  "DECLARE", "TRUNCATE", "DROP", "ALTER", "CREATE", "USING", "WITH", "CROSS", "OUTER", "INNER", "LEFT", "RIGHT", "FULL",
]);

// Is `name` (a temp-looking UPDATE/DELETE target) actually an alias or a CTE
// defined in this batch? `UPDATE [@a] SET ... FROM dbo.Users AS [@a]` and
// `WITH #c AS (SELECT * FROM dbo.Users) DELETE FROM #c` write the BASE table.
function isAliasOrCte(normalized: string, name: string): boolean {
  const want = bareName(name);
  const tokenRe = /\[(?:[^\]]|\]\])*\]|[@#]{0,2}[\p{L}\p{M}\p{N}_$]+|[().,;=]/gu;
  const tokens: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(normalized)) !== null) tokens.push(m[0]);
  for (let i = 0; i < tokens.length; i++) {
    if (bareName(tokens[i]) !== want) continue;
    const prev = i > 0 ? tokens[i - 1] : "";
    // CTE definition: WITH name [(cols)] AS (   or   , name [(cols)] AS (
    let j = i + 1;
    if (tokens[j] === "(") {
      while (j < tokens.length && tokens[j] !== ")") j++;
      j++;
    }
    if (tokens[j]?.toUpperCase() === "AS" && tokens[j + 1] === "(" && (prev.toUpperCase() === "WITH" || prev === ",")) return true;
    if (prev.toUpperCase() === "AS" || prev === ")") return true;
    // `dbo.Users #a`: a table name followed by the target is an alias. (A
    // qualified `dbo.#a` has "." as prev, so it never reaches this test.)
    if (prev && /^[\p{L}\p{N}_$#@\[]/u.test(prev) && !KEYWORDS_BEFORE_TABLE.has(prev.toUpperCase()) && !prev.startsWith("@")) return true;
  }
  return false;
}

// Statements that never belong in a read-only batch. Scanned on text where
// bracketed/quoted identifiers are neutralized, so a column named [Drop] does
// not match. T-SQL needs no ';' between statements, so `SELECT 1 DROP VIEW v`
// is two statements and must be caught here.
const READ_ONLY_FORBIDDEN: Array<{ re: RegExp; label: string; sessionScoped?: boolean }> = [
  { re: /(?<![\w@#$])DROP(?![\w$])(?!\s+TABLE(?![\w$]))/i, label: "DROP" },
  { re: /(?<![\w@#$])ALTER(?![\w$])(?!\s+TABLE(?![\w$]))/i, label: "ALTER" },
  {
    re: /(?<![\w@#$])CREATE(?![\w$])(?!\s+(?:TABLE|(?:UNIQUE\s+)?(?:(?:NON)?CLUSTERED\s+)?(?:COLUMNSTORE\s+)?INDEX|(?:PRIMARY\s+)?XML\s+INDEX|SPATIAL\s+INDEX)(?![\w$]))/i,
    label: "CREATE",
  },
  { re: /(?<![\w@#$])TRUNCATE(?![\w$])(?!\s+TABLE(?![\w$]))/i, label: "TRUNCATE" },
  // USE <db> switches the pooled connection's database. OPTION (USE HINT(...))
  // and OPTION (USE PLAN ...) are query hints, not the statement.
  { re: /(?<![\w@#$])USE(?![\w$])(?!\s+(?:HINT|PLAN)(?![\w$]))/i, label: "USE" },
  { re: /(?<![\w@#$])(?:CHECKPOINT|REVERT|SETUSER|WRITETEXT|UPDATETEXT|SHUTDOWN)(?![\w$])/i, label: "session / text-pointer statement" },
  { re: /(?<![\w@#$])(?:COMMIT|ROLLBACK|SAVE)(?![\w$])/i, label: "transaction control", sessionScoped: true },
  { re: /(?<![\w@#$])BEGIN\s+(?:DISTRIBUTED\s+)?TRAN(?:SACTION)?(?![\w$])/i, label: "BEGIN TRANSACTION", sessionScoped: true },
  { re: /(?<![\w@#$])BEGIN\s+(?:DIALOG|CONVERSATION)(?![\w$])/i, label: "Service Broker statement" },
  { re: /(?<![\w@#$])(?:END|MOVE)\s+CONVERSATION(?![\w$])/i, label: "Service Broker statement" },
  { re: /(?<![\w@#$])GET\s+CONVERSATION(?![\w$])/i, label: "Service Broker statement" },
  { re: /(?<![\w@#$])SEND\s+ON(?![\w$])/i, label: "Service Broker SEND" },
  { re: /(?<![\w@#$.])RECEIVE\s+(?:TOP\s*\(|\*|CONVERSATION_|MESSAGE_|STATUS(?![\w$])|QUEUING_ORDER|SERVICE_|VALIDATION(?![\w$]))/i, label: "Service Broker RECEIVE" },
  { re: /(?<![\w@#$])(?:ENABLE|DISABLE)\s+TRIGGER(?![\w$])/i, label: "ENABLE/DISABLE TRIGGER" },
  { re: /(?<![\w@#$])NEXT\s+VALUE\s+FOR(?![\w$])/i, label: "NEXT VALUE FOR (consumes a sequence value)" },
  // SET <session option>: SET QUOTED_IDENTIFIER OFF, SET ROWCOUNT 1, SET
  // LANGUAGE x, ... changes the pooled connection for every later caller (and
  // can make the access-policy check compile the next statement differently
  // from how it runs). UPDATE's `SET col = ...` / `SET t.col = ...` /
  // `SET col.WRITE(...)` and variable assignment `SET @x = ...` are excluded.
  {
    // SET NOCOUNT ON|OFF is allowed: it only changes the "rows affected"
    // messages. The identifier is matched in full (no backtracking into
    // `SET ab|c = 1`) before the "not an assignment" lookahead.
    re: /(?<![\w@#$])SET\s+(?!@)(?!NOCOUNT\s+(?:ON|OFF)(?![\w$]))(?:\[x\]|[\p{L}_][\p{L}\p{N}_$#@]*(?![\p{L}\p{N}_$#@]))(?!\s*(?:[-+*/%&|^]?=|\.))/iu,
    label: "SET <session option>",
    sessionScoped: true,
  },
];

/**
 * The first statement that is never read-only, or null. With batch: false (a
 * procedure body) the session-scoped entries are skipped: SET options and
 * transactions inside a procedure revert or must balance when it returns.
 */
function findReadOnlyForbidden(sqlText: string, opts: { batch?: boolean } = {}): string | null {
  const clean = sanitizeForKeywordScan(sqlText).replace(/\s+/g, " ");
  for (const { re, label, sessionScoped } of READ_ONLY_FORBIDDEN) {
    if (sessionScoped && opts.batch === false) continue;
    if (re.test(clean)) return label;
  }
  return null;
}

// Static analyzer: does this SQL text contain a write to a PERSISTENT table?
//
// We scan the comment-stripped, literal-stripped text for write statements and
// inspect the target immediately following them. A target that starts with
// '#' (temp table) or '@' (table variable) is permitted; anything else is a
// persistent write and causes rejection. TRUNCATE/DROP/ALTER/CREATE target
// persistent objects by definition and are always treated as writes.
//
// This is intentionally conservative: dynamic SQL (sp_executesql / EXEC on a
// string) and nested EXEC cannot be statically resolved, so their presence is
// treated as a potential persistent write and rejected. The DB-level
// db_denydatawriter grant is the backstop for anything this misses.
function writesToPersistentTable(sqlText: string, opts: { batch?: boolean } = { batch: true }): boolean {
  const normalized = sanitizeForAnalysis(sqlText).replace(/\s+/g, " ");

  // Statements with no single write target (DROP VIEW, CREATE DATABASE, USE,
  // BEGIN TRAN, SET QUOTED_IDENTIFIER OFF, ...). Session-state statements are
  // checked for caller batches only: inside a procedure body, SET options and
  // the like are scoped to the procedure and revert when it returns.
  if (findReadOnlyForbidden(sqlText, { batch: opts.batch !== false })) return true;

  // Unconditional red flags: statements that either cannot be statically
  // resolved (any EXEC / dynamic SQL — this also closes the hole where a
  // DECLARE batch could 'EXEC someProc' and bypass the whitelist), can hide
  // a persistent write (DBCC), or create persistent objects mid-batch.
  const redFlags = [
    /(?<![A-Z0-9_])MERGE(?![A-Z0-9_])/i,
    /(?<![A-Z0-9_])(?:EXEC(?:UTE)?|SP_EXECUTESQL)(?![A-Z0-9_])/i,
    /(?<![A-Z0-9_])DBCC(?![A-Z0-9_])/i,
    /(?<![A-Z0-9_])CREATE\s+(?:OR\s+ALTER\s+)?(?:VIEW|PROC(?:EDURE)?|FUNCTION|TRIGGER|SYNONYM|SEQUENCE|TYPE|SCHEMA|ROLE|ASSEMBLY|DEFAULT|RULE)(?![A-Z0-9_])/i,
  ];
  for (const rf of redFlags) {
    if (rf.test(normalized)) return true;
  }

  // Write/DDL statements whose single target must be a LOCAL #temp table or
  // @table variable (##global counts as persistent — see isTemporaryTarget).
  //
  // The target character class is UNICODE-aware (\p{L} letters, \p{M}
  // combining marks, \p{N} digits). SQL Server accepts unbracketed regular
  // identifiers in any script (Thai, CJK, accented Latin such as `SELECT 1
  // INTO Tablé`), and an ASCII-only class failed to match them at all, so the
  // write was never seen. Confirmed live before the fix: in read-only mode a
  // `SELECT ... INTO` a Thai-named table created a persistent table and an
  // `UPDATE` of a Thai-named table modified a row (only the database login's
  // own permissions stopped it). Thai needs \p{M}: many Thai vowel and tone
  // signs are combining marks, not letters.
  const T = String.raw`(\[?[@#]{0,2}[\p{L}\p{M}\p{N}_$.\[\]]+)`;
  const KW = String.raw`(?<![A-Z0-9_])`;
  // Separator between a keyword and what follows. SQL Server needs no space
  // before a delimited identifier: `UPDATE[dbo].[Users]`, `INTO[NewTable]`
  // and `INTO"NewTable"` (normalized to brackets above) are valid T-SQL.
  const S = String.raw`(?:\s+|(?=\[))`;
  const targetedWrites: Array<{ re: RegExp; aliasable: boolean }> = [
    // INSERT INTO <target> / INSERT <target>
    { re: new RegExp(String.raw`${KW}INSERT${S}(?:INTO${S})?${T}`, "giu"), aliasable: true },
    // UPDATE <target>
    { re: new RegExp(String.raw`${KW}UPDATE${S}${T}`, "giu"), aliasable: true },
    // DELETE FROM <target>  /  DELETE <target>
    { re: new RegExp(String.raw`${KW}DELETE${S}(?:FROM${S})?${T}`, "giu"), aliasable: true },
    // SELECT ... INTO <target>  (the INTO target is what gets created/written)
    { re: new RegExp(String.raw`${KW}INTO${S}${T}`, "giu"), aliasable: true },
    // CREATE TABLE <target>  (allowed only for #local temp tables)
    { re: new RegExp(String.raw`${KW}CREATE${S}TABLE${S}${T}`, "giu"), aliasable: false },
    // CREATE [UNIQUE] [CLUSTERED|NONCLUSTERED|COLUMNSTORE|XML|SPATIAL…] INDEX <name> ON <target>
    // The index name may be bracketed with spaces or be non-ASCII, so match
    // lazily up to the first ON rather than trying to parse the name.
    { re: new RegExp(String.raw`${KW}CREATE${S}[^;]*?INDEX${S}(?:\[(?:[^\]]|\]\])*\]|\S+?)${S}ON${S}${T}`, "giu"), aliasable: false },
    // TRUNCATE TABLE <target> / ALTER TABLE <target>
    { re: new RegExp(String.raw`${KW}TRUNCATE${S}TABLE${S}${T}`, "giu"), aliasable: false },
    { re: new RegExp(String.raw`${KW}ALTER${S}TABLE${S}${T}`, "giu"), aliasable: false },
  ];

  for (const { re, aliasable } of targetedWrites) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(normalized)) !== null) {
      if (!isTemporaryTarget(m[1])) {
        return true; // a write whose target is NOT a local temp/var => persistent
      }
      // A temp-looking target that is really an alias or a CTE writes the
      // base table behind it.
      if (aliasable && isAliasOrCte(normalized, m[1])) return true;
    }
  }

  // DROP TABLE accepts a comma-separated list — every name must be temporary.
  const N = String.raw`\[?[@#]{0,2}[\p{L}\p{M}\p{N}_$.\[\]]+`;
  const dropRe = new RegExp(
    String.raw`${KW}DROP${S}TABLE${S}(?:IF\s+EXISTS${S})?((?:${N}\]?\s*,\s*)*${N})`,
    "giu"
  );
  let dm: RegExpExecArray | null;
  while ((dm = dropRe.exec(normalized)) !== null) {
    for (const name of dm[1].split(",")) {
      if (!isTemporaryTarget(name)) return true;
    }
  }

  return false;
}

// Statements that are blocked even when MSSQL_READ_ONLY=false. These are
// server-level / OS-level operations no LLM-driven tool should ever run:
// command execution, instance reconfiguration, security-principal changes,
// permission grants, ad-hoc remote access, and database drop/restore.
// SCOPE NOTE: this is a BLOCKLIST, and a blocklist is never complete. It stops
// the well-known footguns in write mode; the REAL control is the permissions of
// the login this server connects as (see scripts/create-readonly-login.sql).
// Never run write mode with a login holding sysadmin / securityadmin /
// role-admin rights.
const DANGEROUS_STATEMENT_PATTERNS: Array<{ re: RegExp; label: string }> = [
  // --- dynamic SQL (must stay in this list) ---------------------------------
  // findDangerousStatement analyzes text whose string-literal CONTENT has been
  // blanked, so that a literal cannot smuggle a stacked statement past the
  // analyzer. The flip side is that it cannot see inside the string a dynamic
  // SQL call would execute — so ANY dynamic SQL voids every other pattern here:
  //     EXEC sp_executesql N'EXEC xp_cmdshell ''whoami'''
  // reaches the analyzer as `EXEC sp_executesql N ''` — nothing left to match.
  // Blocking the dynamic-SQL entry points is what makes the rest of this list
  // mean anything in write mode.
  { re: /(?<![A-Z0-9_])SP_EXECUTESQL(?![A-Z0-9_])/i, label: "sp_executesql (dynamic SQL)" },
  { re: /(?<![A-Z0-9_])EXEC(?:UTE)?\s*\(/i, label: "EXEC(<string>) dynamic SQL" },
  // EXEC @var where @var holds a PROCEDURE NAME: `DECLARE @p sysname =
  // N'xp_cmdshell'; EXEC @p N'whoami'` — the name never appears as text. The
  // return-code form `EXEC @rc = dbo.Proc` is still allowed.
  // (The name is matched in full before the lookahead, so `@rc =` cannot
  // backtrack to `@r` + "not followed by =".)
  { re: /(?<![A-Z0-9_])EXEC(?:UTE)?\s+(?:@[\p{L}\p{M}\p{N}_@#$]+\s*=\s*)?@[\p{L}\p{M}\p{N}_@#$]+(?![\p{L}\p{M}\p{N}_@#$])(?!\s*=)/iu, label: "EXEC @variable (procedure name held in a variable)" },

  // --- OS / filesystem / command execution ----------------------------------
  { re: /(?<![A-Z0-9_])XP_CMDSHELL(?![A-Z0-9_])/i, label: "xp_cmdshell" },
  { re: /(?<![A-Z0-9_])SP_OA[A-Z]+(?![A-Z0-9_])/i, label: "OLE automation (sp_OA*)" },
  { re: /(?<![A-Z0-9_])XP_REG[A-Z]+(?![A-Z0-9_])/i, label: "registry access (xp_reg*)" },
  { re: /(?<![A-Z0-9_])XP_(?:DIRTREE|SUBDIRS|FILEEXIST|CREATESUBDIR|DELETESUBDIR)(?![A-Z0-9_])/i, label: "filesystem access (xp_dirtree / xp_fileexist / ...)" },
  { re: /(?<![A-Z0-9_])BULK\s+INSERT(?![A-Z0-9_])/i, label: "BULK INSERT (reads a server-side file)" },
  // Built-in table-valued functions that read files off the server's disk.
  // These are SELECT-shaped, so classifyQuery treats them as ordinary reads —
  // but they hand the caller the contents of .xel / .sqlaudit / .trc files
  // (and the error log), exactly the server-side file read OPENROWSET(BULK) is
  // blocked for. A high-privilege login could otherwise exfiltrate them.
  { re: /(?<![A-Z0-9_])FN_GET_AUDIT_FILE(?![A-Z0-9_])/i, label: "server-side file read (fn_get_audit_file)" },
  { re: /(?<![A-Z0-9_])FN_XE_FILE_TARGET_READ_FILE(?![A-Z0-9_])/i, label: "server-side file read (fn_xe_file_target_read_file)" },
  { re: /(?<![A-Z0-9_])FN_TRACE_GETTABLE(?![A-Z0-9_])/i, label: "server-side file read (fn_trace_gettable)" },
  { re: /(?<![A-Z0-9_])(?:XP|SP)_READERRORLOG(?![A-Z0-9_])/i, label: "server error-log read (sp_readerrorlog / xp_readerrorlog)" },
  // Transaction-log readers: fn_dump_dblog reads log-backup FILES off disk;
  // fn_dblog reads the active log. Both leak data a read-only caller shouldn't
  // see. (Bare or sys-qualified.)
  { re: /(?<![A-Z0-9_])FN_(?:DUMP_)?DBLOG(?![A-Z0-9_])/i, label: "transaction-log read (fn_dblog / fn_dump_dblog)" },
  // Defense-in-depth against the denylist being incomplete: any built-in
  // sys.fn_* function whose name contains FILE is a server-side file reader
  // (fn_read_file, fn_xe_file_target_read_file, fn_virtualfilestats, and any
  // future variant). Anchored to the sys schema so a user function such as
  // dbo.fn_myfile is unaffected.
  { re: /(?<![A-Z0-9_])SYS\.FN_[A-Z0-9_]*FILE[A-Z0-9_]*(?![A-Z0-9_])/i, label: "server-side file read (sys.fn_*file* built-in)" },

  // --- instance configuration -----------------------------------------------
  { re: /(?<![A-Z0-9_])SP_CONFIGURE(?![A-Z0-9_])/i, label: "sp_configure" },
  { re: /(?<![A-Z0-9_])RECONFIGURE(?![A-Z0-9_])/i, label: "RECONFIGURE" },
  { re: /(?<![A-Z0-9_])SHUTDOWN(?![A-Z0-9_])/i, label: "SHUTDOWN" },
  { re: /(?<![A-Z0-9_])KILL(?![A-Z0-9_])/i, label: "KILL" },

  // --- database lifecycle ----------------------------------------------------
  { re: /(?<![A-Z0-9_])DROP\s+DATABASE(?![A-Z0-9_])/i, label: "DROP DATABASE" },
  { re: /(?<![A-Z0-9_])ALTER\s+DATABASE(?![A-Z0-9_])/i, label: "ALTER DATABASE" },
  { re: /(?<![A-Z0-9_])RESTORE\s+(?:DATABASE|LOG)(?![A-Z0-9_])/i, label: "RESTORE" },
  { re: /(?<![A-Z0-9_])BACKUP\s+(?:DATABASE|LOG)(?![A-Z0-9_])/i, label: "BACKUP" },

  // --- security principals / privilege escalation ---------------------------
  { re: /(?<![A-Z0-9_])(?:CREATE|ALTER|DROP)\s+(?:LOGIN|USER|CREDENTIAL|CERTIFICATE|ASSEMBLY)(?![A-Z0-9_])/i, label: "security principal / assembly change" },
  { re: /(?<![A-Z0-9_])ALTER\s+(?:SERVER\s+)?ROLE(?![A-Z0-9_])/i, label: "role membership change (ALTER ROLE)" },
  { re: /(?<![A-Z0-9_])SP_(?:ADD|DROP)(?:SRV)?ROLEMEMBER(?![A-Z0-9_])/i, label: "role membership change (sp_addrolemember / sp_addsrvrolemember)" },
  { re: /(?<![A-Z0-9_])EXECUTE\s+AS(?![A-Z0-9_])/i, label: "EXECUTE AS (impersonation)" },
  { re: /(?<![A-Z0-9_])ALTER\s+SERVER(?![A-Z0-9_])/i, label: "ALTER SERVER" },
  { re: /(?<![A-Z0-9_])(?:GRANT|DENY|REVOKE)(?![A-Z0-9_])/i, label: "permission change (GRANT/DENY/REVOKE)" },

  // --- remote / linked-server access ----------------------------------------
  { re: /(?<![A-Z0-9_])(?:OPENROWSET|OPENDATASOURCE|OPENQUERY)(?![A-Z0-9_])/i, label: "ad-hoc / linked-server access (OPENROWSET/OPENDATASOURCE/OPENQUERY)" },
  { re: /(?<![A-Z0-9_])SP_(?:ADD|DROP)LINKEDSERVER(?![A-Z0-9_])/i, label: "linked server change (sp_addlinkedserver)" },
  { re: /(?<![A-Z0-9_])SP_(?:(?:ADD|DROP)(?:LINKEDSRVLOGIN|REMOTELOGIN|SERVER)|SERVEROPTION)(?![A-Z0-9_])/i, label: "linked / remote server change" },

  // --- legacy security procedures, external code, jobs, mail ---------------
  // Write mode with an empty procedure allow-list lets any procedure run, so
  // the system procedures that do what the statement patterns above block
  // must be blocked by name too.
  {
    re: /(?<![A-Z0-9_])SP_(?:ADDLOGIN|DROPLOGIN|PASSWORD|GRANTLOGIN|REVOKELOGIN|DENYLOGIN|ADDUSER|DROPUSER|GRANTDBACCESS|REVOKEDBACCESS|CHANGEDBOWNER|CHANGE_USERS_LOGIN|DEFAULTDB|SETAPPROLE|ADDAPPROLE|ADDROLE|DROPROLE|ADDALIAS)(?![A-Z0-9_])/i,
    label: "security principal change (legacy system procedure)",
  },
  { re: /(?<![A-Z0-9_])(?:SP_(?:ADD|DROP)EXTENDEDPROC|SP_EXECUTE_EXTERNAL_SCRIPT|XP_SERVICECONTROL|SP_PROCOPTION|SP_ADDUMPDEVICE|SP_(?:ATTACH|DETACH)_(?:SINGLE_FILE_)?DB|XP_INSTANCE_REG[A-Z]+)(?![A-Z0-9_])/i, label: "server code / startup / device change" },
  { re: /(?<![A-Z0-9_])SP_(?:ADD|UPDATE|START|DELETE)_JOB(?:STEP|SCHEDULE|SERVER)?(?![A-Z0-9_])/i, label: "SQL Agent job change (sp_add_job / sp_start_job / ...)" },
  { re: /(?<![A-Z0-9_])(?:SP_SEND_DBMAIL|XP_SENDMAIL|XP_STARTMAIL)(?![A-Z0-9_])/i, label: "sending mail (sp_send_dbmail)" },
  { re: /(?<![A-Z0-9_])SP_TRACE_(?:CREATE|SETEVENT|SETSTATUS|SETFILTER)(?![A-Z0-9_])/i, label: "server trace to file (sp_trace_create)" },
];

// Returns the label of the first dangerous statement found, or null.
// Comments and string literals are stripped first so they cannot hide or
// falsely trigger a match.
function findDangerousStatement(sqlText: string): string | null {
  const clean = sanitizeForAnalysis(sqlText).replace(/\s+/g, " ");
  for (const { re, label } of DANGEROUS_STATEMENT_PATTERNS) {
    if (re.test(clean)) return label;
  }
  return null;
}

// Classify the query's entry point (sync, no DB access).
//
// NOTE: This is the application-level guard — defense-in-depth only. The
// PRIMARY enforcement is the read-only SQL Server login (db_datareader +
// db_denydatawriter, with GRANT EXECUTE only on whitelisted procs). See
// scripts/create-readonly-login.sql.
function classifyQuery(query: string): QueryClassification {
  const noComments = stripCommentsOnly(query);
  const noLiterals = sanitizeForAnalysis(query).replace(/;\s*$/, "");

  // First significant token (skip whitespace and opening parens).
  const leading = noComments.replace(/^[\s(]+/, "");
  const firstWordMatch = leading.match(/^([A-Za-z_][A-Za-z0-9_]*)/);
  if (!firstWordMatch) {
    return { kind: "rejected", reason: "no recognizable leading keyword" };
  }

  const firstKeyword = firstWordMatch[1].toUpperCase();
  if (!ALLOWED_LEADING_KEYWORDS.includes(firstKeyword)) {
    return { kind: "rejected", reason: `leading keyword '${firstKeyword}' is not allowed` };
  }

  // Reject stacked statements EXCEPT for DECLARE / INSERT / CREATE-led
  // batches, which are legitimately multi-statement (build a #temp/@table
  // result, then SELECT from it). For SELECT / WITH / EXEC, any ';' with
  // following content is stacked-query smuggling. (Literals already stripped,
  // so a ';' inside a string does not count.)
  if (!MULTI_STATEMENT_KEYWORDS.includes(firstKeyword) && noLiterals.includes(";")) {
    return { kind: "rejected", reason: "multiple statements (';') are not allowed" };
  }

  // T-SQL needs no ';' between statements, so the ';' check above does not
  // stop `SELECT 1 DROP VIEW v`. Statements that are never read-only are
  // refused wherever they appear (the EXEC branch checks its own tail).
  if (firstKeyword !== "EXEC" && firstKeyword !== "EXECUTE") {
    const forbidden = findReadOnlyForbidden(query);
    if (forbidden) return { kind: "rejected", reason: `the batch contains a ${forbidden} statement` };
  }

  if (firstKeyword === "EXEC" || firstKeyword === "EXECUTE") {
    // EXEC [@rc =] <proc> [params]. Capture the procedure name (first token
    // after EXEC that is not an assignment to a return-code variable).
    const rest = leading.replace(/^EXEC(?:UTE)?\s+/i, "");
    // Drop a leading "@var =" return-code capture if present.
    const afterReturnCode = rest.replace(/^@[\p{L}\p{M}\p{N}_@#$]+\s*=\s*/u, "");
    // Reject EXEC on a string/variable (dynamic SQL).
    if (/^[(@'"]/.test(afterReturnCode)) {
      return { kind: "rejected", reason: "dynamic EXEC (string/variable) is not allowed" };
    }
    // The name must be parsed in full: an ASCII-only pattern stopped at the É
    // of `dbo.GetReportÉ`, so the allow-list and definition check ran on
    // dbo.GetReport while the engine executed dbo.GetReportÉ.
    const procMatch = new RegExp(String.raw`^(${PROC_NAME_PART}(?:\.${PROC_NAME_PART}){0,2})(?=[\s;]|$)`, "u").exec(afterReturnCode);
    if (!procMatch) {
      return { kind: "rejected", reason: "could not parse stored-procedure name after EXEC" };
    }
    // sp_executesql is dynamic SQL by another name — never allow it.
    if (normalizeProcName(procMatch[1]).endsWith("SP_EXECUTESQL")) {
      return { kind: "rejected", reason: "sp_executesql (dynamic SQL) is not allowed" };
    }
    // Everything after the name must be a parameter list. T-SQL needs no ';'
    // between statements, so `EXEC dbo.Allowed UPDATE dbo.Users SET ...` is an
    // allow-listed call FOLLOWED BY an UPDATE that was never inspected.
    // Checked on the literal-blanked text (literals become '').
    const sanitizedLeading = noLiterals.replace(/^[\s(]+/, "");
    const sanitizedAfterCall = sanitizedLeading.replace(/^EXEC(?:UTE)?\s+/i, "").replace(/^@[\p{L}\p{M}\p{N}_@#$]+\s*=\s*/u, "");
    const sanitizedName = new RegExp(String.raw`^${PROC_NAME_PART}(?:\.${PROC_NAME_PART}){0,2}(?=[\s;]|$)`, "u").exec(sanitizedAfterCall);
    if (!sanitizedName || !EXEC_ARGUMENTS_RE.test(sanitizedAfterCall.slice(sanitizedName[0].length))) {
      return {
        kind: "rejected",
        reason: "EXEC may only be followed by its parameters (literals, numbers, variables, NULL or DEFAULT); a second statement after EXEC is not allowed",
      };
    }
    return { kind: "exec", procName: procMatch[1] };
  }

  if (firstKeyword === "CREATE") {
    // CREATE is only allowed as CREATE TABLE #localtemp (single #, never ##).
    if (!/^CREATE\s+TABLE\s+\[?#(?!#)/i.test(leading)) {
      return {
        kind: "rejected",
        reason: "CREATE is only allowed as 'CREATE TABLE #localtemp' (session-local temp table)",
      };
    }
    if (writesToPersistentTable(query)) {
      return {
        kind: "rejected",
        reason: "CREATE TABLE # batch writes to a persistent table or global ##temp (or uses EXEC/DBCC)",
      };
    }
    return { kind: "read" };
  }

  if (firstKeyword === "DECLARE" || firstKeyword === "INSERT") {
    // A DECLARE- or INSERT-led batch is allowed only if it never writes to a
    // persistent table. The analyzer scans the whole batch (every statement)
    // for writes whose target is not a LOCAL #temp table or @table variable.
    if (writesToPersistentTable(query)) {
      return {
        kind: "rejected",
        reason: `${firstKeyword} batch writes to a persistent table or global ##temp (or uses EXEC/DBCC)`,
      };
    }
    return { kind: "read" };
  }

  // SELECT / WITH: still scan for an embedded persistent write via INTO
  // (e.g. "SELECT * INTO RealTable FROM ...").
  if (writesToPersistentTable(query)) {
    return { kind: "rejected", reason: "query writes to a persistent table (SELECT ... INTO)" };
  }
  return { kind: "read" };
}

// ---------------------------------------------------------------------------
// Driver configuration
//
// Builds the mssql/tedious config for a connection profile and database:
// connection string parsing, named instances, every supported auth type, the
// read-replica (ApplicationIntent) switch, and an optional SSH tunnel.
// ---------------------------------------------------------------------------

// Connection-string "Authentication=" values → our auth types. mssql's
// parseConnectionString does not translate these, so they are mapped here.
const CONNECTION_STRING_AUTH: Record<string, AuthType> = {
  "sqlpassword": "sql",
  "activedirectorypassword": "entra-password",
  "activedirectorydefault": "entra-default",
  "activedirectoryinteractive": "entra-interactive",
  "activedirectorydevicecodeflow": "entra-device-code",
  "activedirectorymanagedidentity": "entra-managed-identity",
  "activedirectorymsi": "entra-managed-identity",
  "activedirectoryserviceprincipal": "entra-service-principal",
  "activedirectoryintegrated": "windows",
};

interface BuiltConfig {
  config: sql.config;
  driver: "tedious" | "msnodesqlv8";
  cleanup: (() => Promise<void>) | null;
}

function splitServerAndInstance(server: string | undefined): { host?: string; instance?: string } {
  if (!server) return {};
  const m = /^([^\\]+)\\(.+)$/.exec(server);
  return m ? { host: m[1], instance: m[2] } : { host: server };
}

async function loadAzureIdentity() {
  try {
    return await import("@azure/identity");
  } catch (err) {
    throw new Error(`Entra ID authentication needs the @azure/identity package: ${(err as Error).message}`);
  }
}

// The default-connection Entra credentials are reused across pools so an
// interactive / device-code sign-in happens once per process, not per pool.
const CREDENTIAL_CACHE = new Map<string, unknown>();

async function buildAuthentication(
  conn: ConnectionSettings,
  identity: Identity
): Promise<{ partial: Partial<sql.config>; driver: "tedious" | "msnodesqlv8" }> {
  const auth = conn.auth ?? (conn.user || conn.password ? { type: "sql" as const, user: conn.user, password: conn.password, domain: conn.domain } : undefined);
  if (!auth) return { partial: {}, driver: "tedious" };
  const user = auth.user ?? conn.user ?? "";
  const password = auth.password ?? conn.password ?? "";
  const cacheKey = JSON.stringify([auth.type, auth.tenantId, auth.clientId, auth.user]);

  switch (auth.type) {
    case "sql":
      return { partial: { user, password }, driver: "tedious" };
    case "ntlm":
      return {
        partial: { authentication: { type: "ntlm", options: { domain: auth.domain ?? conn.domain ?? "", userName: user, password } } as never },
        driver: "tedious",
      };
    case "windows":
      // tedious cannot do SSPI/Kerberos. The optional msnodesqlv8 driver (a
      // native ODBC binding) can: it signs in as the account running this
      // process, with no password anywhere. Windows-only in practice.
      return { partial: { options: { trustedConnection: true } } as never, driver: "msnodesqlv8" };
    case "entra-password":
      if (!auth.clientId || !auth.tenantId) throw new Error("entra-password needs auth.clientId and auth.tenantId (MSSQL_CLIENT_ID / MSSQL_TENANT_ID).");
      return {
        partial: { authentication: { type: "azure-active-directory-password", options: { userName: user, password, clientId: auth.clientId, tenantId: auth.tenantId } } as never },
        driver: "tedious",
      };
    case "entra-token": {
      if (!auth.token) throw new Error("entra-token needs an access token (auth.token / MSSQL_ACCESS_TOKEN / MSSQL_ACCESS_TOKEN_FILE).");
      return { partial: { authentication: { type: "azure-active-directory-access-token", options: { token: auth.token } } as never }, driver: "tedious" };
    }
    case "entra-obo": {
      const obo = settings().http?.auth?.obo;
      if (identity.transport !== "http" || !identity.token) {
        throw new Error("entra-obo connections can only be used over the HTTP transport by a caller with a bearer token.");
      }
      if (!obo) throw new Error("entra-obo needs http.auth.obo { tenantId, clientId, clientSecret | certificatePath }.");
      const azure = await loadAzureIdentity();
      const credential = obo.clientSecret
        ? new azure.OnBehalfOfCredential({ tenantId: obo.tenantId, clientId: obo.clientId, clientSecret: obo.clientSecret, userAssertionToken: identity.token })
        : new azure.OnBehalfOfCredential({ tenantId: obo.tenantId, clientId: obo.clientId, certificatePath: obo.certificatePath ?? "", userAssertionToken: identity.token });
      return { partial: { authentication: { type: "token-credential", options: { credential } } as never }, driver: "tedious" };
    }
    default: {
      // Token-credential based Entra flows via @azure/identity.
      let credential = CREDENTIAL_CACHE.get(cacheKey);
      if (!credential) {
        const azure = await loadAzureIdentity();
        switch (auth.type) {
          case "entra-default":
            credential = new azure.DefaultAzureCredential(auth.clientId ? { managedIdentityClientId: auth.clientId } : {});
            break;
          case "entra-interactive":
            credential = new azure.InteractiveBrowserCredential({ tenantId: auth.tenantId, clientId: auth.clientId ?? "04b07795-8ddb-461a-bbee-02f9e1bf7b46" });
            break;
          case "entra-device-code":
            credential = new azure.DeviceCodeCredential({
              tenantId: auth.tenantId,
              clientId: auth.clientId,
              // stdout is the MCP transport; the sign-in prompt must go to stderr.
              userPromptCallback: (info) => console.error(`[mssql-mcp] Entra sign-in required: ${info.message}`),
            });
            break;
          case "entra-managed-identity":
            credential = auth.clientId ? new azure.ManagedIdentityCredential({ clientId: auth.clientId }) : new azure.ManagedIdentityCredential();
            break;
          case "entra-service-principal":
            if (!auth.tenantId || !auth.clientId) throw new Error("entra-service-principal needs auth.tenantId and auth.clientId.");
            if (auth.clientSecret) credential = new azure.ClientSecretCredential(auth.tenantId, auth.clientId, auth.clientSecret);
            else if (auth.certificatePath) credential = new azure.ClientCertificateCredential(auth.tenantId, auth.clientId, { certificatePath: auth.certificatePath });
            else throw new Error("entra-service-principal needs auth.clientSecret (MSSQL_CLIENT_SECRET) or auth.certificatePath.");
            break;
          default:
            throw new Error(`Unsupported auth type '${(auth as { type: string }).type}'.`);
        }
        CREDENTIAL_CACHE.set(cacheKey, credential);
      }
      return { partial: { authentication: { type: "token-credential", options: { credential } } as never }, driver: "tedious" };
    }
  }
}

function isolationLevelOf(conn: ConnectionSettings): number | undefined {
  const level = conn.isolationLevel && parseIsolationLevel(conn.isolationLevel);
  return level ? sql.ISOLATION_LEVEL[level] : undefined;
}

async function buildSqlConfig(profile: Profile, database: string | null, identity: Identity, poolMax?: number): Promise<BuiltConfig> {
  const conn: ConnectionSettings = { ...profile.conn };

  // Connection string first; explicit settings override it.
  let fromString: Partial<sql.config> & { options?: Record<string, unknown> } = {};
  if (conn.connectionString) {
    const authMatch = /(?:^|;)\s*Authentication\s*=\s*([^;]+)/i.exec(conn.connectionString);
    const cleaned = conn.connectionString.replace(/(?:^|;)\s*Authentication\s*=\s*[^;]+/i, "");
    fromString = sql.ConnectionPool.parseConnectionString(cleaned) as typeof fromString;
    delete (fromString as Record<string, unknown>).authentication_type;
    if (authMatch && !conn.auth) {
      const mapped = CONNECTION_STRING_AUTH[authMatch[1].replace(/[\s_-]/g, "").toLowerCase()];
      if (!mapped) throw new Error(`Connection string Authentication='${authMatch[1].trim()}' is not supported.`);
      conn.auth = { type: mapped, user: (fromString as { user?: string }).user, password: (fromString as { password?: string }).password };
      if (mapped !== "sql") {
        delete (fromString as Record<string, unknown>).user;
        delete (fromString as Record<string, unknown>).password;
      }
    } else if (!conn.auth && ((fromString as { user?: string }).user || (fromString as { password?: string }).password)) {
      conn.auth = { type: "sql", user: (fromString as { user?: string }).user, password: (fromString as { password?: string }).password };
    }
  }

  // connectionIsolationLevel is a tedious option; refuse rather than ignore it.
  if (conn.isolationLevel && conn.auth?.type === "windows") {
    throw new Error("isolationLevel is not supported with 'windows' authentication (msnodesqlv8 driver).");
  }

  const { host, instance: instFromServer } = splitServerAndInstance(conn.server);
  const instanceName = conn.instance ?? instFromServer ?? (fromString.options?.instanceName as string | undefined);
  let server = host ?? (fromString.server as string | undefined) ?? "localhost";
  let port = conn.port ?? (fromString.port as number | undefined);
  // tedious treats port and instanceName as mutually exclusive: a named
  // instance is resolved through SQL Browser (UDP 1434) unless a port is pinned.
  const useInstance = instanceName && conn.port === undefined;
  if (!useInstance && port === undefined) port = 1433;

  let cleanup: (() => Promise<void>) | null = null;
  if (conn.ssh) {
    const { openSshTunnel } = await import("./ssh.js");
    if (useInstance) throw new Error("SSH tunnelling needs a fixed port; set 'port' instead of a named instance.");
    const tunnel = await openSshTunnel(conn.ssh, server, port ?? 1433);
    server = "127.0.0.1";
    port = tunnel.port;
    cleanup = tunnel.close;
  }

  const { partial: authPartial, driver } = await buildAuthentication(conn, identity);
  const stringOptions = { ...(fromString.options ?? {}) };
  delete stringOptions.instanceName;

  const config: sql.config = {
    ...fromString,
    ...authPartial,
    server,
    ...(port !== undefined && !useInstance ? { port } : {}),
    database: database ?? conn.database ?? (fromString.database as string | undefined) ?? "",
    ...(driver === "msnodesqlv8" ? { driver: "msnodesqlv8" } : {}),
    options: {
      ...stringOptions,
      ...((authPartial as { options?: Record<string, unknown> }).options ?? {}),
      // Encrypt by default (opt OUT, not in) so credentials and query results
      // aren't sent in cleartext when someone skips setting this.
      encrypt: conn.encrypt ?? (stringOptions.encrypt as boolean | undefined) ?? true,
      // Certificate validation stays ON unless explicitly disabled — trusting an
      // unvalidated cert defeats the point of enabling encryption (MITM path).
      trustServerCertificate: conn.trustServerCertificate ?? (stringOptions.trustServerCertificate as boolean | undefined) ?? false,
      requestTimeout: conn.requestTimeout ?? 30000,
      ...(conn.connectTimeout ? { connectTimeout: conn.connectTimeout } : {}),
      ...(useInstance ? { instanceName } : {}),
      // Route to a readable secondary of an Availability Group (or Azure
      // read scale-out) — keeps analytical load off the primary.
      ...(conn.applicationIntent ? { readOnlyIntent: conn.applicationIntent === "ReadOnly" } : {}),
      ...(conn.multiSubnetFailover !== undefined ? { multiSubnetFailover: conn.multiSubnetFailover } : {}),
      // Set by the driver at connect time, so it covers every query.
      ...(conn.isolationLevel ? { connectionIsolationLevel: isolationLevelOf(conn) } : {}),
      appName: conn.appName ?? "mssql-mcp-server",
    },
    pool: {
      max: poolMax ?? conn.poolMax ?? 10,
      min: 0,
      idleTimeoutMillis: 30000,
    },
  };
  return { config, driver, cleanup };
}

// ---------------------------------------------------------------------------
// Connection pools
//
// One pool per (connection profile, database, purpose). "main" pools serve
// ordinary queries; "diag" pools (max 1 connection) are reserved for
// execution-plan capture, so a connection left in SHOWPLAN mode by a failure
// can never be handed to an ordinary query.
//
// A ConnectionPool is an EventEmitter: when a pooled connection drops (SQL
// Server restarts, a failover, an idle socket reset, a network blip) it emits
// 'error'. An 'error' event with no listener is re-thrown as an uncaught
// exception, which would take the whole MCP server process down. So every
// pool gets an error listener, and a pool that has failed is discarded so the
// next tool call reconnects instead of reusing a dead one.
// ---------------------------------------------------------------------------
interface PoolEntry {
  pool: sql.ConnectionPool | null;
  promise: Promise<sql.ConnectionPool> | null;
  cleanup: (() => Promise<void>) | null;
  lastUsed: number;
}

const POOLS = new Map<string, PoolEntry>();
const MAX_POOLS = 32;

function discardPool(key: string, reason: string, current: sql.ConnectionPool | null): void {
  const entry = POOLS.get(key);
  // Only discard if this is still the pool in use — a late event from an
  // already-replaced pool must not throw away a healthy new one.
  if (!entry || (current !== null && entry.pool !== current)) return;
  POOLS.delete(key);
  const cleanup = entry.cleanup;
  if (entry.pool) entry.pool.close().catch(() => {});
  if (cleanup) cleanup().catch(() => {});
  console.error(`[mssql-mcp] connection pool '${key}' discarded (${reason}); next call will reconnect`);
}

async function evictIdlePools(): Promise<void> {
  if (POOLS.size <= MAX_POOLS) return;
  const oldest = [...POOLS.entries()].sort((a, b) => a[1].lastUsed - b[1].lastUsed)[0];
  if (oldest) discardPool(oldest[0], "evicted (too many open pools)", null);
}

async function getPoolFor(profile: Profile, database: string | null, kind: "main" | "diag", identity: Identity): Promise<sql.ConnectionPool> {
  const key = `${profile.poolKey}|${database ?? ""}|${kind}`;
  let entry = POOLS.get(key);
  if (entry?.pool && entry.pool.connected) {
    entry.lastUsed = Date.now();
    return entry.pool;
  }
  if (entry?.pool && !entry.pool.connecting) {
    discardPool(key, "pool no longer connected", entry.pool);
    entry = undefined;
  }
  if (!entry) {
    entry = { pool: null, promise: null, cleanup: null, lastUsed: Date.now() };
    POOLS.set(key, entry);
  }
  // Collapse concurrent first calls onto a single connect attempt.
  if (!entry.promise) {
    const e = entry;
    e.promise = (async () => {
      const built = await buildSqlConfig(profile, database, identity, kind === "diag" ? 1 : undefined);
      e.cleanup = built.cleanup;
      const PoolClass: typeof sql.ConnectionPool =
        built.driver === "msnodesqlv8" ? loadMsnodesqlv8().ConnectionPool : sql.ConnectionPool;
      const created = new PoolClass(built.config);
      created.on("error", (err) => {
        console.error(`[mssql-mcp] connection pool error: ${err instanceof Error ? err.message : String(err)}`);
        discardPool(key, "pool error", created);
      });
      await created.connect();
      e.pool = created;
      return created;
    })().catch(async (err) => {
      // A failed connect must not be cached, or every later call fails too.
      if (POOLS.get(key) === e) POOLS.delete(key);
      if (e.cleanup) await e.cleanup().catch(() => {});
      throw err;
    });
    void evictIdlePools();
  }
  return entry.promise!;
}

function loadMsnodesqlv8(): typeof sql {
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require("mssql/msnodesqlv8");
  } catch (err) {
    throw new Error(
      "Windows integrated authentication (auth.type 'windows') needs the optional native driver: " +
        "run `npm install msnodesqlv8` next to this server, and install the Microsoft ODBC Driver 18 for SQL Server. " +
        `(${(err as Error).message})`
    );
  }
}

async function closeAllPools(): Promise<void> {
  const entries = [...POOLS.values()];
  POOLS.clear();
  await Promise.all(
    entries.map(async (e) => {
      if (e.pool) await e.pool.close().catch(() => {});
      if (e.cleanup) await e.cleanup().catch(() => {});
    })
  );
}

// Session context values are inlined as properly escaped literals (rather than
// parameters) so the same prefix works for both query() and batch().
function sqlLiteral(v: string | number | boolean): string {
  if (typeof v === "boolean") return v ? "1" : "0";
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("Session context numbers must be finite.");
    return String(v);
  }
  return `N'${v.replace(/'/g, "''")}'`;
}

// After setting each key the prefix checks that the value actually took. A
// failing sp_set_session_context (for example a key an earlier statement on
// this pooled connection marked @read_only = 1) is a statement-level error,
// so without the check the batch would carry on and the caller's statement
// would run with the PREVIOUS caller's tenant values. THROW aborts the batch.
function sessionContextPrefix(values: Record<string, string | number | boolean> | null): string {
  if (!values) return "";
  return Object.entries(values)
    .map(([k, v]) => {
      if (k.length === 0 || k.length > 128) throw new Error(`Session context key '${k}' must be 1–128 characters.`);
      const key = `N'${k.replace(/'/g, "''")}'`;
      const lit = sqlLiteral(v);
      return (
        `EXEC sys.sp_set_session_context @key = ${key}, @value = ${lit};\n` +
        `IF ISNULL(CAST(SESSION_CONTEXT(${key}) AS nvarchar(4000)), N'') <> ISNULL(CAST(${lit} AS nvarchar(4000)), N'') ` +
        `BEGIN THROW 50001, N'Session context could not be set on this connection; the statement was not run.', 1; END;\n`
      );
    })
    .join("");
}

// Batches that must be the first statement of their batch; prefixing them
// would make SQL Server reject them. They define objects rather than read
// rows, so no session context is needed for them.
const MUST_BE_FIRST_IN_BATCH = /^\s*(?:CREATE|ALTER|CREATE\s+OR\s+ALTER)\s+(?:VIEW|PROC(?:EDURE)?|FUNCTION|TRIGGER|SCHEMA|DEFAULT|RULE)\b/i;

// Prepends SET LOCK_TIMEOUT to a statement that reads user tables, so a lock
// held by another session fails it fast. Apply only AFTER guardStatement, which
// refuses SET in read-only mode. query() runs through sp_executesql, so this
// SET (or one a write-mode caller sends) ends with the call and never reaches
// the next user of the pooled connection. lockTimeout is a validated integer.
function withLockTimeout(query: string): string {
  const ms = currentProfile().conn.lockTimeout;
  if (ms === undefined || MUST_BE_FIRST_IN_BATCH.test(stripCommentsOnly(query))) return query;
  return `SET LOCK_TIMEOUT ${ms};\n${query}`;
}

// Every request handed out for the current call:
//   - is prefixed with sp_set_session_context for the profile's session
//     context (the hook native Row-Level Security policies read), and
//   - is cancelled on the server when the MCP client cancels the call.
function instrumentRequest(req: sql.Request, ctx: CallContext): sql.Request {
  const prefix = sessionContextPrefix(ctx.profile.sessionContext);
  if (prefix) {
    const wrap = (fn: (text: string) => unknown) => (text: string) =>
      fn(typeof text === "string" && !MUST_BE_FIRST_IN_BATCH.test(stripCommentsOnly(text)) ? prefix + text : text);
    const r = req as unknown as Record<string, unknown>;
    r.query = wrap((req.query as (t: string) => unknown).bind(req));
    r.batch = wrap((req.batch as (t: string) => unknown).bind(req));
  }
  const signal = ctx.signal;
  if (signal) {
    if (signal.aborted) req.cancel();
    else signal.addEventListener("abort", () => req.cancel(), { once: true });
  }
  return req;
}

function instrumentPool(pool: sql.ConnectionPool, ctx: CallContext): sql.ConnectionPool {
  if (!ctx.profile.sessionContext && !ctx.signal) return pool;
  return new Proxy(pool, {
    get(target, prop) {
      if (prop === "request") return () => instrumentRequest(target.request(), ctx);
      const v = Reflect.get(target, prop, target);
      return typeof v === "function" ? v.bind(target) : v;
    },
  });
}

// The pool for the current call's connection and database.
async function getPool(): Promise<sql.ConnectionPool> {
  const ctx = currentCtx();
  const pool = await getPoolFor(ctx.profile, ctx.database, "main", ctx.identity);
  return instrumentPool(pool, ctx);
}

async function getDiagPool(): Promise<sql.ConnectionPool> {
  const ctx = currentCtx();
  return getPoolFor(ctx.profile, ctx.database, "diag", ctx.identity);
}

// Typed interfaces for tool arguments
type FormatArg = "json" | "markdown" | "csv";

interface QueryArgs {
  query: string;
  maxRows?: number;
  offset?: number;
  parameters?: Record<string, unknown>;
  preview?: boolean;
  dryRun?: boolean;
  confirmationToken?: string;
  response_format?: FormatArg;
}

interface SchemaArgs {
  tableName?: string;
  schemaName?: string;
  limit?: number;
  response_format?: FormatArg;
}

interface StoredProcedureArgs {
  procedureName?: string;
  includeDefinition?: boolean;
  limit?: number;
  response_format?: FormatArg;
}

interface MonitorLocksArgs {
  limit?: number;
  response_format?: FormatArg;
}

interface MonitorUsageArgs {
  topQueries?: number;
  response_format?: "json" | "markdown";
}

interface TestConnectionArgs {
  response_format?: "json" | "markdown";
}

interface ListDatabasesArgs {
  response_format?: FormatArg;
}

interface ListTablesArgs {
  schemaName?: string;
  limit?: number;
  response_format?: FormatArg;
}

interface SampleDataArgs {
  tableName: string;
  rows?: number;
  response_format?: FormatArg;
}

interface GetRelationshipsArgs {
  tableName?: string;
  response_format?: FormatArg;
}

interface GetViewsArgs {
  viewName?: string;
  includeDefinition?: boolean;
  limit?: number;
  response_format?: FormatArg;
}

interface SearchDefinitionsArgs {
  searchText: string;
  response_format?: "json" | "markdown";
}

interface AnalyzeIndexesArgs {
  tableName?: string;
  response_format?: "json" | "markdown";
}

interface AnalyzeStorageArgs {
  topTables?: number;
  response_format?: "json" | "markdown";
}

interface FindBlockingArgs {
  response_format?: "json" | "markdown";
}

interface IndexFragmentationArgs {
  tableName?: string;
  minPageCount?: number;
  response_format?: "json" | "markdown";
}

interface TopQueriesArgs {
  metric?: "cpu" | "duration" | "reads" | "writes" | "memory" | "executions";
  top?: number;
  response_format?: "json" | "markdown";
}

interface PerformanceHealthArgs {
  response_format?: "json" | "markdown";
}

interface GetDeadlocksArgs {
  maxEvents?: number;
  source?: "ring_buffer" | "file";
  response_format?: "json" | "markdown";
}

// ---------------------------------------------------------------------------
// Tool definitions
//
// Built per caller: descriptions and annotations reflect the mode of the
// caller's default connection, the connection list reflects what the caller's
// role may use, and disabled tools are omitted (and refused at call time).
// ---------------------------------------------------------------------------
interface ToolView {
  readOnly: boolean;
  anyWritable: boolean;
  connections: string[];
  allowedDatabases: string[] | null;
  exportEnabled: boolean;
}

type JsonSchema = Record<string, unknown>;

const FORMAT_MD_JSON: JsonSchema = {
  type: "string",
  enum: ["json", "markdown"],
  description: "Response format: 'json' (machine-readable) or 'markdown' (human-readable).",
};
const FORMAT_ALL: JsonSchema = {
  type: "string",
  enum: ["json", "markdown", "csv"],
  description: "Response format: 'json', 'markdown' or 'csv'.",
};
const PARAMETERS_SCHEMA: JsonSchema = {
  type: "object",
  description:
    "Values for @parameters used in the SQL, sent as real SQL parameters (never spliced into the text). " +
    'Map name (without @) to a value, or to {"value": ..., "type": "int|bigint|decimal|float|bit|nvarchar|varchar|date|datetime2|datetimeoffset|time|uniqueidentifier|varbinary"}. ' +
    'Example: {"customerId": 42, "since": {"value": "2026-01-01", "type": "date"}}.',
  additionalProperties: true,
};

function scopedProps(view: ToolView): Record<string, JsonSchema> {
  const props: Record<string, JsonSchema> = {};
  if (view.connections.length > 1) {
    props.connection = {
      type: "string",
      enum: view.connections,
      description: `Named connection to use (default: ${view.connections[0]}). Use mssql_list_connections for details.`,
    };
  }
  props.database = {
    type: "string",
    description:
      "Database to run against instead of the connection's default database" +
      (view.allowedDatabases ? ` (allowed: ${view.allowedDatabases.join(", ")})` : "") +
      ".",
  };
  return props;
}

function tool(
  view: ToolView,
  name: string,
  description: string,
  properties: Record<string, JsonSchema>,
  required: string[] = [],
  opts: { readOnly?: boolean; destructive?: boolean; idempotent?: boolean; scoped?: boolean; title?: string } = {}
): Tool {
  const readOnly = opts.readOnly ?? true;
  return {
    name,
    ...(opts.title ? { title: opts.title } : {}),
    description,
    inputSchema: {
      type: "object",
      properties: { ...properties, ...(opts.scoped === false ? {} : scopedProps(view)) },
      ...(required.length > 0 ? { required } : {}),
    },
    annotations: {
      readOnlyHint: readOnly,
      destructiveHint: opts.destructive ?? !readOnly,
      idempotentHint: opts.idempotent ?? readOnly,
      openWorldHint: false,
    },
  } as Tool;
}

function buildToolDefinitions(view: ToolView): Tool[] {
  const ro = view.readOnly;
  const tools: Tool[] = [
    tool(
      view,
      "mssql_query",
      ro
        ? "Execute a read-only SQL query. Accepts: a single SELECT / WITH...SELECT; a batch led by DECLARE, INSERT, or CREATE TABLE # that writes ONLY to session-local #temp tables or @table variables; or EXEC of an allow-listed stored procedure that does not write to a persistent table. Use 'parameters' for values instead of string literals. Results are paged (maxRows/offset); JSON, Markdown or CSV."
        : "Execute a SQL query. This connection is in WRITE mode: SELECT, INSERT, UPDATE, DELETE and DDL are permitted, but server-level administrative statements (xp_cmdshell, sp_configure, DROP/ALTER DATABASE, RESTORE, BACKUP, login/permission changes, SHUTDOWN, KILL, OPENROWSET, dynamic SQL) are always blocked. Writes may require confirmation (a preview plus confirmationToken, or a prompt to the user). Use 'parameters' for values. Reports rows affected.",
      {
        query: {
          type: "string",
          description: ro
            ? "The SQL to execute. Must be read-only."
            : "The SQL to execute. Data modification and DDL are allowed; server-level administrative statements are blocked.",
        },
        parameters: PARAMETERS_SCHEMA,
        maxRows: { type: "number", description: "Rows per page (default 100, max 1000).", default: 100 },
        offset: { type: "number", description: "Row offset into the first result set for paging (default 0).", default: 0 },
        ...(view.anyWritable
          ? {
              preview: { type: "boolean", description: "Write mode: show what a write would do (statements, target tables, estimated rows) without executing it." },
              dryRun: { type: "boolean", description: "With preview or confirmation: also run the write inside a transaction that is rolled back, to report exact rows affected." },
              confirmationToken: { type: "string", description: "Token from a previous write preview, to execute that exact statement." },
            }
          : {}),
        response_format: { ...FORMAT_ALL, default: "json" },
      },
      ["query"],
      { readOnly: ro, destructive: !ro, idempotent: ro }
    ),
    tool(
      view,
      "mssql_explain",
      "Show the execution plan of a statement: 'estimated' (compiled, nothing executed) or 'actual' (executed inside a transaction that is always rolled back, with real row counts). Summarizes statements, costliest operators, estimate-vs-actual misestimates, missing-index suggestions and plan warnings. The statement must pass the same guard as mssql_query. Needs the SHOWPLAN permission.",
      {
        query: { type: "string", description: "The statement to explain." },
        parameters: PARAMETERS_SCHEMA,
        mode: { type: "string", enum: ["estimated", "actual"], default: "estimated", description: "estimated (default) or actual." },
        includeXml: { type: "boolean", description: "Also return the raw showplan XML (large)." },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      },
      ["query"]
    ),
    tool(
      view,
      "mssql_execute_procedure",
      ro
        ? "Execute an allow-listed, read-only stored procedure with typed parameters and OUTPUT parameters; returns every result set, the return value and output values. The procedure must be in the connection's allowedProcedures and its definition must not write to persistent tables."
        : "Execute a stored procedure with typed parameters and OUTPUT parameters; returns every result set, the return value and output values. Subject to the connection's allowedProcedures (if set) and write confirmation.",
      {
        procedure: { type: "string", description: "Procedure name: 'proc', 'schema.proc' or 'database.schema.proc'." },
        parameters: {
          ...PARAMETERS_SCHEMA,
          description:
            (PARAMETERS_SCHEMA.description as string) + ' Mark output parameters with {"type": "int", "output": true}.',
        },
        maxRows: { type: "number", description: "Rows returned per result set (default 100, max 1000).", default: 100 },
        ...(view.anyWritable ? { confirmationToken: { type: "string", description: "Token from a previous preview (write mode)." } } : {}),
        response_format: { ...FORMAT_MD_JSON, default: "json" },
      },
      ["procedure"],
      { readOnly: ro, destructive: !ro, idempotent: false }
    ),
    tool(
      view,
      "mssql_get_schema",
      "Columns, data types, defaults, primary and foreign keys of base tables. Filter by tableName ('Table', 'schema.Table' or 'db.schema.Table') or schemaName; capped at 'limit' tables.",
      {
        tableName: { type: "string", description: "Table to describe." },
        schemaName: { type: "string", description: "Only tables in this schema." },
        limit: { type: "number", description: "Maximum tables (default 50, max 500).", default: 50 },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_get_stored_procedures",
      "Stored procedures with their parameters. Full definitions (not truncated) are included when procedureName is given or includeDefinition is true.",
      {
        procedureName: { type: "string", description: "Procedure name ('proc' or 'schema.proc')." },
        includeDefinition: { type: "boolean", description: "Include the source (default: only when procedureName is given)." },
        limit: { type: "number", description: "Maximum procedures (default 50, max 500).", default: 50 },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_monitor_locks",
      "Current locks held/requested by user sessions (sys.dm_tran_locks), longest waits first, capped at 'limit' rows. Needs VIEW SERVER STATE.",
      {
        limit: { type: "number", description: "Maximum rows (default 200, max 5000).", default: 200 },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_monitor_usage",
      "Resource usage: active sessions/requests, blocked sessions, buffer-cache usage per database (or Azure SQL Database resource stats), and top queries by CPU. Needs VIEW SERVER STATE (VIEW DATABASE STATE on Azure SQL Database).",
      {
        topQueries: { type: "number", description: "Number of top queries (default 10, max 100).", default: 10 },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_test_connection",
      "Test connectivity: server name, version, edition (with engine limits), current database, login, and this connection's mode.",
      { response_format: { ...FORMAT_MD_JSON, default: "markdown" } }
    ),
    tool(
      view,
      "mssql_list_connections",
      "List the named connections this caller may use, with their mode (read-only/write), default database, allowed databases, and whether an access policy or write confirmation applies. Never shows credentials.",
      { response_format: { ...FORMAT_MD_JSON, default: "markdown" } },
      [],
      { scoped: false }
    ),
    tool(
      view,
      "mssql_list_databases",
      "Databases on the server with state, recovery model and compatibility level (filtered to the connection's allowed databases, if configured).",
      { response_format: { ...FORMAT_ALL, default: "markdown" } }
    ),
    tool(
      view,
      "mssql_list_tables",
      "Tables with row counts and size, optionally filtered by schema.",
      {
        schemaName: { type: "string", description: "Only tables in this schema." },
        limit: { type: "number", description: "Maximum tables (default 500, max 5000).", default: 500 },
        response_format: { ...FORMAT_ALL, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_sample_data",
      "Preview the first N rows of a table. Accepts 'Table', 'schema.Table' or 'database.schema.Table' (Unicode names such as Thai are supported).",
      {
        tableName: { type: "string", description: "Table to sample." },
        rows: { type: "number", description: "Rows to return (default 10, max 100).", default: 10 },
        response_format: { ...FORMAT_ALL, default: "markdown" },
      },
      ["tableName"]
    ),
    tool(
      view,
      "mssql_get_relationships",
      "Foreign-key relationships (from_table.column → to_table.column) with referential actions; optionally for one table.",
      {
        tableName: { type: "string", description: "Only relationships involving this table ('Table' or 'schema.Table')." },
        response_format: { ...FORMAT_ALL, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_get_constraints",
      "Primary key, unique, foreign key, CHECK and DEFAULT constraints with their columns and definitions; flags disabled / not-trusted constraints.",
      {
        tableName: { type: "string", description: "Only this table ('Table' or 'schema.Table')." },
        types: {
          type: "array",
          items: { type: "string", enum: ["primary_key", "unique", "foreign_key", "check", "default"] },
          description: "Constraint kinds to include (default: all).",
        },
        response_format: { ...FORMAT_ALL, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_get_views",
      "Views with their SQL definitions, capped at 'limit'.",
      {
        viewName: { type: "string", description: "View name ('view' or 'schema.view')." },
        includeDefinition: { type: "boolean", description: "Include the SQL definition (default true)." },
        limit: { type: "number", description: "Maximum views (default 50, max 500).", default: 50 },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_search_objects",
      "Find tables, views, procedures, functions, triggers, synonyms, sequences and columns by NAME (substring, or wildcards * and ?).",
      {
        pattern: { type: "string", description: "Name fragment, or a wildcard pattern like 'cust*' or '*_id'." },
        types: {
          type: "array",
          items: { type: "string", enum: Object.keys(OBJECT_TYPE_CODES) },
          description: "Object kinds to search (default: all).",
        },
        schemaName: { type: "string", description: "Only this schema." },
        includeColumns: { type: "boolean", description: "Also match column names (default true)." },
        limit: { type: "number", description: "Maximum matches (default 100, max 1000).", default: 100 },
        response_format: { ...FORMAT_ALL, default: "markdown" },
      },
      ["pattern"]
    ),
    tool(
      view,
      "mssql_search_definitions",
      "Search the SQL source of procedures, functions, views and triggers for a literal text (e.g. a column or table name).",
      {
        searchText: { type: "string", description: "Text to find in object definitions." },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      },
      ["searchText"]
    ),
    tool(
      view,
      "mssql_get_dependencies",
      "What uses a table, view, procedure or function (views, procedures, triggers, foreign keys, synonyms), and what it uses. Check this before changing or dropping an object.",
      {
        objectName: { type: "string", description: "Object name ('Name' or 'schema.Name')." },
        direction: { type: "string", enum: ["both", "used_by", "uses"], default: "both", description: "Which side to list." },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      },
      ["objectName"]
    ),
    tool(
      view,
      "mssql_profile_table",
      "Profile a table's columns: null %, distinct count, min/max, average and stdev (numeric), average/max length (text), and the most frequent values. Use sampleRows on large tables.",
      {
        tableName: { type: "string", description: "Table to profile." },
        columns: { type: "array", items: { type: "string" }, description: "Only these columns (default: all, up to 60)." },
        sampleRows: { type: "number", description: "Profile only the first N rows (bounds the cost on large tables)." },
        topValues: { type: "number", description: "Most frequent values per column (0–10, default 3; first 20 columns).", default: 3 },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      },
      ["tableName"]
    ),
    tool(
      view,
      "mssql_analyze_indexes",
      "Indexes with their columns and usage (seeks/scans/lookups/updates), indexes that are never read, redundant indexes, and the optimizer's missing-index suggestions.",
      {
        tableName: { type: "string", description: "Only this table ('Table' or 'schema.Table')." },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_analyze_storage",
      "Largest tables by size and the database's data/log files.",
      {
        topTables: { type: "number", description: "Number of tables (default 20, max 200).", default: 20 },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_index_fragmentation",
      "Index fragmentation with REBUILD/REORGANIZE recommendations and ready-to-run maintenance statements (ONLINE where the edition supports it). Does not execute anything.",
      {
        tableName: { type: "string", description: "Only this table." },
        minPageCount: { type: "number", description: "Ignore indexes smaller than this many pages (default 100).", default: 100 },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_top_queries",
      "Most expensive cached queries (sys.dm_exec_query_stats) by cpu, duration, reads, writes, memory or executions.",
      {
        metric: { type: "string", enum: ["cpu", "duration", "reads", "writes", "memory", "executions"], default: "cpu", description: "Ranking metric." },
        top: { type: "number", description: "Number of queries (default 10, max 50).", default: 10 },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_query_store",
      "Query Store analysis (survives restarts and plan-cache eviction): 'status', 'top' queries by metric over the last N hours, 'regressed' queries (recent vs previous window), 'plan_history' for a query, and 'forced_plans'. Read-only.",
      {
        mode: { type: "string", enum: ["status", "top", "regressed", "plan_history", "forced_plans"], default: "top", description: "Analysis to run." },
        metric: { type: "string", enum: [...QS_METRICS.keys()], default: "duration", description: "Ranking metric for 'top'." },
        hours: { type: "number", description: "Time window in hours (default 24).", default: 24 },
        top: { type: "number", description: "Rows to return (default 10, max 100).", default: 10 },
        queryId: { type: "number", description: "Query Store query_id (for plan_history)." },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_performance_health",
      "Health check: top waits (benign waits filtered), memory and workload counters, and rule-based recommendations.",
      { response_format: { ...FORMAT_MD_JSON, default: "markdown" } }
    ),
    tool(
      view,
      "mssql_health_check",
      "Server health check with prioritized findings: risky configuration and database settings, missing backups, CHECKDB age and damaged pages, failed Agent jobs, slow disks. Read-only.",
      {
        sections: { type: "array", items: { type: "string", enum: Object.keys(HEALTH_SECTIONS) }, description: "Sections to check (default: all)." },
        details: { type: "boolean", description: "Also return the rows behind the findings (default false)." },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_find_blocking",
      "Live blocking chains (blocked ← blocker) and lead blockers, including idle sessions holding open transactions, with the SQL of both sides.",
      { response_format: { ...FORMAT_MD_JSON, default: "markdown" } }
    ),
    tool(
      view,
      "mssql_get_deadlocks",
      "Recent deadlocks with victim, processes and their SQL: from the system_health session (ring buffer or event files) on SQL Server, or from database-scoped Extended Events sessions on Azure SQL Database.",
      {
        maxEvents: { type: "number", description: "Maximum deadlocks (default 5, max 25).", default: 5 },
        source: { type: "string", enum: ["ring_buffer", "file"], default: "ring_buffer", description: "system_health ring buffer (recent) or event files (longer history)." },
        response_format: { ...FORMAT_MD_JSON, default: "markdown" },
      }
    ),
    tool(
      view,
      "mssql_job_start",
      "Start a long read-only query in the background and return a job id immediately. Poll with mssql_job_status, cancel with mssql_job_cancel. Results (up to the job row limit) are kept for an hour.",
      { query: { type: "string", description: "Read-only SQL to run." }, parameters: PARAMETERS_SCHEMA },
      ["query"]
    ),
    tool(
      view,
      "mssql_job_status",
      "Status of a background job; when finished, returns a page of its rows.",
      {
        jobId: { type: "string", description: "Job id from mssql_job_start." },
        offset: { type: "number", description: "Row offset (default 0)." },
        maxRows: { type: "number", description: "Rows per page (default 100, max 1000)." },
        response_format: { ...FORMAT_ALL, default: "json" },
      },
      ["jobId"],
      { scoped: false }
    ),
    tool(view, "mssql_job_cancel", "Cancel a running background job (the query is cancelled on the server).", { jobId: { type: "string", description: "Job id." } }, ["jobId"], {
      scoped: false,
      readOnly: true,
      idempotent: true,
    }),
    tool(view, "mssql_job_list", "List this caller's background jobs.", {}, [], { scoped: false }),
  ];

  if (view.exportEnabled) {
    tools.push(
      tool(
        view,
        "mssql_export_query",
        "Run a read query and stream the full result set to a CSV, JSON or JSON-lines file in the server's export directory (not returned in the response). Returns the file path, row count and size.",
        {
          query: { type: "string", description: "SQL whose first result set is exported." },
          parameters: PARAMETERS_SCHEMA,
          fileName: { type: "string", description: "Plain file name (no directories); the extension is added if missing." },
          format: { type: "string", enum: ["csv", "json", "jsonl"], default: "csv", description: "File format." },
          overwrite: { type: "boolean", description: "Replace an existing file (default false)." },
        },
        ["query", "fileName"],
        { readOnly: false, destructive: false, idempotent: false }
      )
    );
  }

  for (const t of settings().customTools ?? []) {
    const props: Record<string, JsonSchema> = {};
    const required: string[] = [];
    for (const p of t.parameters ?? []) {
      const jsonType = ["int", "bigint", "decimal", "float"].includes(p.type) ? "number" : p.type === "bit" || p.type === "boolean" ? "boolean" : "string";
      props[p.name] = { type: jsonType, description: `${p.description ?? p.name} (${p.type})`, ...(p.default !== undefined ? { default: p.default } : {}) };
      if (p.required) required.push(p.name);
    }
    props.maxRows = { type: "number", description: "Rows per page (default 100, max 1000)." };
    props.offset = { type: "number", description: "Row offset (default 0)." };
    props.response_format = { ...FORMAT_ALL, default: "json" };
    const conn = settings().connections?.[t.connection ?? settings().defaultConnection ?? ""];
    const writable = conn ? conn.readOnly === false : false;
    if (writable) props.confirmationToken = { type: "string", description: "Token from a previous write preview." };
    tools.push({
      name: t.name,
      description: t.description,
      inputSchema: { type: "object", properties: props, ...(required.length ? { required } : {}) },
      annotations: { readOnlyHint: !writable, destructiveHint: writable, idempotentHint: !writable, openWorldHint: false },
    } as Tool);
  }
  return tools;
}

// Handlers by tool name. "scoped" tools run inside a connection/database
// context resolved from the call's 'connection' and 'database' arguments.
type ToolHandler = (args: any) => Promise<string>;

const TOOL_HANDLERS: Record<string, ToolHandler> = {
  mssql_query: handleMssqlQuery,
  mssql_explain: handleExplain,
  mssql_execute_procedure: handleExecuteProcedure,
  mssql_get_schema: handleMssqlGetSchema,
  mssql_get_stored_procedures: handleMssqlGetStoredProcedures,
  mssql_monitor_locks: handleMssqlMonitorLocks,
  mssql_monitor_usage: handleMssqlMonitorUsage,
  mssql_test_connection: handleTestConnection,
  mssql_list_connections: handleListConnections,
  mssql_list_databases: handleListDatabases,
  mssql_list_tables: handleListTables,
  mssql_sample_data: handleSampleData,
  mssql_get_relationships: handleGetRelationships,
  mssql_get_constraints: handleGetConstraints,
  mssql_get_views: handleGetViews,
  mssql_search_objects: handleSearchObjects,
  mssql_search_definitions: handleSearchDefinitions,
  mssql_get_dependencies: handleGetDependencies,
  mssql_profile_table: handleProfileTable,
  mssql_analyze_indexes: handleAnalyzeIndexes,
  mssql_analyze_storage: handleAnalyzeStorage,
  mssql_index_fragmentation: handleIndexFragmentation,
  mssql_top_queries: handleTopQueries,
  mssql_query_store: handleQueryStore,
  mssql_performance_health: handlePerformanceHealth,
  mssql_health_check: handleHealthCheck,
  mssql_find_blocking: handleFindBlocking,
  mssql_get_deadlocks: handleGetDeadlocks,
  mssql_job_start: handleJobStart,
  mssql_job_status: handleJobStatus,
  mssql_job_cancel: handleJobCancel,
  mssql_job_list: handleJobList,
  mssql_export_query: handleExportQuery,
};

// Legacy export kept for anything that imported the static list.
const TOOLS: Tool[] = [];

// Tool handlers

// For an EXEC <proc>, verify the procedure is (a) on the allow-list of the
// current connection and (b) does not write to a persistent table. Throws with
// a descriptive message if not. The definition is read from the database the
// current call is using.
async function assertExecProcIsReadOnly(procName: string): Promise<void> {
  const allowed = callContext.getStore() ? currentProfile().allowedProcedures : ALLOWED_PROCEDURES;
  if (allowed.size === 0) {
    throw new Error(
      "Executing stored procedures is disabled. Set MSSQL_ALLOWED_PROCEDURES (or the connection's allowedProcedures) to a comma-separated allow-list to enable it."
    );
  }
  if (!allowed.has(normalizeProcName(procName))) {
    throw new Error(`Stored procedure '${procName}' is not on the allowed list (MSSQL_ALLOWED_PROCEDURES).`);
  }

  const dbPool = await getPool();
  const definitionResult = await dbPool
    .request()
    .input("procName", sql.NVarChar, procName)
    .query("SELECT OBJECT_DEFINITION(OBJECT_ID(@procName)) AS definition");

  const definition: string | null = definitionResult.recordset[0]?.definition ?? null;
  if (!definition) {
    throw new Error(
      `Could not read the definition of '${procName}' (it may not exist or VIEW DEFINITION is not granted). Refusing to execute.`
    );
  }

  // Strip the CREATE PROCEDURE header before analysis — otherwise the
  // header itself would trip the CREATE PROC red flag. (A WITH EXECUTE AS
  // clause is intentionally NOT stripped: privilege-escalating procs are
  // rejected by the EXEC red flag, which is the conservative choice here.)
  const body = definition.replace(/^[\s\S]*?CREATE\s+(?:OR\s+ALTER\s+)?PROC(?:EDURE)?\s+/i, "");

  if (writesToPersistentTable(body, { batch: false })) {
    throw new Error(
      `Stored procedure '${procName}' writes to a persistent table or global ##temp (or uses dynamic SQL / nested EXEC / DBCC) and cannot be executed by this read-only server.`
    );
  }
}

// ---------------------------------------------------------------------------
// Parameter binding
//
// Caller-supplied values are sent as real SQL parameters (sp_executesql), never
// spliced into the statement text. Types are inferred from the JSON value or
// given explicitly as { "value": ..., "type": "int" }.
// ---------------------------------------------------------------------------
type ParamTypeName =
  | "string"
  | "nvarchar"
  | "varchar"
  | "int"
  | "bigint"
  | "smallint"
  | "tinyint"
  | "decimal"
  | "float"
  | "bit"
  | "boolean"
  | "date"
  | "datetime"
  | "datetime2"
  | "datetimeoffset"
  | "time"
  | "uniqueidentifier"
  | "varbinary";

interface BoundParam {
  name: string;
  value: unknown;
  type: ParamTypeName | null;
  output: boolean;
}

const PARAM_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

function sqlTypeFor(type: ParamTypeName | null, value: unknown): sql.ISqlType | (() => sql.ISqlType) {
  switch (type) {
    case "string":
    case "nvarchar":
      return sql.NVarChar(sql.MAX);
    case "varchar":
      return sql.VarChar(sql.MAX);
    case "int":
      return sql.Int;
    case "bigint":
      return sql.BigInt;
    case "smallint":
      return sql.SmallInt;
    case "tinyint":
      return sql.TinyInt;
    case "decimal":
      return sql.Decimal(38, 10);
    case "float":
      return sql.Float;
    case "bit":
    case "boolean":
      return sql.Bit;
    case "date":
      return sql.Date;
    case "datetime":
      return sql.DateTime;
    case "datetime2":
      return sql.DateTime2(7);
    case "datetimeoffset":
      return sql.DateTimeOffset(7);
    case "time":
      return sql.Time(7);
    case "uniqueidentifier":
      return sql.UniqueIdentifier;
    case "varbinary":
      return sql.VarBinary(sql.MAX);
    default:
      if (typeof value === "boolean") return sql.Bit;
      if (typeof value === "number") {
        if (Number.isInteger(value)) return Math.abs(value) <= 2147483647 ? sql.Int : sql.BigInt;
        return sql.Float;
      }
      return sql.NVarChar(sql.MAX);
  }
}

// T-SQL type to DECLARE a parameter as, for compiling an estimated plan.
// SQL Server returns no showplan for an RPC (sp_executesql) call, so a
// parameterized statement is compiled as "DECLARE @p <type>; <statement>"
// instead. No value is assigned: the optimizer does not sniff local
// variables, so the plan is the same, and no caller value becomes SQL text.
function tsqlTypeFor(type: ParamTypeName | null, value: unknown): string {
  switch (type) {
    case "string":
    case "nvarchar":
      return "nvarchar(max)";
    case "varchar":
      return "varchar(max)";
    case "decimal":
      return "decimal(38,10)";
    case "boolean":
      return "bit";
    case "datetime2":
      return "datetime2(7)";
    case "datetimeoffset":
      return "datetimeoffset(7)";
    case "time":
      return "time(7)";
    case "varbinary":
      return "varbinary(max)";
    case null:
      if (typeof value === "boolean") return "bit";
      if (typeof value === "number") {
        if (Number.isInteger(value)) return Math.abs(value) <= 2147483647 ? "int" : "bigint";
        return "float";
      }
      return "nvarchar(max)";
    default:
      return type; // int, bigint, smallint, tinyint, float, bit, date, datetime, uniqueidentifier
  }
}

const PARAM_TYPES: ParamTypeName[] = [
  "string", "nvarchar", "varchar", "int", "bigint", "smallint", "tinyint", "decimal", "float", "bit", "boolean",
  "date", "datetime", "datetime2", "datetimeoffset", "time", "uniqueidentifier", "varbinary",
];

function coerceParamValue(value: unknown, type: ParamTypeName | null): unknown {
  if (value instanceof Date || Buffer.isBuffer(value)) return value;
  if (value === null || value === undefined) return null;
  if ((type === "date" || type === "datetime" || type === "datetime2" || type === "datetimeoffset") && typeof value === "string") {
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) throw new Error(`'${value}' is not a valid ${type}.`);
    return d;
  }
  if (type === "varbinary" && typeof value === "string") {
    const hex = value.replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) throw new Error("varbinary parameters must be hex strings.");
    return Buffer.from(hex, "hex");
  }
  if ((type === "bit" || type === "boolean") && typeof value === "string") return value === "true" || value === "1";
  if (value !== null && typeof value === "object") throw new Error("Parameter values must be strings, numbers, booleans or null.");
  return value;
}

function parseParameters(raw: unknown): BoundParam[] {
  if (raw === undefined || raw === null) return [];
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("'parameters' must be an object mapping parameter names (without @) to values.");
  }
  const out: BoundParam[] = [];
  for (const [rawName, spec] of Object.entries(raw as Record<string, unknown>)) {
    const name = rawName.replace(/^@/, "");
    if (!PARAM_NAME_RE.test(name)) throw new Error(`Invalid parameter name '${rawName}'.`);
    if (name.toLowerCase().startsWith("__mcp")) throw new Error(`Parameter names starting with __mcp are reserved.`);
    let value: unknown = spec;
    let type: ParamTypeName | null = null;
    let output = false;
    if (spec !== null && typeof spec === "object" && !Array.isArray(spec)) {
      const s = spec as { value?: unknown; type?: string; output?: boolean };
      value = s.value ?? null;
      if (s.type !== undefined) {
        const t = String(s.type).toLowerCase() as ParamTypeName;
        if (!PARAM_TYPES.includes(t)) throw new Error(`Parameter '${name}': unsupported type '${s.type}'. Use one of: ${PARAM_TYPES.join(", ")}.`);
        type = t;
      }
      output = s.output === true;
    }
    out.push({ name, value: coerceParamValue(value, type), type, output });
  }
  if (out.length > 200) throw new Error("At most 200 parameters are allowed.");
  return out;
}

function bindParameters(request: sql.Request, params: BoundParam[]): void {
  for (const p of params) {
    const t = sqlTypeFor(p.type, p.value);
    if (p.output) request.output(p.name, t as sql.ISqlType, p.value ?? null);
    else request.input(p.name, t as sql.ISqlType, p.value);
  }
}

// ---------------------------------------------------------------------------
// The guard: every tool that runs caller-influenced SQL goes through here.
// ---------------------------------------------------------------------------
function rejectStatement(category: string, reason: string, query: string): never {
  auditLog({ event: "rejected", tool: currentCtx().toolName, category, reason, query: truncateForLog(query) });
  throw new Error(reason);
}

interface GuardResult {
  /** True when the statement only reads (or writes session-local temp objects). */
  isRead: boolean;
  classification: QueryClassification;
  /** Hides values this caller may not see; null when masking does not apply. */
  masker: Masker | null;
}

async function guardStatement(query: string, params: BoundParam[], opts: { skipPolicy?: boolean } = {}): Promise<GuardResult> {
  if (typeof query !== "string" || query.trim() === "") {
    throw new Error("'query' is required and must be a non-empty string.");
  }
  if (query.length > 1_000_000) throw new Error("Statement is larger than 1,000,000 characters.");

  // Server-level dangerous statements are blocked in BOTH modes.
  const dangerous = findDangerousStatement(query);
  if (dangerous) {
    rejectStatement(
      "dangerous",
      `This statement is always blocked: ${dangerous}. Server-level and destructive administrative operations are never allowed through this tool.`,
      query
    );
  }

  const profile = currentProfile();
  // With a session context configured (the key Row-Level Security policies
  // read), the caller must not be able to overwrite it mid-session.
  if (profile.sessionContext && /(?<![A-Z0-9_])SP_SET_SESSION_CONTEXT(?![A-Z0-9_])/i.test(sanitizeForAnalysis(query))) {
    rejectStatement("session-context", "sp_set_session_context is managed by the server for this connection and cannot be called directly.", query);
  }

  const classification = classifyQuery(query);
  const isRead = classification.kind === "read";
  if (profile.readOnly) {
    if (classification.kind === "rejected") {
      rejectStatement(
        "read-only",
        `Read-only mode (MSSQL_READ_ONLY=true): only read-only queries are allowed (${classification.reason}). Use a SELECT / WITH...SELECT, a DECLARE/INSERT/CREATE TABLE # batch that writes only to LOCAL #temp/@table variables (global ##temp is not allowed), or EXEC of a whitelisted read-only procedure.`,
        query
      );
    }
    if (classification.kind === "exec") {
      try {
        await assertExecProcIsReadOnly(classification.procName);
      } catch (err) {
        rejectStatement("procedure", (err as Error).message, query);
      }
    }
  }

  const hide = currentCtx().mask?.hide;
  let refs: PlanReferences[] = [];
  if (hide || ((profile.policy || profile.allowedDatabases) && !opts.skipPolicy)) {
    // Refused before anything is compiled: even compiling under SHOWPLAN_XML
    // executes SET statements, so `SET QUOTED_IDENTIFIER OFF` would change the
    // diag connection that verifies the next caller's statement.
    const sessionChange = findReadOnlyForbidden(query);
    if (sessionChange === "SET <session option>" || sessionChange === "USE") {
      rejectStatement("policy", `Access policy: ${sessionChange} statements are not allowed on a connection with an access policy, database allow-list or masking; they change how later statements are verified.`, query);
    }
    refs = await enforcePolicy(query, params);
  }
  return {
    isRead: isRead || (profile.readOnly && classification.kind === "exec"),
    classification,
    masker: hide ? await buildMasker(query, params, refs, hide) : null,
  };
}

// ---------------------------------------------------------------------------
// Execution plans
//
// SET SHOWPLAN_XML / SET STATISTICS XML are SESSION settings, so the SET and
// the statement must run on the same physical connection. Plans are captured
// inside a transaction (which pins one connection) on a dedicated "diag" pool
// that ordinary queries never use, and the transaction is ALWAYS rolled back —
// an actual plan executes the statement, and this guarantees its writes (in
// write mode) do not persist. If resetting the session fails, the diag pool is
// discarded rather than reused.
// ---------------------------------------------------------------------------
const SHOWPLAN_COLUMN = "Microsoft SQL Server 2005 XML Showplan";

// tedious' defaults for a new connection (NOEXEC / PARSEONLY / FMTONLY first,
// since while they are ON later statements would not run).
const DIAG_SESSION_RESET =
  "SET NOEXEC OFF; SET PARSEONLY OFF; SET FMTONLY OFF; SET QUOTED_IDENTIFIER ON; SET ANSI_NULLS ON; " +
  "SET ANSI_PADDING ON; SET ANSI_WARNINGS ON; SET CONCAT_NULL_YIELDS_NULL ON; SET ARITHABORT ON; " +
  "SET NUMERIC_ROUNDABORT OFF; SET IMPLICIT_TRANSACTIONS OFF; SET ROWCOUNT 0;";

interface CapturedPlan {
  plans: string[];
  resultSets: Array<{ columns: string[]; rows: Record<string, unknown>[]; truncated: boolean }>;
  rowsAffected: number[];
}

/** Remove the "DECLARE @p <type>;" lines capturePlan adds from a plan's statement text. */
function stripDeclaredParams(text: string, params: BoundParam[]): string {
  let out = text;
  for (const p of params) {
    const m = new RegExp(`^\\s*DECLARE\\s+@${p.name}\\s+[^;]*;\\s*`, "i").exec(out);
    if (m) out = out.slice(m[0].length);
  }
  return out;
}

// Statements that would end (or restart) the transaction an actual plan or a
// dry run executes inside; with them, "always rolled back" would not hold.
const TRANSACTION_CONTROL_RE = /(?<![A-Z0-9_@#$])(?:COMMIT|ROLLBACK|SAVE\s+TRAN(?:SACTION)?|BEGIN\s+(?:DISTRIBUTED\s+)?TRAN(?:SACTION)?|IMPLICIT_TRANSACTIONS)(?![A-Z0-9_$])/i;

// A trigger can COMMIT every transaction level (WHILE @@TRANCOUNT > 0 COMMIT),
// which no wrapping transaction can stop. Before executing a statement "for a
// rolled-back preview" on a write-enabled connection, compile it and refuse if
// it is not plain DML (DDL fires DDL triggers), touches another database, or
// touches any table or view that has a trigger.
async function assertNoTriggerCanCommit(query: string, params: BoundParam[]): Promise<void> {
  const estimated = await capturePlan(query, params, "estimated");
  const objects = new Map<string, string>();
  for (const xml of estimated.plans) {
    const refs = extractPlanReferences(xml);
    for (const st of refs.statements) {
      if (st.hasPlan) continue;
      const type = st.type.toUpperCase();
      if (POLICY_NO_PLAN_OK.has(type) && type !== "EXECUTE PROC") continue;
      if (type === "CREATE TABLE" && /^[\s;]*CREATE\s+TABLE\s+#/i.test(st.text)) continue;
      throw new Error(`Dry runs and actual plans on a write-enabled connection support DML only; '${st.type}' could fire DDL triggers that escape the rollback.`);
    }
    if (refs.remote) throw new Error("Dry runs and actual plans cannot include linked-server access.");
    for (const o of refs.objects) {
      if (o.isTemp || (o.database ?? "").toLowerCase() === "mssqlsystemresource") continue;
      objects.set(`${o.database}|${o.schema}|${o.table}`.toLowerCase(), [o.database, o.schema, o.table].filter(Boolean).map((p) => `[${String(p).replace(/]/g, "]]")}]`).join("."));
    }
  }
  if (objects.size === 0) return;
  const req = (await getPool()).request();
  const names = [...objects.values()];
  names.forEach((n, i) => req.input(`o${i}`, sql.NVarChar(800), n));
  const rows = names.map((_n, i) => `(@o${i})`).join(", ");
  const result = await req.query(`
    SELECT v.name, DB_NAME() AS current_db, PARSENAME(v.name, 3) AS db_part,
      CASE WHEN OBJECT_ID(v.name) IS NULL THEN NULL
           ELSE CAST(OBJECTPROPERTY(OBJECT_ID(v.name), 'HasAfterTrigger') AS int) | CAST(OBJECTPROPERTY(OBJECT_ID(v.name), 'HasInsteadOfTrigger') AS int) END AS has_trigger
    FROM (VALUES ${rows}) AS v(name)`);
  for (const r of result.recordset as Array<{ name: string; current_db: string; db_part: string | null; has_trigger: number | null }>) {
    if (r.db_part && r.db_part.toLowerCase() !== String(r.current_db).toLowerCase()) {
      throw new Error(`Dry runs and actual plans on a write-enabled connection cannot touch another database (${r.name}).`);
    }
    if (r.has_trigger !== 0) {
      throw new Error(`Dry runs and actual plans are not available because ${r.name} has a trigger, which could commit and escape the rollback.`);
    }
  }
}

async function capturePlan(query: string, params: BoundParam[], mode: "estimated" | "actual", maxRows = 50): Promise<CapturedPlan> {
  const ctx = currentCtx();
  if (mode === "actual") {
    const analyzed = sanitizeForAnalysis(query);
    if (TRANSACTION_CONTROL_RE.test(analyzed)) {
      throw new Error("Actual plans and dry runs execute the statement inside a transaction that is rolled back, so the statement may not contain COMMIT, ROLLBACK, BEGIN/SAVE TRANSACTION or SET IMPLICIT_TRANSACTIONS.");
    }
    // A procedure can end the transaction from inside its body, where the text
    // check cannot see it. On a connection that allows writes, refuse.
    if (!ctx.profile.readOnly && /(?<![A-Z0-9_@#$])EXEC(?:UTE)?(?![A-Z0-9_$])/i.test(analyzed)) {
      throw new Error("Actual plans and dry runs of EXEC are not available on a write-enabled connection: a procedure could commit from inside its body and escape the rollback.");
    }
    if (!ctx.profile.readOnly) await assertNoTriggerCanCommit(query, params);
  }
  const pool = await getDiagPool();
  const setting = mode === "estimated" ? "SHOWPLAN_XML" : "STATISTICS XML";
  const tx = pool.transaction();
  // begin() without a level would reset the connection to READ COMMITTED.
  await tx.begin(isolationLevelOf(ctx.profile.conn));
  let sessionReset = false;
  const onAbort = () => {
    tx.rollback().catch(() => {});
  };
  ctx.signal?.addEventListener("abort", onAbort, { once: true });
  try {
    // Start every capture from the driver's default session options, whatever
    // an earlier statement on this pooled connection left behind: the plan
    // must be compiled the way the main pool will run the statement.
    await tx.request().batch(DIAG_SESSION_RESET);
    await tx.request().batch(`SET ${setting} ON`);
    // Second, nested level: a COMMIT the checks above missed (e.g. in a
    // trigger) only decrements @@TRANCOUNT instead of committing.
    if (mode === "actual") await tx.request().batch("BEGIN TRANSACTION");
    const req = tx.request();
    let result: sql.IResult<unknown>;
    if (mode === "estimated") {
      // An estimated plan executes nothing, so session context is irrelevant,
      // and parameters are declared rather than bound (see tsqlTypeFor).
      const declare = params.map((p) => `DECLARE @${p.name} ${tsqlTypeFor(p.type, p.value)};\n`).join("");
      result = await req.batch(declare + query);
    } else {
      // Session context matters for an ACTUAL plan: the statement really runs
      // and RLS predicates apply.
      bindParameters(req, params);
      const prefix = sessionContextPrefix(ctx.profile.sessionContext);
      result = params.length > 0 || prefix ? await req.query(prefix + query) : await req.batch(query);
    }
    const plans: string[] = [];
    const resultSets: CapturedPlan["resultSets"] = [];
    for (const rs of (result.recordsets ?? []) as unknown as Array<Record<string, unknown>[] & { columns?: Record<string, unknown> }>) {
      const cols = Object.keys(rs.columns ?? rs[0] ?? {});
      if (cols.length === 1 && cols[0] === SHOWPLAN_COLUMN) {
        for (const row of rs) plans.push(String(row[SHOWPLAN_COLUMN] ?? ""));
      } else {
        resultSets.push({ columns: cols, rows: rs.slice(0, maxRows), truncated: rs.length > maxRows });
      }
    }
    if (mode === "actual") {
      const tc = await tx.request().query("SELECT @@TRANCOUNT AS n");
      const n = Number((tc.recordset?.[0] as { n?: number } | undefined)?.n ?? 0);
      if (n < 2) {
        auditLog({ event: "rollback-escape", tool: ctx.toolName, trancount: n, query: truncateForLog(query) });
        throw new Error(`The statement changed the transaction level (@@TRANCOUNT ${n}, expected 2); its effects may not have been rolled back. Check the data.`);
      }
    }
    await tx.request().batch(`SET ${setting} OFF`);
    sessionReset = true;
    return { plans, resultSets, rowsAffected: (result.rowsAffected ?? []) as number[] };
  } finally {
    ctx.signal?.removeEventListener("abort", onAbort);
    await tx.rollback().catch(() => {});
    if (!sessionReset) {
      // Never let a connection that may still be in SHOWPLAN mode be reused.
      const key = `${ctx.profile.poolKey}|${ctx.database ?? ""}|diag`;
      discardPool(key, `could not reset SET ${setting}`, null);
    }
  }
}

// ---------------------------------------------------------------------------
// Object / column access policy
//
// Enforced from the optimizer's own compiled plan (estimated showplan): the
// engine resolves every table and column the statement touches — views are
// expanded to their base tables, synonyms resolved, SELECT * expanded, and
// columns used only in WHERE/JOIN/ORDER BY included. Matching names against
// that list avoids the blind spots of parsing SQL text.
//
// Conservative by design: if the statement cannot be compiled for
// verification, calls functions whose bodies the plan does not expand, or
// touches a linked server, it is refused while a policy is active.
// ---------------------------------------------------------------------------
function patternMatches(p: CompiledPattern, db: string | null, schema: string | null, table: string, column?: string): boolean {
  const eq = (pat: string | null, v: string | null) => pat === null || (v !== null && pat === v.toLowerCase());
  if (!eq(p.table, table)) return false;
  if (!eq(p.schema, schema)) return false;
  if (!eq(p.db, db)) return false;
  if (p.column !== null && column !== undefined && p.column !== column.toLowerCase()) return false;
  return true;
}

const SYSTEM_SCHEMAS = new Set(["sys", "information_schema"]);
const SYSTEM_DATABASES = new Set(["mssqlsystemresource"]);

function isSystemObject(db: string | null, schema: string | null): boolean {
  return (schema !== null && SYSTEM_SCHEMAS.has(schema.toLowerCase())) || (db !== null && SYSTEM_DATABASES.has(db.toLowerCase()));
}

// Statement types that run without a query plan and touch no table, so the
// plan has nothing to verify for them. EXECUTE PROC is listed because the
// procedure's own statements appear (and are checked) right after it.
//
// "SET ON/OFF" is deliberately NOT here: a session option such as
// QUOTED_IDENTIFIER OFF changes how the NEXT statement parses (`"Ssn"` becomes
// a string on one connection and a column on another), so the plan checked on
// the diag connection could differ from what runs on the main one.
const POLICY_NO_PLAN_OK = new Set([
  "ASSIGN", "COND", "PRINT", "BEGIN TRY", "END TRY", "BEGIN CATCH", "END CATCH",
  "RETURN NONE", "RETURN", "SELECT WITHOUT QUERY", "EXECUTE PROC", "GOTO", "LABEL", "WAITFOR", "BREAK", "CONTINUE",
]);

function checkReferencesAgainstPolicy(refs: PlanReferences, policy: CompiledPolicy): string | null {
  // Fail closed: any statement the engine lists without a plan we can verify
  // (DDL such as TRUNCATE/DROP/ALTER/CREATE INDEX, dynamic SQL strings, ...)
  // is refused, because its target never shows up as a plan object.
  for (const st of refs.statements) {
    if (st.hasPlan) continue;
    const type = st.type.toUpperCase();
    if (type === "EXECUTE PROC" && !st.expanded) {
      return "the statement executes a procedure whose body is not included in the plan (encrypted, CLR or extended procedure), so it cannot be verified against the access policy";
    }
    if (type === "EXECUTE PROC" && /\bsp_(?:executesql|sqlexec)\b/i.test(st.text)) {
      return "the statement runs dynamic SQL (sp_executesql) inside a procedure, which the plan does not expand and so cannot be verified against the access policy";
    }
    if (POLICY_NO_PLAN_OK.has(type)) continue;
    if (type === "CREATE TABLE" && /^[\s;]*CREATE\s+TABLE\s+#/i.test(st.text)) continue;
    return `the statement type '${st.type || st.element}' cannot be verified against the access policy (it has no query plan listing the objects it touches)`;
  }
  if (refs.remote) return "the statement accesses a linked server, which cannot be verified against the access policy";
  for (const fn of refs.functions) {
    if (LEAKY_FUNCTIONS.has(functionName(fn)) && (policy.allowLists.length > 0 || policy.deny.length > 0 || policy.denyColumns.length > 0)) {
      return `${functionName(fn)} returns raw values of any table, which cannot be verified against the access policy`;
    }
    if (!isSystemFunction(fn)) {
      return `the statement calls function ${fn}, whose body is not visible in the plan and so cannot be verified against the access policy`;
    }
  }
  for (const o of refs.objects) {
    if (o.isTemp) continue;
    const system = isSystemObject(o.database, o.schema);
    const label = [o.database, o.schema, o.table].filter(Boolean).join(".");
    for (const d of policy.deny) {
      if (patternMatches(d, o.database, o.schema, o.table)) return `access to ${label} is denied by policy (${d.source})`;
    }
    if (system && policy.allowSystemObjects) continue;
    for (const list of policy.allowLists) {
      if (!list.some((a) => patternMatches(a, o.database, o.schema, o.table))) {
        return `${label} is not in the allowed objects for this connection/role`;
      }
    }
  }
  for (const c of refs.columns) {
    if ((c.table.startsWith("#") && !c.table.startsWith("##")) || c.table.startsWith("@")) continue;
    for (const d of policy.denyColumns) {
      if (patternMatches(d, c.database, c.schema, c.table, c.column) && (d.column === null || d.column === c.column.toLowerCase())) {
        return `column ${[c.schema, c.table, c.column].filter(Boolean).join(".")} is denied by policy (${d.source}); if the query uses SELECT *, list the columns you need explicitly`;
      }
    }
    // Base tables behind an indexed view are listed as columns only.
    if (refs.indexedViews.length > 0) {
      for (const d of policy.deny) {
        if (patternMatches(d, c.database, c.schema, c.table)) return `access to ${[c.schema, c.table].filter(Boolean).join(".")} is denied by policy (${d.source})`;
      }
    }
  }
  return null;
}

// System functions that hand out table contents without naming the table.
// ponytail: a fixed list; extend it if SQL Server grows another one.
const LEAKY_FUNCTIONS = new Set(["dm_db_stats_histogram", "fn_dblog", "fn_dump_dblog"]);

const functionName = (fn: string): string => unbracketName(fn.split(".").pop() ?? "").toLowerCase();

function isSystemFunction(fn: string): boolean {
  const parts = fn.split(".").map((x) => unbracketName(x));
  return isSystemObject(parts.length >= 3 ? parts[parts.length - 3] : null, parts.length >= 2 ? parts[parts.length - 2] : null);
}

function unbracketName(s: string): string {
  const t = s.trim();
  return t.startsWith("[") && t.endsWith("]") ? t.slice(1, -1) : t;
}

// With only allowedDatabases set, statements are still verified (fail closed)
// so free SQL cannot reach other databases with three-part names or USE.
const NO_OBJECT_RESTRICTIONS: CompiledPolicy = { allowLists: [], deny: [], denyColumns: [], allowSystemObjects: true };

function checkDatabaseFence(refs: PlanReferences, allowed: string[]): string | null {
  if (refs.statements.some((st) => st.element === "StmtUseDb" || /^USE\b/i.test(st.type))) {
    return "USE is not allowed on this connection; pass the 'database' argument instead";
  }
  const ok = new Set(allowed.map((d) => d.toLowerCase()));
  for (const o of refs.objects) {
    if (o.isTemp || o.database === null) continue;
    const db = o.database.toLowerCase();
    // Local #temp tables and @table variables are skipped above (isTemp);
    // anything else in tempdb (##global, permanent tempdb tables) is shared.
    if (db === "mssqlsystemresource" || ok.has(db)) continue;
    return `database '${o.database}' is not in this connection's allowed databases (${allowed.join(", ")})`;
  }
  return null;
}

async function enforcePolicy(query: string, params: BoundParam[]): Promise<PlanReferences[]> {
  const profile = currentProfile();
  const policy = profile.policy ?? (profile.allowedDatabases ? NO_OBJECT_RESTRICTIONS : null);
  const mask = currentCtx().mask;
  if (!policy && !mask) return [];
  let captured: CapturedPlan;
  try {
    captured = await capturePlan(query, params, "estimated");
  } catch (err) {
    markCompileError(err);
    // Nothing ran, so a compile error is the caller's own mistake: show it (the
    // log gets the masked form). Only a missing permission needs explaining.
    if (maskingOn() && typeof (err as { number?: unknown }).number === "number" && (err as { number: number }).number !== 262) throw err;
    if (!policy) {
      rejectStatement("masking", `Masking is on and this statement could not be checked for hidden columns (${describeError(err)}). The login needs GRANT SHOWPLAN in this database.`, query);
    }
    rejectStatement(
      "policy",
      `An access policy or database allow-list is active and this statement could not be compiled for verification (${describeError(err)}). ` +
        "Batches that create #temp tables and then use them cannot be verified; rewrite as a single statement or a CTE.",
      query
    );
  }
  if (captured.plans.length === 0) {
    rejectStatement("policy", "An access policy, database allow-list or masking is active and no plan was produced to verify this statement against.", query);
  }
  const all: PlanReferences[] = [];
  for (const xml of captured.plans) {
    const refs = extractPlanReferences(xml);
    all.push(refs);
    const restricted = Boolean(policy && (policy.deny.length > 0 || policy.denyColumns.length > 0));
    if (refs.indexedViews.length > 0 && (restricted || mask)) refs.unverified = !(await addIndexedViewColumns(refs));
    if (refs.unverified && restricted) {
      rejectStatement("policy", "Access policy: the plan reads an indexed view whose base columns could not be listed (the login needs VIEW DEFINITION on it), so it cannot be verified.", query);
    }
    if (!policy) continue;
    const violation =
      checkReferencesAgainstPolicy(refs, policy) ?? (profile.allowedDatabases ? checkDatabaseFence(refs, profile.allowedDatabases) : null);
    if (violation) rejectStatement("policy", `Access policy: ${violation}.`, query);
  }
  return all;
}

/**
 * The optimizer can answer a query on a base table from an indexed view, and
 * then lists only the view's own (possibly renamed) columns. Add the base
 * columns behind it. False when they cannot be determined.
 */
async function addIndexedViewColumns(refs: PlanReferences): Promise<boolean> {
  const quote = (n: string) => `[${n.replace(/\]/g, "]]")}]`;
  try {
    for (const v of refs.indexedViews) {
      const { recordset } = await (await getPool())
        .request()
        .input("view", sql.NVarChar, `${quote(v.schema ?? "dbo")}.${quote(v.table)}`)
        .query(`
          SELECT referenced_schema_name AS s, referenced_entity_name AS t, referenced_minor_name AS c
          FROM ${v.database ? `${quote(v.database)}.` : ""}sys.dm_sql_referenced_entities(@view, 'OBJECT') WHERE referenced_minor_name IS NOT NULL`);
      if (recordset.length === 0) return false;
      for (const r of recordset) refs.columns.push({ database: v.database, schema: r.s, table: r.t, column: r.c });
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Decide what to hide in this statement's results. Only output columns that are
 * PROVEN to be a plain, harmless table column are shown once the statement
 * touches a hidden column; everything else is hidden.
 *
 * ponytail: a hidden column used only in WHERE also hides computed columns
 * (`SELECT COUNT(*) ... WHERE Email = @e`). Tracing expressions through the plan
 * would allow those; do it if that turns out to matter.
 */
async function buildMasker(query: string, params: BoundParam[], plans: PlanReferences[], hide: ReadonlySet<MaskKind>): Promise<Masker> {
  const masking = settings().masking!;
  const hidden = (name: string): MaskKind | null => {
    const kind = classifyColumn(name, masking);
    return kind !== "ignored" && kind !== null && hide.has(kind) ? kind : null;
  };
  const worst: MaskKind = hide.has("secret") ? "secret" : "pii";
  const masker: Masker = { hide, settings: masking, sensitive: null, origin: new Map() };
  const touch = (kind: MaskKind | null) => {
    if (kind && masker.sensitive !== "secret") masker.sensitive = kind;
  };

  const statements = plans.flatMap((p) => p.statements);
  const columns = plans.flatMap((p) => p.columns);
  for (const c of columns) touch(hidden(c.column));
  const opaque = plans.length === 0 || plans.some(
    (p) =>
      p.remote ||
      p.unverified ||
      p.statements.length === 0 ||
      p.functions.some((f) => LEAKY_FUNCTIONS.has(functionName(f)) || !isSystemFunction(f)) ||
      p.statements.some((s) => {
        if (s.hasPlan) return false;
        const type = s.type.toUpperCase();
        if (type === "EXECUTE PROC") return !s.expanded || /\bsp_(?:executesql|sqlexec)\b/i.test(s.text);
        // DBCC SHOW_STATISTICS, dynamic SQL strings, ...: may return anything.
        return !POLICY_NO_PLAN_OK.has(type) && !/^[\s;]*CREATE\s+TABLE\s+#/i.test(s.text);
      })
  );
  // The plan names sys.sql_logins' hash column nowhere.
  if (opaque || /password_?hash/i.test(query)) touch(worst);

  // Only the first result set of a single statement can be described: with
  // `SELECT Name ...; SELECT Password AS Name ...` the answer covers one of them.
  if (statements.filter((s) => s.hasPlan).length === 1 && statements.every((s) => s.element === "StmtSimple")) {
    const known = new Set(columns.map((c) => `${c.schema}|${c.table}|${c.column}`.toLowerCase()));
    const indirect = new Set(plans.flatMap((p) => [...p.functions.map(functionName), ...p.indexedViews.map((v) => v.table.toLowerCase())]));
    try {
      const { recordset } = await (await getPool())
        .request()
        .input("q", sql.NVarChar(sql.MAX), query)
        .input("p", sql.NVarChar(sql.MAX), params.map((p) => `@${p.name} ${tsqlTypeFor(p.type, p.value)}${p.output ? " OUTPUT" : ""}`).join(", ") || null)
        .query(`
          SELECT name, source_schema AS s, source_table AS t, source_column AS c, is_computed_column AS computed
          FROM sys.dm_exec_describe_first_result_set(@q, @p, 1) WHERE ISNULL(is_hidden, 0) = 0`);
      const unproven = new Set<string>();
      for (const r of recordset as unknown as Array<{ name: string | null; s: string | null; t: string | null; c: string | null; computed: boolean | null }>) {
        const name = r.name ?? "";
        const kind = r.c ? hidden(r.c) : null;
        touch(kind);
        const proven = r.c && !r.computed && !indirect.has(String(r.t).toLowerCase()) && known.has(`${r.s}|${r.t}|${r.c}`.toLowerCase());
        const before = masker.origin.get(name);
        if (kind) masker.origin.set(name, kind);
        else if (!proven) unproven.add(name);
        else if (!before) masker.origin.set(name, classifyColumn(r.c!, masking) === "ignored" ? "ignored" : "clean");
        else if (before === "ignored") masker.origin.set(name, "clean");
      }
      // Two columns may share a name; one unproven one spoils both.
      for (const name of unproven) if (["clean", "ignored"].includes(masker.origin.get(name) ?? "")) masker.origin.delete(name);
    } catch {
      masker.origin.clear(); // unknown origin: hidden if the statement is sensitive
    }
  }
  if (masker.sensitive) currentCtx().mask!.sensitive = true;
  return masker;
}

/** Statements of other sessions carry their literals: keep the statement, hide the values. */
function hideOthersSql<T extends Record<string, unknown>>(rows: T[]): T[] {
  if (!callContext.getStore()?.mask) return rows;
  for (const row of rows as Record<string, unknown>[]) {
    for (const key of ["query_text", "current_statement", "last_sql"]) if (typeof row[key] === "string") row[key] = hideLiterals(row[key] as string);
  }
  return rows;
}

function bigintColumns(cols: unknown): Set<string> {
  return new Set(Object.entries((cols ?? {}) as Record<string, { type?: unknown }>).filter(([, c]) => c?.type === sql.BigInt).map(([n]) => n));
}

// Table-level policy check for metadata tools (schema listing, sample data):
// returns false when the policy would refuse every read of the table.
function tableVisibleUnderPolicy(schema: string | null, table: string): boolean {
  const policy = currentProfile().policy;
  if (!policy) return true;
  const db = currentCtx().database ?? currentProfile().conn.database ?? null;
  if (policy.deny.some((d) => patternMatches(d, d.db === null ? null : db, schema, table))) return false;
  if (isSystemObject(null, schema) && policy.allowSystemObjects) return true;
  return policy.allowLists.every((list) => list.some((a) => patternMatches(a, a.db === null ? null : db, schema, table)));
}

function columnVisibleUnderPolicy(schema: string | null, table: string, column: string): boolean {
  const policy = currentProfile().policy;
  if (!policy) return true;
  return !policy.denyColumns.some((d) => patternMatches(d, null, schema, table, column) && (d.column === null || d.column === column.toLowerCase()));
}

// ---------------------------------------------------------------------------
// Result streaming
// ---------------------------------------------------------------------------

// One page of a streamed result set.
type QueryPage = {
  columns: string[];
  rows: Record<string, unknown>[];
  scanned: number; // rows observed in the first recordset before we stopped
  hasMore: boolean;
  totalKnown: boolean; // false when we cancelled before the end of the set
  /** Result sets after the first (each capped at the page size), when the first was read to its end. */
  additional: Array<{ columns: string[]; rows: Record<string, unknown>[]; rowCount: number; truncated: boolean }>;
  rowsAffected: number;
};

// Read a query's result sets in STREAMING mode, keeping only the requested
// page in memory.
//
// Streaming bounds memory to `limit` rows regardless of how large the result
// set is, and cancelling one row past the window stops the server from
// shipping the rest over the wire. Paging (offset/limit) applies to the FIRST
// result set — SQL Server has no server-side cursor for arbitrary ad-hoc SQL,
// so rows before the offset are skipped as they stream past. When the first
// set is read to its end, later result sets (a batch or procedure returning
// several) are collected too, each capped at `limit` rows.
async function streamQueryPage(query: string, offset: number, limit: number, params: BoundParam[] = [], masker: Masker | null = null): Promise<QueryPage> {
  const dbPool = await getPool();
  const request = dbPool.request();
  request.stream = true;
  bindParameters(request, params);

  const rows: Record<string, unknown>[] = [];
  let columns: string[] = [];
  let recordsetIndex = -1;
  let bigint = new Set<string>();
  let scanned = 0;
  let hasMore = false;
  let stoppedEarly = false;
  let streamError: Error | null = null;
  let rowsAffected = 0;
  const additional: QueryPage["additional"] = [];
  const MAX_ADDITIONAL_SETS = 10;

  request.on("recordset", (cols: Record<string, unknown>) => {
    recordsetIndex += 1;
    bigint = bigintColumns(cols);
    if (recordsetIndex === 0) columns = Object.keys(cols ?? {});
    else if (!stoppedEarly && additional.length < MAX_ADDITIONAL_SETS) {
      additional.push({ columns: Object.keys(cols ?? {}), rows: [], rowCount: 0, truncated: false });
    }
  });

  request.on("row", (row: Record<string, unknown>) => {
    if (stoppedEarly) return;
    const shown = () => (masker ? maskRow(masker, row, recordsetIndex, bigint) : row);
    if (recordsetIndex > 0) {
      const set = additional[recordsetIndex - 1];
      if (!set) return;
      set.rowCount += 1;
      if (set.rows.length < limit) set.rows.push(shown());
      else set.truncated = true;
      return;
    }

    scanned += 1;
    if (scanned <= offset) return; // still skipping to the start of the page
    if (rows.length < limit) {
      rows.push(shown());
      return;
    }

    // One row beyond the page window: that is all we need to report hasMore.
    // Cancel rather than drain — cancellation is asynchronous, so the
    // stoppedEarly guard above drops any rows still in flight.
    hasMore = true;
    stoppedEarly = true;
    request.cancel();
  });

  request.on("rowsaffected", (n: number) => {
    if (typeof n === "number") rowsAffected += n;
  });

  // In stream mode the driver EMITS errors instead of rejecting the promise,
  // so an unhandled 'error' event would otherwise crash the process.
  request.on("error", (err: Error) => {
    if (!streamError) streamError = err;
  });

  await request.query(withLockTimeout(query));

  // A cancel surfaces here as an error too; that one is expected and ignored.
  if (streamError && !stoppedEarly) throw streamError;

  return { columns, rows, scanned, hasMore, totalKnown: !stoppedEarly, additional, rowsAffected };
}

// ---------------------------------------------------------------------------
// Output formatting
// ---------------------------------------------------------------------------
type ResponseFormat = "json" | "markdown" | "csv";

function csvCell(v: unknown): string {
  if (v === null || v === undefined) return "";
  let s: string;
  if (v instanceof Date) s = v.toISOString();
  else if (Buffer.isBuffer(v)) s = `0x${v.toString("hex")}`;
  else if (typeof v === "object") s = JSON.stringify(v);
  else s = String(v);
  return /[",\r\n]/.test(s) || /^\s|\s$/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function toCsv(rows: Record<string, unknown>[], columns?: string[]): string {
  const cols = columns && columns.length > 0 ? columns : Object.keys(rows[0] ?? {});
  return [cols.map(csvCell).join(","), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(","))].join("\r\n");
}

function markdownCell(v: unknown): string {
  if (v === null || v === undefined) return "";
  const s = v instanceof Date ? v.toISOString() : Buffer.isBuffer(v) ? `0x${v.toString("hex")}` : typeof v === "object" ? JSON.stringify(v) : String(v);
  return s.replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
}

function renderRows(rows: Record<string, unknown>[], format: ResponseFormat, emptyMessage = "_No rows._", columns?: string[]): string {
  if (format === "json") return JSON.stringify(rows, null, 2);
  if (format === "csv") return rows.length === 0 && !columns?.length ? "" : toCsv(rows, columns);
  return toMarkdownTable(rows, emptyMessage);
}

function parseFormat(v: unknown, fallback: ResponseFormat, allowed: ResponseFormat[] = ["json", "markdown", "csv"]): ResponseFormat {
  if (v === undefined || v === null) return fallback;
  if (typeof v === "string" && (allowed as string[]).includes(v)) return v as ResponseFormat;
  throw new Error(`response_format must be one of: ${allowed.join(", ")}.`);
}

// ---------------------------------------------------------------------------
// Write confirmation
//
// With writeConfirmation = "token" (or "elicit" on a client without
// elicitation support), the first call of a write returns a preview — what the
// statement does, which tables it targets, the optimizer's row estimate — and
// a one-time token. Running it requires calling again with that token within
// five minutes; the token is bound to the exact statement, parameters,
// connection and database. With "elicit" and a client that supports MCP
// elicitation, the user is asked directly instead.
// ---------------------------------------------------------------------------
const PENDING_CONFIRMATIONS = new Map<string, { digest: string; expires: number }>();
const CONFIRMATION_TTL_MS = 5 * 60 * 1000;

function statementDigest(query: string, params: BoundParam[]): string {
  const ctx = currentCtx();
  return crypto
    .createHash("sha256")
    .update(JSON.stringify([ctx.profile.poolKey, ctx.database, callerKeyOf(ctx.identity), query, params.map((p) => [p.name, p.type, p.output, digestValue(p.value)])]))
    .digest("hex");
}

// Type-tagged so that null / "null", 1 / "1", true / "true" and different
// binary values never produce the same digest (String() conflated them, so a
// token issued for one value executed the statement with another).
function digestValue(v: unknown): unknown {
  if (v === null || v === undefined) return ["null"];
  if (Buffer.isBuffer(v)) return ["bin", v.toString("hex")];
  if (v instanceof Date) return ["date", Number.isNaN(v.getTime()) ? "invalid" : v.toISOString()];
  if (typeof v === "bigint") return ["bigint", v.toString()];
  if (typeof v === "object") return ["json", JSON.stringify(v)];
  return [typeof v, v];
}

interface WritePreview {
  statements: Array<{ type: string; text: string; estimatedRows: number | null }>;
  targets: string[];
  dryRunRowsAffected: number[] | null;
  note: string | null;
}

async function buildWritePreview(query: string, params: BoundParam[], dryRun: boolean): Promise<WritePreview> {
  let statements: WritePreview["statements"] = [];
  let targets: string[] = [];
  let note: string | null = null;
  try {
    const captured = await capturePlan(query, params, "estimated");
    for (const xml of captured.plans) {
      const summary = describePlan(xml, 50);
      statements = statements.concat(
        summary.statements.map((s) => ({ type: s.type, text: stripDeclaredParams(s.text, params).slice(0, 300), estimatedRows: s.estimatedRows }))
      );
      for (const m of xml.matchAll(/<Update\b[\s\S]*?<Object\s[^>]*?\/?>/g)) {
        const obj = /<Object\s[^>]*?\/?>/.exec(m[0])?.[0] ?? "";
        const name = [/Schema="([^"]*)"/.exec(obj)?.[1], /Table="([^"]*)"/.exec(obj)?.[1]].filter(Boolean).join(".");
        if (name && !targets.includes(name)) targets.push(name);
      }
    }
  } catch (err) {
    note = `Estimated plan unavailable (${describeError(err)}); the preview is based on the statement text only.`;
  }
  let dryRunRowsAffected: number[] | null = null;
  if (dryRun) {
    const captured = await capturePlan(query, params, "actual", 0);
    dryRunRowsAffected = captured.rowsAffected;
  }
  return { statements, targets, dryRunRowsAffected, note };
}

function formatPreview(query: string, preview: WritePreview, token: string | null): string {
  const lines: string[] = ["## ✋ Write requires confirmation", ""];
  lines.push("```sql", query.length > 2000 ? `${query.slice(0, 2000)}\n-- …truncated` : query, "```", "");
  if (preview.statements.length > 0) {
    lines.push("| Statement | Estimated rows | Text |", "| --- | --- | --- |");
    for (const s of preview.statements) lines.push(`| ${s.type} | ${s.estimatedRows ?? "?"} | ${markdownCell(s.text)} |`);
    lines.push("");
  }
  if (preview.targets.length > 0) lines.push(`**Tables modified:** ${preview.targets.join(", ")}`, "");
  if (preview.dryRunRowsAffected) {
    lines.push(`**Dry run (executed in a transaction, then rolled back):** rows affected per statement: ${preview.dryRunRowsAffected.join(", ") || "0"}`, "");
  }
  if (preview.note) lines.push(`_${preview.note}_`, "");
  if (token) {
    lines.push(
      `To execute, call the same tool again with the identical statement and parameters plus \`"confirmationToken": "${token}"\` (valid 5 minutes, single use). ` +
        "Show this preview to the user and get their approval first."
    );
  }
  return lines.join("\n");
}

/** Returns null when the write may proceed, or a preview text to return instead. */
async function confirmWrite(query: string, params: BoundParam[], args: { confirmationToken?: unknown; dryRun?: unknown }): Promise<string | null> {
  const ctx = currentCtx();
  const mode = ctx.profile.writeConfirmation;
  if (mode === "off") return null;
  const digest = statementDigest(query, params);

  // Expire old tokens.
  const now = Date.now();
  for (const [t, v] of PENDING_CONFIRMATIONS) if (v.expires < now) PENDING_CONFIRMATIONS.delete(t);

  if (typeof args.confirmationToken === "string") {
    const pending = PENDING_CONFIRMATIONS.get(args.confirmationToken);
    if (pending && pending.digest === digest && pending.expires >= now) {
      PENDING_CONFIRMATIONS.delete(args.confirmationToken);
      auditLog({ event: "write-confirmed", tool: ctx.toolName, method: "token" });
      return null;
    }
    throw new Error("confirmationToken is invalid, expired, or was issued for a different statement/parameters/connection.");
  }

  const preview = await buildWritePreview(query, params, args.dryRun === true);
  // A dry run never executes, so it is never offered for approval: it returns
  // the preview (and a token for a later, real call) instead.
  const elicitable = mode === "elicit" && args.dryRun !== true && ctx.server && ctx.server.getClientCapabilities()?.elicitation;
  if (elicitable && ctx.server) {
    const summary = formatPreview(query, preview, null);
    const answer = await ctx.server.elicitInput({
      message: `${summary}\n\nExecute this statement on connection '${ctx.profile.name}'${ctx.database ? `, database '${ctx.database}'` : ""}?`,
      requestedSchema: {
        type: "object",
        properties: { confirm: { type: "boolean", title: "Execute this write", description: "Run the statement now" } },
        required: ["confirm"],
      },
    });
    if (answer.action === "accept" && (answer.content as { confirm?: unknown } | undefined)?.confirm === true) {
      auditLog({ event: "write-confirmed", tool: ctx.toolName, method: "elicitation" });
      return null;
    }
    auditLog({ event: "write-declined", tool: ctx.toolName, method: "elicitation", action: answer.action });
    throw new Error(`The user did not approve the write (${answer.action}). Nothing was executed.`);
  }

  const token = crypto.randomBytes(16).toString("hex");
  PENDING_CONFIRMATIONS.set(token, { digest, expires: now + CONFIRMATION_TTL_MS });
  auditLog({ event: "write-preview", tool: ctx.toolName, query: truncateForLog(query) });
  return formatPreview(query, preview, token);
}

// ---------------------------------------------------------------------------
// mssql_query
// ---------------------------------------------------------------------------
async function handleMssqlQuery(args: QueryArgs): Promise<string> {
  const { query } = args;
  const response_format = parseFormat(args.response_format, "json");
  const limit = coerceInt(args.maxRows, "maxRows", { min: 1, max: 1000, fallback: 100 });
  const offset = coerceInt(args.offset, "offset", { min: 0, max: 10_000_000, fallback: 0 });
  const params = parseParameters(args.parameters);

  const guard = await guardStatement(query, params);

  if (!guard.isRead) {
    // dryRun never commits. On its own (without preview and with write
    // confirmation off) it used to be ignored, so the write ran for real.
    if (args.dryRun === true && typeof args.confirmationToken === "string") {
      throw new Error("dryRun cannot be combined with confirmationToken: a dry run is always rolled back. Call again without dryRun to execute.");
    }
    if (args.preview === true || (args.dryRun === true && currentCtx().profile.writeConfirmation === "off")) {
      return formatPreview(query, await buildWritePreview(query, params, args.dryRun === true), null);
    }
    const pending = await confirmWrite(query, params, args);
    if (pending !== null) return pending;
  }

  const started = Date.now();
  const { columns, rows: page, scanned, hasMore, totalKnown, additional, rowsAffected } = await streamQueryPage(
    query,
    offset,
    limit,
    params,
    guard.masker
  );

  auditLog({
    event: "query",
    tool: currentCtx().toolName ?? "mssql_query",
    mode: isReadOnly() ? "read-only" : "write",
    query: truncateForLog(query),
    ...(params.length > 0 ? { parameters: params.map((p) => p.name) } : {}),
    offset,
    limit,
    returnedRows: page.length,
    scannedRows: scanned,
    ...(!guard.isRead && rowsAffected > 0 ? { rowsAffected } : {}),
    truncated: !totalKnown,
    durationMs: Date.now() - started,
  });

  // totalCount is only reported when the whole set was actually read; after an
  // early cancel we know the page and that more exist, not the true total.
  const totalCount = totalKnown ? scanned : null;
  const cols = columns.length > 0 ? columns : Object.keys(page[0] ?? {});
  // A SELECT's row count is not "rows affected"; report it only for writes.
  const reportAffected = !guard.isRead && rowsAffected > 0;

  if (response_format === "csv") {
    const parts = [toCsv(page, cols)];
    for (const set of additional) parts.push("", toCsv(set.rows, set.columns));
    return parts.join("\r\n");
  }

  if (response_format === "markdown") {
    const out: string[] = [];
    if (page.length === 0) {
      out.push(
        scanned > 0
          ? `_No rows at offset ${offset} (result set has ${scanned} row${scanned === 1 ? "" : "s"})._`
          : columns.length === 0 && rowsAffected > 0
          ? `_Statement completed: ${rowsAffected} row${rowsAffected === 1 ? "" : "s"} affected._`
          : "_No rows returned._"
      );
    } else {
      const header = `| ${cols.join(" | ")} |`;
      const separator = `| ${cols.map(() => "---").join(" | ")} |`;
      const body = page.map((row) => `| ${cols.map((c) => markdownCell(row[c])).join(" | ")} |`);
      const range = `${offset + 1}–${offset + page.length}`;
      const meta = totalKnown
        ? `\n_Showing rows ${range} of ${totalCount}${hasMore ? " (more available)" : ""}_`
        : `\n_Showing rows ${range}; more rows available (total not counted — the result set was not read to the end)._`;
      out.push(header, separator, ...body, meta);
    }
    additional.forEach((set, i) => {
      out.push("", `**Result set ${i + 2}** (${set.rowCount} row${set.rowCount === 1 ? "" : "s"}${set.truncated ? `, first ${set.rows.length} shown` : ""})`);
      out.push(toMarkdownTable(set.rows));
    });
    if (reportAffected && page.length > 0) out.push("", `_${rowsAffected} row(s) affected._`);
    return out.join("\n");
  }

  return JSON.stringify(
    {
      totalCount,
      totalCountExact: totalKnown,
      scannedRows: scanned,
      returnedRows: page.length,
      offset,
      hasMore,
      nextOffset: hasMore ? offset + limit : null,
      columns: cols,
      rows: page,
      ...(reportAffected ? { rowsAffected } : {}),
      ...(additional.length > 0 ? { additionalResultSets: additional } : {}),
      ...(!totalKnown
        ? { note: "The result was cut off at maxRows, so the total was not counted; page on with offset. Any later result sets in the batch were not read." }
        : {}),
    },
    null,
    2
  );
}

// Resolve an optional 'schema.table' / 'db.schema.table' argument into parts,
// switching the call to the named database (subject to the allow-list) when a
// database part is given.
async function withObjectName<T>(raw: string | undefined, fn: (parts: ObjectNameParts | null) => Promise<T>): Promise<T> {
  if (!raw) return fn(null);
  const parts = parseObjectName(raw);
  if (parts.database) return withDatabase(parts.database, () => fn(parts));
  return fn(parts);
}

async function handleMssqlGetSchema(args: SchemaArgs): Promise<string> {
  const response_format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const limit = coerceInt(args.limit, "limit", { min: 1, max: 500, fallback: 50 });
  return withObjectName(args.tableName, async (parts) => {
    const dbPool = await getPool();
    const schemaFilter = parts?.schema ?? args.schemaName;
    const request = dbPool.request().input("limit", sql.Int, limit);
    if (parts) request.input("tableName", sql.NVarChar, parts.name);
    if (schemaFilter) request.input("schemaName", sql.NVarChar, schemaFilter);

    const filters = `t.TABLE_TYPE = 'BASE TABLE'${parts ? " AND t.TABLE_NAME = @tableName" : ""}${schemaFilter ? " AND t.TABLE_SCHEMA = @schemaName" : ""}`;
    const query = `
      WITH tbl AS (
        SELECT TOP (@limit) t.TABLE_SCHEMA, t.TABLE_NAME, OBJECT_ID(QUOTENAME(t.TABLE_SCHEMA) + '.' + QUOTENAME(t.TABLE_NAME)) AS OBJ_ID
        FROM INFORMATION_SCHEMA.TABLES t
        WHERE ${filters}
        ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME
      )
      SELECT
        t.TABLE_SCHEMA,
        t.TABLE_NAME,
        c.COLUMN_NAME,
        c.DATA_TYPE,
        c.CHARACTER_MAXIMUM_LENGTH,
        c.NUMERIC_PRECISION,
        c.NUMERIC_SCALE,
        c.IS_NULLABLE,
        c.COLUMN_DEFAULT,
        CASE WHEN pk.COLUMN_NAME IS NOT NULL THEN 'YES' ELSE 'NO' END AS IS_PRIMARY_KEY,
        CASE WHEN fk.COLUMN_NAME IS NOT NULL THEN 'YES' ELSE 'NO' END AS IS_FOREIGN_KEY,
        fk.REFERENCED_SCHEMA_NAME,
        fk.REFERENCED_TABLE_NAME,
        fk.REFERENCED_COLUMN_NAME,
        CAST(ep.value AS nvarchar(4000)) AS DESCRIPTION
      FROM tbl t
      INNER JOIN INFORMATION_SCHEMA.COLUMNS c
        ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
      LEFT JOIN (
        SELECT ku.TABLE_SCHEMA, ku.TABLE_NAME, ku.COLUMN_NAME
        FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc
        INNER JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE ku
          ON tc.CONSTRAINT_SCHEMA = ku.CONSTRAINT_SCHEMA AND tc.CONSTRAINT_NAME = ku.CONSTRAINT_NAME
        WHERE tc.CONSTRAINT_TYPE = 'PRIMARY KEY'
      ) pk ON c.TABLE_SCHEMA = pk.TABLE_SCHEMA AND c.TABLE_NAME = pk.TABLE_NAME AND c.COLUMN_NAME = pk.COLUMN_NAME
      LEFT JOIN (
        SELECT ku.TABLE_SCHEMA, ku.TABLE_NAME, ku.COLUMN_NAME,
          ku2.TABLE_SCHEMA AS REFERENCED_SCHEMA_NAME, ku2.TABLE_NAME AS REFERENCED_TABLE_NAME, ku2.COLUMN_NAME AS REFERENCED_COLUMN_NAME
        FROM INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS rc
        INNER JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE ku
          ON rc.CONSTRAINT_SCHEMA = ku.CONSTRAINT_SCHEMA AND rc.CONSTRAINT_NAME = ku.CONSTRAINT_NAME
        INNER JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE ku2
          ON rc.UNIQUE_CONSTRAINT_SCHEMA = ku2.CONSTRAINT_SCHEMA AND rc.UNIQUE_CONSTRAINT_NAME = ku2.CONSTRAINT_NAME
          AND ku.ORDINAL_POSITION = ku2.ORDINAL_POSITION
      ) fk ON c.TABLE_SCHEMA = fk.TABLE_SCHEMA AND c.TABLE_NAME = fk.TABLE_NAME AND c.COLUMN_NAME = fk.COLUMN_NAME
      LEFT JOIN sys.extended_properties ep
        ON ep.class = 1 AND ep.name = 'MS_Description' AND ep.major_id = t.OBJ_ID AND ep.minor_id = COLUMNPROPERTY(t.OBJ_ID, c.COLUMN_NAME, 'ColumnId')
      ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME, c.ORDINAL_POSITION;

      SELECT COUNT(*) AS total_tables FROM INFORMATION_SCHEMA.TABLES t WHERE ${filters};

      SELECT s.name AS schema_name, o.name AS table_name, CAST(ep.value AS nvarchar(4000)) AS description
      FROM sys.extended_properties ep INNER JOIN sys.tables o ON o.object_id = ep.major_id INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
      WHERE ep.class = 1 AND ep.minor_id = 0 AND ep.name = 'MS_Description'${parts ? " AND o.name = @tableName" : ""}${schemaFilter ? " AND s.name = @schemaName" : ""};
    `;

    const result = await request.query(query);
    const recordsets = result.recordsets as unknown as Array<Array<Record<string, any>>>;
    const totalTables: number = recordsets[1]?.[0]?.total_tables ?? 0;
    const rows = (recordsets[0] ?? []).filter(
      (r) => tableVisibleUnderPolicy(r.TABLE_SCHEMA, r.TABLE_NAME) && columnVisibleUnderPolicy(r.TABLE_SCHEMA, r.TABLE_NAME, r.COLUMN_NAME)
    );

    const tables = new Map<string, Array<Record<string, any>>>();
    for (const row of rows) {
      const key = `${row.TABLE_SCHEMA}.${row.TABLE_NAME}`;
      if (!tables.has(key)) tables.set(key, []);
      tables.get(key)!.push(row);
    }
    const truncated = totalTables > limit;
    const tableDescriptions: Record<string, string> = Object.fromEntries(
      (recordsets[2] ?? []).map((r) => [`${r.schema_name}.${r.table_name}`, r.description]).filter(([name, text]) => text && tables.has(name))
    );

    if (response_format === "json") {
      return JSON.stringify({ totalTables, returnedTables: tables.size, truncated, tableDescriptions, columns: rows }, null, 2);
    }
    if (rows.length === 0) return parts ? `_Table '${args.tableName}' not found (or not visible to this connection)._` : "_No tables found._";

    const sections: string[] = [];
    for (const [name, cols] of tables) {
      // The column is left out when nothing is documented, to keep the output short.
      const described = cols.some((c) => c.DESCRIPTION);
      sections.push(`### ${name}`);
      if (tableDescriptions[name]) sections.push(markdownCell(tableDescriptions[name]), "");
      sections.push(`| Column | Type | Nullable | Default | PK | FK | References |${described ? " Description |" : ""}`);
      sections.push(`| --- | --- | --- | --- | --- | --- | --- |${described ? " --- |" : ""}`);
      for (const col of cols) {
        const type =
          col.CHARACTER_MAXIMUM_LENGTH === -1
            ? `${col.DATA_TYPE}(max)`
            : col.CHARACTER_MAXIMUM_LENGTH
            ? `${col.DATA_TYPE}(${col.CHARACTER_MAXIMUM_LENGTH})`
            : col.DATA_TYPE === "decimal" || col.DATA_TYPE === "numeric"
            ? `${col.DATA_TYPE}(${col.NUMERIC_PRECISION},${col.NUMERIC_SCALE})`
            : col.DATA_TYPE;
        const ref = col.REFERENCED_TABLE_NAME
          ? `${col.REFERENCED_SCHEMA_NAME}.${col.REFERENCED_TABLE_NAME}.${col.REFERENCED_COLUMN_NAME}`
          : "";
        sections.push(
          `| ${col.COLUMN_NAME} | ${type} | ${col.IS_NULLABLE} | ${markdownCell(col.COLUMN_DEFAULT ?? "")} | ${col.IS_PRIMARY_KEY} | ${col.IS_FOREIGN_KEY} | ${ref} |${described ? ` ${markdownCell(col.DESCRIPTION ?? "")} |` : ""}`
        );
      }
      sections.push("");
    }
    if (truncated) {
      sections.push(`_Showing ${tables.size} of ${totalTables} tables (limit ${limit}). Pass tableName, schemaName or a higher limit (max 500)._`);
    }
    return sections.join("\n");
  });
}

async function handleMssqlGetStoredProcedures(args: StoredProcedureArgs): Promise<string> {
  const response_format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const limit = coerceInt(args.limit, "limit", { min: 1, max: 500, fallback: 50 });
  return withObjectName(args.procedureName, async (parts) => {
    // Definitions are large; include them by default only for a specific procedure.
    const includeDefinition = args.includeDefinition ?? Boolean(parts);
    const dbPool = await getPool();
    const request = dbPool.request().input("limit", sql.Int, limit);
    if (parts) request.input("procedureName", sql.NVarChar, parts.name);
    if (parts?.schema) request.input("schemaName", sql.NVarChar, parts.schema);

    // sys.sql_modules / OBJECT_DEFINITION return the FULL nvarchar(max)
    // definition; INFORMATION_SCHEMA.ROUTINES.ROUTINE_DEFINITION (used before)
    // silently cuts every definition at 4000 characters.
    const where = `p.type IN ('P', 'PC')${parts ? " AND p.name = @procedureName" : ""}${parts?.schema ? " AND s.name = @schemaName" : ""}`;
    const result = await request.query(`
      WITH procs AS (
        SELECT TOP (@limit) p.object_id, s.name AS schema_name, p.name AS procedure_name, p.create_date, p.modify_date
        FROM sys.procedures p
        INNER JOIN sys.schemas s ON s.schema_id = p.schema_id
        WHERE ${where}
        ORDER BY s.name, p.name
      )
      SELECT
        pr.schema_name, pr.procedure_name,
        CONVERT(varchar(19), pr.create_date, 120) AS created,
        CONVERT(varchar(19), pr.modify_date, 120) AS last_altered,
        ${includeDefinition ? "OBJECT_DEFINITION(pr.object_id)" : "CAST(NULL AS nvarchar(max))"} AS definition,
        prm.name AS parameter_name,
        TYPE_NAME(prm.user_type_id) AS data_type,
        prm.max_length, prm.precision, prm.scale,
        prm.is_output, prm.has_default_value, prm.parameter_id
      FROM procs pr
      LEFT JOIN sys.parameters prm ON prm.object_id = pr.object_id AND prm.parameter_id > 0
      ORDER BY pr.schema_name, pr.procedure_name, prm.parameter_id;

      SELECT COUNT(*) AS total FROM sys.procedures p INNER JOIN sys.schemas s ON s.schema_id = p.schema_id WHERE ${where};
    `);
    const recordsets = result.recordsets as unknown as Array<Array<Record<string, any>>>;
    const total: number = recordsets[1]?.[0]?.total ?? 0;

    type ProcRecord = {
      schema: string;
      name: string;
      created: string;
      lastAltered: string;
      definition: string | null;
      parameters: Array<{ name: string; type: string; direction: string; hasDefault: boolean }>;
    };
    const procMap = new Map<string, ProcRecord>();
    for (const row of recordsets[0] ?? []) {
      const key = `${row.schema_name}.${row.procedure_name}`;
      if (!procMap.has(key)) {
        procMap.set(key, {
          schema: row.schema_name,
          name: row.procedure_name,
          created: row.created,
          lastAltered: row.last_altered,
          definition: row.definition,
          parameters: [],
        });
      }
      if (row.parameter_name) {
        const sizeType = ["nvarchar", "nchar"].includes(row.data_type)
          ? `${row.data_type}(${row.max_length === -1 ? "max" : row.max_length / 2})`
          : ["varchar", "char", "varbinary", "binary"].includes(row.data_type)
          ? `${row.data_type}(${row.max_length === -1 ? "max" : row.max_length})`
          : ["decimal", "numeric"].includes(row.data_type)
          ? `${row.data_type}(${row.precision},${row.scale})`
          : row.data_type;
        procMap.get(key)!.parameters.push({
          name: row.parameter_name,
          type: sizeType,
          direction: row.is_output ? "OUTPUT" : "IN",
          hasDefault: Boolean(row.has_default_value),
        });
      }
    }
    const procs = [...procMap.values()];

    if (response_format === "json") {
      return JSON.stringify({ total, returned: procs.length, truncated: total > limit, procedures: procs }, null, 2);
    }
    if (procs.length === 0) return "_No stored procedures found._";

    const sections: string[] = [];
    for (const proc of procs) {
      sections.push(`### ${proc.schema}.${proc.name}`);
      sections.push(`- **Created**: ${proc.created}  •  **Last altered**: ${proc.lastAltered}`);
      if (proc.parameters.length > 0) {
        sections.push("", "| Parameter | Type | Direction |", "| --- | --- | --- |");
        for (const p of proc.parameters) sections.push(`| ${p.name} | ${p.type} | ${p.direction}${p.hasDefault ? " (has default)" : ""} |`);
      } else {
        sections.push("_No parameters_");
      }
      if (proc.definition) sections.push("", "**Definition:**", "```sql", proc.definition, "```");
      sections.push("");
    }
    if (total > limit) sections.push(`_Showing ${procs.length} of ${total} procedures (limit ${limit})._`);
    if (!includeDefinition) sections.push("_Definitions omitted when listing; pass procedureName (or includeDefinition: true) to see them._");
    return sections.join("\n");
  });
}

async function handleMssqlMonitorLocks(args: MonitorLocksArgs): Promise<string> {
  const response_format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const limit = coerceInt(args.limit, "limit", { min: 1, max: 5000, fallback: 200 });
  const dbPool = await getPool();

  const query = `
    SELECT TOP (@limit)
      tl.request_session_id AS session_id,
      es.login_name,
      es.host_name,
      DB_NAME(tl.resource_database_id) AS database_name,
      tl.resource_type,
      tl.resource_description,
      tl.request_mode AS lock_mode,
      tl.request_status,
      wt.wait_duration_ms,
      wt.wait_type,
      er.blocking_session_id,
      er.wait_time AS request_wait_time,
      st.text AS query_text,
      COUNT(*) OVER () AS total_locks
    FROM sys.dm_tran_locks tl
    LEFT JOIN sys.dm_exec_sessions es
      ON tl.request_session_id = es.session_id
    LEFT JOIN sys.dm_exec_requests er
      ON tl.request_session_id = er.session_id
    LEFT JOIN sys.dm_os_waiting_tasks wt
      ON tl.request_session_id = wt.session_id
    -- A table-valued function taking a column from another row source has to be
    -- correlated with APPLY; a LEFT JOIN cannot bind er.sql_handle (error 4104).
    OUTER APPLY sys.dm_exec_sql_text(er.sql_handle) st
    WHERE tl.request_session_id <> @@SPID
      AND es.is_user_process = 1
    ORDER BY wt.wait_duration_ms DESC, tl.request_session_id
  `;

  const result = await dbPool.request().input("limit", sql.Int, limit).query(query);
  const locks = hideOthersSql(result.recordset).map(({ total_locks, ...rest }) => rest);
  const total: number = result.recordset[0]?.total_locks ?? 0;

  if (response_format === "json") {
    return JSON.stringify({ lockCount: total, returned: locks.length, truncated: total > locks.length, locks }, null, 2);
  }

  if (locks.length === 0) return "_No active locks found._";

  const lines = [
    `**Active Locks: ${total}**${total > locks.length ? ` (showing ${locks.length}, waiting longest first)` : ""}\n`,
    "| Session | Login | Host | DB | Resource | Lock Mode | Status | Wait (ms) | Blocking |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  ];
  for (const l of locks) {
    lines.push(
      `| ${l.session_id} | ${l.login_name ?? ""} | ${l.host_name ?? ""} | ${l.database_name ?? ""} | ${l.resource_type} ${markdownCell(l.resource_description ?? "")} | ${l.lock_mode} | ${l.request_status} | ${l.wait_duration_ms ?? 0} | ${l.blocking_session_id ?? "none"} |`
    );
  }
  return lines.join("\n");
}

async function handleMssqlMonitorUsage(args: MonitorUsageArgs): Promise<string> {
  const { response_format = "markdown" } = args;
  const topQueries = coerceInt(args.topQueries, "topQueries", { min: 1, max: 100, fallback: 10 });
  const dbPool = await getPool();

  const statsQuery = `
    SELECT
      (SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE is_user_process = 1) AS active_sessions,
      (SELECT COUNT(*) FROM sys.dm_exec_requests) AS active_requests,
      (SELECT SUM(cpu_time) FROM sys.dm_exec_requests) AS total_cpu_time,
      (SELECT COUNT(*) FROM sys.dm_exec_requests WHERE blocking_session_id <> 0) AS blocked_sessions
  `;

  const topQueriesQuery = `
    SELECT TOP (@topQueries)
      DB_NAME(t.dbid) AS database_name,
      qs.execution_count,
      qs.total_worker_time / 1000 AS total_cpu_ms,
      qs.total_worker_time / qs.execution_count / 1000 AS avg_cpu_ms,
      qs.total_elapsed_time / 1000 AS total_elapsed_ms,
      qs.total_elapsed_time / qs.execution_count / 1000 AS avg_elapsed_ms,
      qs.total_logical_reads,
      qs.total_logical_reads / qs.execution_count AS avg_logical_reads,
      SUBSTRING(t.text, (qs.statement_start_offset/2)+1,
        ((CASE qs.statement_end_offset
          WHEN -1 THEN DATALENGTH(t.text)
          ELSE qs.statement_end_offset
        END - qs.statement_start_offset)/2) + 1) AS query_text
    FROM sys.dm_exec_query_stats qs
    CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) t
    ORDER BY qs.total_worker_time DESC
  `;

  const memoryQuery = `
    SELECT
      DB_NAME(database_id) AS database_name,
      COUNT(*) * 8 / 1024 AS buffer_cache_mb
    FROM sys.dm_os_buffer_descriptors
    WHERE database_id > 4
    GROUP BY database_id
    ORDER BY buffer_cache_mb DESC
  `;

  // Azure SQL Database: no server-wide buffer DMV for a database login, but
  // sys.dm_db_resource_stats gives this database's CPU/IO/memory/workers as a
  // percentage of its service-tier limits (15-second samples, last hour).
  const version = await getServerVersionInfo();
  const azureDb = version.editionClass === "Azure SQL Database";
  const resourceQuery = `
    SELECT TOP 20
      CONVERT(varchar(19), end_time, 120) AS end_time_utc,
      avg_cpu_percent, avg_data_io_percent, avg_log_write_percent,
      avg_memory_usage_percent, max_worker_percent, max_session_percent
    FROM sys.dm_db_resource_stats
    ORDER BY end_time DESC
  `;

  const [statsResult, topQueriesResult, memoryResult] = await Promise.all([
    dbPool.request().query(statsQuery),
    dbPool.request().input("topQueries", sql.Int, topQueries).query(topQueriesQuery),
    dbPool.request().query(azureDb ? resourceQuery : memoryQuery),
  ]);

  const stats = statsResult.recordset[0];
  const queries = hideOthersSql(topQueriesResult.recordset);
  const memory = memoryResult.recordset;

  if (response_format === "json") {
    return JSON.stringify(
      azureDb
        ? { server: compatibilityNote(version), stats, topQueries: queries, resourceStats: memory }
        : { stats, topQueries: queries, memoryUsage: memory },
      null,
      2
    );
  }

  const lines: string[] = [];

  lines.push("## Database Resource Usage\n");
  if (azureDb) {
    lines.push("### Azure SQL Database resource usage (% of service-tier limit, most recent first)");
    lines.push(toMarkdownTable(memory, "_No resource samples yet._"));
    lines.push("");
  }
  lines.push("### Session Stats");
  lines.push(`- Active user sessions: **${stats.active_sessions}**`);
  lines.push(`- Active requests: **${stats.active_requests}**`);
  lines.push(`- Blocked sessions: **${stats.blocked_sessions}**`);
  lines.push(`- Total CPU time (ms): **${stats.total_cpu_time ?? 0}**`);

  if (!azureDb) lines.push("\n### Buffer Cache Usage");
  if (azureDb) {
    // resource stats already rendered above
  } else if (memory.length === 0) {
    lines.push("_No data available._");
  } else {
    lines.push("| Database | Buffer Cache (MB) |");
    lines.push("| --- | --- |");
    for (const m of memory) {
      lines.push(`| ${m.database_name} | ${m.buffer_cache_mb} |`);
    }
  }

  lines.push(`\n### Top ${topQueries} Queries by CPU`);
  if (queries.length === 0) {
    lines.push("_No query stats available._");
  } else {
    lines.push("| DB | Executions | Avg CPU (ms) | Avg Elapsed (ms) | Avg Reads | Query |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const q of queries) {
      const text = String(q.query_text ?? "").replace(/\n/g, " ").slice(0, 80);
      lines.push(`| ${q.database_name ?? ""} | ${q.execution_count} | ${q.avg_cpu_ms} | ${q.avg_elapsed_ms} | ${q.avg_logical_reads} | \`${text}\` |`);
    }
  }

  return lines.join("\n");
}

// --- New tool handlers ------------------------------------------------------

// Render a recordset as a Markdown table (generic helper for the new tools).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function toMarkdownTable(rows: any[], emptyMessage = "_No rows._"): string {
  if (rows.length === 0) return emptyMessage;
  const columns = Object.keys(rows[0]);
  const lines = [
    `| ${columns.join(" | ")} |`,
    `| ${columns.map(() => "---").join(" | ")} |`,
    ...rows.map(
      (row) => `| ${columns.map((c) => String(row[c] ?? "").replace(/\n/g, " ").replace(/\|/g, "\\|")).join(" | ")} |`
    ),
  ];
  return lines.join("\n");
}

// Split and validate a 1-, 2- or 3-part object name ('Table', 'schema.Table',
// 'database.schema.Table'). Each part may be [bracketed]. The identifier
// character set is Unicode-aware — SQL Server object names are routinely Thai,
// Japanese, accented Latin, etc. — but still excludes every character that
// could break out of a [bracketed] identifier or start a new statement
// (quotes, ';', ']', brackets, control characters).
interface ObjectNameParts {
  database?: string;
  schema?: string;
  name: string;
}

const IDENTIFIER_PART_RE = /^[\p{L}\p{M}_#@][\p{L}\p{M}\p{N}_ $#@-]*$/u;

function parseObjectName(objectName: string): ObjectNameParts {
  if (typeof objectName !== "string" || objectName.trim() === "") {
    throw new Error("A table name is required.");
  }
  const parts = objectName
    .split(".")
    .map((p) => p.trim().replace(/^\[|\]$/g, ""));
  if (parts.length > 3 || parts.some((p) => p.length === 0)) {
    throw new Error(
      `Invalid table name '${objectName}'. Use 'Table', 'schema.Table' or 'database.schema.Table'.`
    );
  }
  for (const part of parts) {
    if (!IDENTIFIER_PART_RE.test(part)) {
      throw new Error(`Invalid identifier '${part}' in table name.`);
    }
  }
  if (parts.length === 3) return { database: parts[0], schema: parts[1], name: parts[2] };
  if (parts.length === 2) return { schema: parts[0], name: parts[1] };
  return { name: parts[0] };
}

// Validate and safely bracket-quote a table name. A database part, if present,
// is NOT included: callers route to that database through the connection
// layer (so database allow-lists and policies apply) instead of emitting a
// cross-database three-part reference.
function quoteTableName(tableName: string): string {
  const p = parseObjectName(tableName);
  return [p.schema, p.name]
    .filter((x): x is string => !!x)
    .map((x) => `[${x}]`)
    .join(".");
}

async function handleTestConnection(args: TestConnectionArgs): Promise<string> {
  const { response_format = "markdown" } = args;
  const dbPool = await getPool();
  const result = await dbPool.request().query(`
    SELECT
      SERVERPROPERTY('MachineName') AS machine_name,
      SERVERPROPERTY('ServerName') AS server_name,
      SERVERPROPERTY('Edition') AS edition,
      CAST(SERVERPROPERTY('EngineEdition') AS int) AS engine_edition,
      CAST(SERVERPROPERTY('ProductMajorVersion') AS int) AS major,
      SERVERPROPERTY('ProductVersion') AS product_version,
      SERVERPROPERTY('ProductLevel') AS product_level,
      DB_NAME() AS current_database,
      SUSER_SNAME() AS login_name,
      SYSDATETIME() AS server_time
  `);
  const row = result.recordset[0];
  const editionClass = classifyEdition(row.engine_edition ?? 0, String(row.edition ?? ""));
  const versionName = VERSION_NAMES[row.major] ?? `SQL Server (major version ${row.major})`;
  const info = {
    ...row,
    version_name: versionName,
    edition_class: editionClass,
    edition_note: EDITION_NOTES[editionClass],
    server_mode: isReadOnly() ? "read-only" : "write",
    connection: currentProfile().name,
    tools_supported: row.major >= MIN_SUPPORTED_MAJOR || editionClass.startsWith("Azure"),
    login_warning: await privilegedLoginWarning().catch(() => null),
  };

  if (response_format === "json") {
    return JSON.stringify({ connected: true, ...info }, null, 2);
  }
  return [
    "✅ **Connection successful**",
    "",
    `- Server: **${info.server_name}** (${info.machine_name})`,
    `- Version: **${versionName}** ${info.product_version} (${info.product_level})`,
    `- Edition: ${info.edition} → **${editionClass}**`,
    `- Database: **${info.current_database}**`,
    `- Login: ${info.login_name}`,
    `- Server time: ${info.server_time}`,
    `- Mode: **${info.server_mode}**`,
    ...(info.login_warning ? ["", `⚠️ ${info.login_warning}`] : []),
    "",
    `> ${EDITION_NOTES[editionClass]}`,
  ].join("\n");
}

async function handleListDatabases(args: ListDatabasesArgs): Promise<string> {
  const response_format = parseFormat(args.response_format, "markdown");
  const listQuery = `
    SELECT
      name,
      database_id,
      state_desc,
      recovery_model_desc,
      compatibility_level,
      CONVERT(varchar(19), create_date, 120) AS create_date,
      HAS_DBACCESS(name) AS has_access
    FROM sys.databases
    ORDER BY name
  `;
  const version = await getServerVersionInfo();
  let rows: Array<Record<string, any>> = (await (await getPool()).request().query(listQuery)).recordset;
  let note: string | null = null;
  // On Azure SQL Database a user database only sees itself and master in
  // sys.databases; the logical server's full list lives in master. Ask master
  // when the connection may use it.
  if (version.editionClass === "Azure SQL Database" && databaseAllowed("master")) {
    try {
      rows = await withDatabase("master", async () => (await (await getPool()).request().query(listQuery)).recordset);
      note = "Azure SQL Database: listed from the logical server's master database.";
    } catch (err) {
      note = `Azure SQL Database: only the current database and master are visible from here (reading master failed: ${describeError(err)}).`;
    }
  }
  const allowed = currentProfile().allowedDatabases;
  if (allowed) {
    const set = new Set(allowed.map((d) => d.toLowerCase()));
    rows = rows.filter((r) => set.has(String(r.name).toLowerCase()));
  }
  if (response_format === "json") return JSON.stringify(note ? { note, databases: rows } : rows, null, 2);
  const table = renderRows(rows, response_format, "_No databases visible to this login._");
  return note && response_format === "markdown" ? `${table}\n\n_${note}_` : table;
}

async function handleListTables(args: ListTablesArgs): Promise<string> {
  const response_format = parseFormat(args.response_format, "markdown");
  const limit = coerceInt(args.limit, "limit", { min: 1, max: 5000, fallback: 500 });
  const { schemaName } = args;
  const dbPool = await getPool();
  const request = dbPool.request().input("limit", sql.Int, limit);
  if (schemaName) request.input("schemaName", sql.NVarChar, schemaName);

  const result = await request.query(`
    SELECT TOP (@limit)
      s.name AS schema_name,
      t.name AS table_name,
      SUM(CASE WHEN p.index_id IN (0, 1) THEN p.rows ELSE 0 END) AS row_count,
      CAST(SUM(a.total_pages) * 8.0 / 1024 AS DECIMAL(12, 2)) AS total_mb,
      (SELECT CAST(ep.value AS nvarchar(4000)) FROM sys.extended_properties ep
       WHERE ep.class = 1 AND ep.major_id = t.object_id AND ep.minor_id = 0 AND ep.name = 'MS_Description') AS description
    FROM sys.tables t
    INNER JOIN sys.schemas s ON t.schema_id = s.schema_id
    INNER JOIN sys.partitions p ON t.object_id = p.object_id
    INNER JOIN sys.allocation_units a ON p.partition_id = a.container_id
    ${schemaName ? "WHERE s.name = @schemaName" : ""}
    GROUP BY s.name, t.name, t.object_id
    ORDER BY s.name, t.name
  `);
  const rows = result.recordset.filter((r: Record<string, any>) => tableVisibleUnderPolicy(r.schema_name, r.table_name));
  if (!rows.some((r) => r.description)) for (const r of rows) delete r.description;
  if (response_format === "json") return JSON.stringify(rows, null, 2);
  const out = renderRows(rows, response_format, "_No tables found._");
  return response_format === "markdown" && result.recordset.length === limit
    ? `${out}\n\n_Showing the first ${limit} tables; pass schemaName or a higher limit._`
    : out;
}

async function handleSampleData(args: SampleDataArgs): Promise<string> {
  const response_format = parseFormat(args.response_format, "markdown");
  const top = coerceInt(args.rows, "rows", { min: 1, max: 100, fallback: 10 });
  return withObjectName(args.tableName, async (parts) => {
    if (!parts) throw new Error("tableName is required.");
    const quoted = quoteTableName(args.tableName);
    let selectList = "*";
    // With column restrictions in force, select only the columns the caller
    // may see instead of failing on SELECT *.
    if (currentProfile().policy?.denyColumns.length) {
      const colResult = await (await getPool())
        .request()
        .input("obj", sql.NVarChar, quoted)
        .query("SELECT name, OBJECT_SCHEMA_NAME(object_id) AS schema_name FROM sys.columns WHERE object_id = OBJECT_ID(@obj) ORDER BY column_id");
      const visible = colResult.recordset.filter((c: Record<string, any>) => columnVisibleUnderPolicy(c.schema_name, parts.name, c.name));
      if (visible.length === 0) throw new Error(`No columns of ${quoted} are visible under the access policy.`);
      selectList = visible.map((c: Record<string, any>) => `[${String(c.name).replace(/\]/g, "]]")}]`).join(", ");
    }
    const statement = `SELECT TOP (${top}) ${selectList} FROM ${quoted}`;
    const { masker } = await guardStatement(statement, []);
    const dbPool = await getPool();
    const result = await dbPool.request().query(withLockTimeout(statement));
    const bigint = bigintColumns(result.recordset?.columns);
    const data = (result.recordset ?? []).map((r: Record<string, unknown>) => (masker ? maskRow(masker, r, 0, bigint) : r));
    const label = parts.database ? `[${parts.database}].${quoted}` : quoted;

    if (response_format === "json") return JSON.stringify({ table: args.tableName, rows: data.length, data }, null, 2);
    if (response_format === "csv") return toCsv(data, Object.keys(result.recordset?.columns ?? data[0] ?? {}));
    return [`**Sample of ${label}** (${data.length} rows)`, "", toMarkdownTable(data)].join("\n");
  });
}

async function handleGetRelationships(args: GetRelationshipsArgs): Promise<string> {
  const response_format = parseFormat(args.response_format, "markdown");
  return withObjectName(args.tableName, async (parts) => {
    const dbPool = await getPool();
    const request = dbPool.request();
    if (parts) request.input("tableName", sql.NVarChar, parts.name);
    if (parts?.schema) request.input("schemaName", sql.NVarChar, parts.schema);
    const tableFilter = parts
      ? `WHERE ((t1.name = @tableName${parts.schema ? " AND sch1.name = @schemaName" : ""}) OR (t2.name = @tableName${parts.schema ? " AND sch2.name = @schemaName" : ""}))`
      : "";

    const result = await request.query(`
      SELECT
        fk.name AS constraint_name,
        sch1.name + '.' + t1.name AS from_table,
        c1.name AS from_column,
        sch2.name + '.' + t2.name AS to_table,
        c2.name AS to_column,
        fk.delete_referential_action_desc AS on_delete,
        fk.update_referential_action_desc AS on_update,
        sch1.name AS from_schema, t1.name AS from_name, sch2.name AS to_schema, t2.name AS to_name
      FROM sys.foreign_keys fk
      INNER JOIN sys.foreign_key_columns fkc ON fk.object_id = fkc.constraint_object_id
      INNER JOIN sys.tables t1 ON fkc.parent_object_id = t1.object_id
      INNER JOIN sys.schemas sch1 ON t1.schema_id = sch1.schema_id
      INNER JOIN sys.columns c1 ON fkc.parent_object_id = c1.object_id AND fkc.parent_column_id = c1.column_id
      INNER JOIN sys.tables t2 ON fkc.referenced_object_id = t2.object_id
      INNER JOIN sys.schemas sch2 ON t2.schema_id = sch2.schema_id
      INNER JOIN sys.columns c2 ON fkc.referenced_object_id = c2.object_id AND fkc.referenced_column_id = c2.column_id
      ${tableFilter}
      ORDER BY sch1.name, t1.name, fk.name
    `);
    const rows = result.recordset
      .filter((r: Record<string, any>) => tableVisibleUnderPolicy(r.from_schema, r.from_name) && tableVisibleUnderPolicy(r.to_schema, r.to_name))
      .map(({ from_schema, from_name, to_schema, to_name, ...rest }: Record<string, any>) => rest);
    if (response_format === "json") return JSON.stringify(rows, null, 2);
    return renderRows(rows, response_format, "_No foreign key relationships found._");
  });
}

async function handleGetViews(args: GetViewsArgs): Promise<string> {
  const response_format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const limit = coerceInt(args.limit, "limit", { min: 1, max: 500, fallback: 50 });
  return withObjectName(args.viewName, async (parts) => {
    const includeDefinition = args.includeDefinition ?? true;
    const dbPool = await getPool();
    const request = dbPool.request().input("limit", sql.Int, limit);
    if (parts) request.input("viewName", sql.NVarChar, parts.name);
    if (parts?.schema) request.input("schemaName", sql.NVarChar, parts.schema);
    const where = parts ? `WHERE v.name = @viewName${parts.schema ? " AND s.name = @schemaName" : ""}` : "";

    const result = await request.query(`
      SELECT TOP (@limit)
        s.name AS schema_name,
        v.name AS view_name,
        CONVERT(varchar(19), v.create_date, 120) AS create_date,
        CONVERT(varchar(19), v.modify_date, 120) AS modify_date,
        ${includeDefinition ? "m.definition" : "CAST(NULL AS nvarchar(max)) AS definition"},
        COUNT(*) OVER () AS total_views
      FROM sys.views v
      INNER JOIN sys.schemas s ON v.schema_id = s.schema_id
      LEFT JOIN sys.sql_modules m ON v.object_id = m.object_id
      ${where}
      ORDER BY s.name, v.name
    `);
    const total: number = result.recordset[0]?.total_views ?? 0;
    const views = result.recordset
      .filter((v: Record<string, any>) => tableVisibleUnderPolicy(v.schema_name, v.view_name))
      .map(({ total_views, ...rest }: Record<string, any>) => rest);
    if (response_format === "json") return JSON.stringify({ total, returned: views.length, truncated: total > limit, views }, null, 2);

    if (views.length === 0) return "_No views found._";
    const sections: string[] = [];
    for (const v of views) {
      sections.push(`### ${v.schema_name}.${v.view_name}`);
      sections.push(`- **Created**: ${v.create_date}  •  **Modified**: ${v.modify_date}`);
      if (includeDefinition) sections.push("```sql", v.definition ?? "-- definition not available (encrypted or no VIEW DEFINITION)", "```");
      sections.push("");
    }
    if (total > limit) sections.push(`_Showing ${views.length} of ${total} views (limit ${limit})._`);
    return sections.join("\n");
  });
}

async function handleSearchDefinitions(args: SearchDefinitionsArgs): Promise<string> {
  const { searchText, response_format = "markdown" } = args;
  if (!searchText || !searchText.trim()) {
    throw new Error("searchText must not be empty.");
  }
  // Escape LIKE wildcards so the search is a literal substring match.
  const escaped = searchText.replace(/[\\%_\[\]]/g, (ch) => `\\${ch}`);

  const dbPool = await getPool();
  const result = await dbPool
    .request()
    .input("pattern", sql.NVarChar, `%${escaped}%`)
    .query(`
      SELECT
        s.name AS schema_name,
        o.name AS object_name,
        o.type_desc,
        CONVERT(varchar(19), o.modify_date, 120) AS modify_date
      FROM sys.sql_modules m
      INNER JOIN sys.objects o ON m.object_id = o.object_id
      INNER JOIN sys.schemas s ON o.schema_id = s.schema_id
      WHERE m.definition LIKE @pattern ESCAPE '\\'
      ORDER BY o.type_desc, s.name, o.name
    `);
  if (response_format === "json") {
    return JSON.stringify({ searchText, matches: result.recordset }, null, 2);
  }
  if (result.recordset.length === 0) return `_No objects contain '${searchText}'._`;
  return [
    `**${result.recordset.length} object(s) contain '${searchText}':**`,
    "",
    toMarkdownTable(result.recordset),
  ].join("\n");
}

type IndexInfo = {
  table: string;
  name: string;
  id: number;
  /** Rowstore nonclustered, enabled, and not enforcing uniqueness: safe to consider for removal. */
  removable: boolean;
  covers: boolean;
  keys: string[];
  includes: string[];
  filter: string | null;
};

// A removable index is redundant when another nonclustered index on the table
// starts with the same keys and holds every included column.
function findRedundantIndexes(indexes: IndexInfo[]): Array<{ table: string; index: string; coveredBy: string }> {
  const byTable = new Map<string, IndexInfo[]>();
  for (const i of indexes) byTable.set(i.table, [...(byTable.get(i.table) ?? []), i]);
  const contains = (b: IndexInfo, a: IndexInfo): boolean => {
    if (!b.covers || a.filter !== b.filter || a.keys.length === 0 || !a.keys.every((k, n) => b.keys[n] === k)) return false;
    const held = new Set([...b.keys.map((k) => k.replace(/ DESC$/, "")), ...b.includes]);
    return a.includes.every((c) => held.has(c));
  };
  return indexes.filter((a) => a.removable).flatMap((a) => {
    // Of two identical indexes only the newer one is reported.
    const by = byTable.get(a.table)!.find((b) => b.id !== a.id && contains(b, a) && !(b.removable && contains(a, b) && b.id > a.id));
    return by ? [{ table: a.table, index: a.name, coveredBy: by.name }] : [];
  });
}

const INDEX_ROWS_SHOWN = 200;

async function handleAnalyzeIndexes(args: AnalyzeIndexesArgs): Promise<string> {
  const { response_format = "markdown" } = args;
  return withObjectName(args.tableName, async (parts) => {
    const dbPool = await getPool();
    const run = async (text: string): Promise<Array<Record<string, any>>> => {
      const request = dbPool.request();
      if (parts) request.input("tableName", sql.NVarChar, parts.name).input("schemaName", sql.NVarChar, parts.schema ?? null);
      return (await request.query(text)).recordset;
    };
    const filter = parts ? "AND t.name = @tableName AND (@schemaName IS NULL OR s.name = @schemaName)" : "";
    const [indexRows, columnRows, missingRows, started] = await Promise.all([
      run(`
        SELECT s.name AS schema_name, t.name AS table_name, i.name AS index_name, i.index_id, i.type, i.type_desc, i.is_unique, i.is_disabled, i.filter_definition,
          us.user_seeks, us.user_scans, us.user_lookups, us.user_updates, CONVERT(varchar(19), us.last_user_seek, 120) AS last_user_seek
        FROM sys.indexes i
        INNER JOIN sys.tables t ON i.object_id = t.object_id
        INNER JOIN sys.schemas s ON t.schema_id = s.schema_id
        LEFT JOIN sys.dm_db_index_usage_stats us ON us.object_id = i.object_id AND us.index_id = i.index_id AND us.database_id = DB_ID()
        WHERE i.type > 0 ${filter}
        ORDER BY s.name, t.name, i.index_id`),
      run(`
        SELECT s.name AS schema_name, t.name AS table_name, ic.index_id, c.name AS column_name, ic.is_included_column, ic.is_descending_key
        FROM sys.index_columns ic
        INNER JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
        INNER JOIN sys.tables t ON t.object_id = ic.object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE (ic.key_ordinal > 0 OR ic.is_included_column = 1) ${filter}
        ORDER BY ic.object_id, ic.index_id, ic.key_ordinal, ic.index_column_id`),
      run(`
        SELECT TOP 25 s.name AS schema_name, t.name AS table_name, CAST(migs.avg_user_impact AS DECIMAL(5,1)) AS avg_impact_pct,
          migs.user_seeks + migs.user_scans AS potential_uses, mid.equality_columns, mid.inequality_columns, mid.included_columns
        FROM sys.dm_db_missing_index_details mid
        INNER JOIN sys.dm_db_missing_index_groups mig ON mid.index_handle = mig.index_handle
        INNER JOIN sys.dm_db_missing_index_group_stats migs ON mig.index_group_handle = migs.group_handle
        INNER JOIN sys.tables t ON t.object_id = mid.object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE mid.database_id = DB_ID() ${filter}
        ORDER BY migs.avg_user_impact * (migs.user_seeks + migs.user_scans) DESC`),
      run("SELECT CONVERT(varchar(19), sqlserver_start_time, 120) AS started FROM sys.dm_os_sys_info").catch(() => []),
    ]);

    const visible = (r: Record<string, any>) => tableVisibleUnderPolicy(r.schema_name, r.table_name);
    const shownColumn = (r: Record<string, any>, column: string) => (columnVisibleUnderPolicy(r.schema_name, r.table_name, column) ? column : "(hidden by policy)");
    const columnsOf = new Map<string, Array<Record<string, any>>>();
    const keyOf = (r: Record<string, any>) => JSON.stringify([r.schema_name, r.table_name, r.index_id]);
    for (const c of columnRows) columnsOf.set(keyOf(c), [...(columnsOf.get(keyOf(c)) ?? []), c]);

    const rows = indexRows.filter(visible);
    const infos: IndexInfo[] = rows.map((r) => {
      const cols = columnsOf.get(keyOf(r)) ?? [];
      const rowstore = r.type === 2 && !r.is_disabled;
      return {
        table: `${r.schema_name}.${r.table_name}`,
        name: r.index_name,
        id: r.index_id,
        removable: rowstore && !r.is_unique,
        covers: rowstore,
        keys: cols.filter((c) => !c.is_included_column).map((c) => `${c.column_name}${c.is_descending_key ? " DESC" : ""}`),
        includes: cols.filter((c) => c.is_included_column).map((c) => c.column_name),
        filter: r.filter_definition ?? null,
      };
    });
    const redundantIndexes = findRedundantIndexes(infos);
    // Counters are bigint, which the driver returns as strings.
    const unusedIndexes = rows
      .filter((r, n) => infos[n].removable && Number(r.user_updates ?? 0) > 0 && Number(r.user_seeks) + Number(r.user_scans) + Number(r.user_lookups) === 0)
      .map((r) => ({ table: `${r.schema_name}.${r.table_name}`, index: r.index_name, writes: Number(r.user_updates) }));
    const indexUsage = rows.map((r) => {
      const cols = columnsOf.get(keyOf(r)) ?? [];
      const names = (included: boolean) => cols.filter((c) => Boolean(c.is_included_column) === included).map((c) => `${shownColumn(r, c.column_name)}${c.is_descending_key ? " DESC" : ""}`).join(", ");
      return {
        table_name: `${r.schema_name}.${r.table_name}`,
        index_name: r.index_name,
        type_desc: r.type_desc,
        key_columns: names(false),
        included_columns: names(true),
        user_seeks: r.user_seeks,
        user_scans: r.user_scans,
        user_lookups: r.user_lookups,
        user_updates: r.user_updates,
        last_user_seek: r.last_user_seek,
      };
    });
    const missingIndexes = missingRows.filter(visible).map(({ schema_name, table_name, ...r }) => {
      const clean = (list: string | null) =>
        list === null ? null : [...list.matchAll(/\[((?:[^\]]|\]\])+)\]/g)].map((m) => shownColumn({ schema_name, table_name }, m[1].replace(/\]\]/g, "]"))).join(", ");
      return {
        table_name: `${schema_name}.${table_name}`,
        ...r,
        equality_columns: clean(r.equality_columns),
        inequality_columns: clean(r.inequality_columns),
        included_columns: clean(r.included_columns),
      };
    });
    const since = started[0]?.started ?? null;
    const truncated = indexUsage.length > INDEX_ROWS_SHOWN;

    if (response_format === "json") {
      return JSON.stringify(
        { usageSince: since, totalIndexes: indexUsage.length, truncated, indexUsage: indexUsage.slice(0, INDEX_ROWS_SHOWN), unusedIndexes, redundantIndexes, missingIndexes },
        null,
        2
      );
    }
    return [
      "## Index Usage",
      toMarkdownTable(indexUsage.slice(0, INDEX_ROWS_SHOWN), "_No indexes found._"),
      ...(truncated ? [`_Showing ${INDEX_ROWS_SHOWN} of ${indexUsage.length} indexes; pass tableName. The sections below cover all of them._`] : []),
      "",
      "## Written but never read",
      toMarkdownTable(unusedIndexes, "_None._"),
      `_Counted since ${since ?? "the last restart"}. Check that this covers month-end and other rare jobs before dropping an index._`,
      "",
      "## Redundant (another index already covers it)",
      toMarkdownTable(redundantIndexes, "_None._"),
      "",
      "## Potentially Missing Indexes (optimizer suggestions)",
      toMarkdownTable(missingIndexes, "_No missing index suggestions._"),
    ].join("\n");
  });
}

async function handleAnalyzeStorage(args: AnalyzeStorageArgs): Promise<string> {
  const { response_format = "markdown" } = args;
  const top = coerceInt(args.topTables, "topTables", { min: 1, max: 200, fallback: 20 });
  const dbPool = await getPool();

  const tablesQuery = `
    SELECT TOP (@topTables)
      s.name + '.' + t.name AS table_name,
      SUM(CASE WHEN p.index_id IN (0, 1) THEN p.rows ELSE 0 END) AS row_count,
      CAST(SUM(a.total_pages) * 8.0 / 1024 AS DECIMAL(12, 2)) AS total_mb,
      CAST(SUM(a.used_pages) * 8.0 / 1024 AS DECIMAL(12, 2)) AS used_mb
    FROM sys.tables t
    INNER JOIN sys.schemas s ON t.schema_id = s.schema_id
    INNER JOIN sys.partitions p ON t.object_id = p.object_id
    INNER JOIN sys.allocation_units a ON p.partition_id = a.container_id
    GROUP BY s.name, t.name
    ORDER BY SUM(a.total_pages) DESC
  `;

  const filesQuery = `
    SELECT
      name AS logical_name,
      type_desc,
      CAST(size * 8.0 / 1024 AS DECIMAL(12, 2)) AS size_mb,
      physical_name
    FROM sys.database_files
  `;

  const [tablesResult, filesResult] = await Promise.all([
    dbPool.request().input("topTables", sql.Int, top).query(tablesQuery),
    dbPool.request().query(filesQuery),
  ]);

  if (response_format === "json") {
    return JSON.stringify(
      { largestTables: tablesResult.recordset, databaseFiles: filesResult.recordset },
      null,
      2
    );
  }

  return [
    `## Top ${top} Tables by Size`,
    toMarkdownTable(tablesResult.recordset, "_No tables found._"),
    "",
    "## Database Files",
    toMarkdownTable(filesResult.recordset, "_No file info available._"),
  ].join("\n");
}

// --- Blocking / deadlock analysis -------------------------------------------

// Version names for the compatibility note shown in blocking/deadlock output.
const VERSION_NAMES: Record<number, string> = {
  13: "SQL Server 2016",
  14: "SQL Server 2017",
  15: "SQL Server 2019",
  16: "SQL Server 2022",
  17: "SQL Server 2025",
};

// Lowest major version these tools are tested/supported on (2019 = 15.x).
const MIN_SUPPORTED_MAJOR = 15;

// Edition classification. EngineEdition values: 2=Standard, 3=Enterprise
// (Developer and Evaluation also report 3 — disambiguated via the Edition
// string), 4=Express, 5=Azure SQL Database, 8=Azure SQL Managed Instance.
type EditionClass =
  | "Express"
  | "Standard"
  | "Enterprise"
  | "Developer"
  | "Evaluation"
  | "Azure SQL Database"
  | "Azure SQL Managed Instance"
  | "Other";

// Per-edition capability notes shown by mssql_test_connection. All the
// DMV/XE-based tools in this server work on every boxed edition (Express,
// Standard, Enterprise, Developer, Evaluation) of SQL Server 2019/2022/2025;
// only Azure SQL Database has real differences.
const EDITION_NOTES: Record<EditionClass, string> = {
  Express:
    "Express edition: all tools supported. Engine limits: max 10 GB per database, ~1.4 GB buffer pool, up to 4 cores; no SQL Server Agent.",
  Standard:
    "Standard edition: all tools supported. Engine limits: 128 GB buffer pool, up to 24 cores (2019+).",
  Enterprise: "Enterprise edition: all tools supported, no engine limits.",
  Developer:
    "Developer edition: full Enterprise feature set (non-production licensing only). All tools supported.",
  Evaluation:
    "Evaluation edition: full Enterprise feature set (time-limited license). All tools supported.",
  "Azure SQL Database":
    "Azure SQL Database: core query/schema tools work, but server-level tools differ — mssql_get_deadlocks (system_health XE) is not available, and mssql_list_databases / mssql_monitor_usage show only the logical server's visible scope.",
  "Azure SQL Managed Instance":
    "Azure SQL Managed Instance: near-full compatibility with boxed editions; all tools expected to work.",
  Other: "Unrecognized edition: tools are expected to work but are untested on this edition.",
};

function classifyEdition(engineEdition: number, editionString: string): EditionClass {
  const s = editionString.toLowerCase();
  if (engineEdition === 5) return "Azure SQL Database";
  if (engineEdition === 8) return "Azure SQL Managed Instance";
  if (engineEdition === 4 || s.includes("express")) return "Express";
  if (engineEdition === 2 || s.includes("standard")) return "Standard";
  if (s.includes("developer")) return "Developer";
  if (s.includes("evaluation")) return "Evaluation";
  if (engineEdition === 3 || s.includes("enterprise")) return "Enterprise";
  return "Other";
}

interface ServerVersionInfo {
  major: number;
  versionName: string;
  productVersion: string;
  edition: string;
  editionClass: EditionClass;
  supported: boolean;
}

async function getServerVersionInfo(): Promise<ServerVersionInfo> {
  const dbPool = await getPool();
  const result = await dbPool.request().query(`
    SELECT
      CAST(SERVERPROPERTY('ProductMajorVersion') AS int) AS major,
      CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(30)) AS product_version,
      CAST(SERVERPROPERTY('Edition') AS nvarchar(100)) AS edition,
      CAST(SERVERPROPERTY('EngineEdition') AS int) AS engine_edition
  `);
  const row = result.recordset[0] ?? {};
  const major: number = row.major ?? 0;
  const edition: string = row.edition ?? "unknown";
  return {
    major,
    versionName: VERSION_NAMES[major] ?? `SQL Server (major version ${major})`,
    productVersion: row.product_version ?? "unknown",
    edition,
    editionClass: classifyEdition(row.engine_edition ?? 0, edition),
    supported: major >= MIN_SUPPORTED_MAJOR,
  };
}

function compatibilityNote(v: ServerVersionInfo): string {
  const base = `${v.versionName} ${v.productVersion} — ${v.edition} [${v.editionClass}]`;
  return v.supported
    ? base
    : `${base} ⚠️ This tool is tested on SQL Server 2019/2022/2025; results on this older version are best-effort.`;
}

// Editions that support ALTER INDEX ... REBUILD WITH (ONLINE = ON).
function supportsOnlineRebuild(editionClass: EditionClass): boolean {
  return (
    editionClass === "Enterprise" ||
    editionClass === "Developer" ||
    editionClass === "Evaluation" ||
    editionClass === "Azure SQL Database" ||
    editionClass === "Azure SQL Managed Instance"
  );
}

async function handleIndexFragmentation(args: IndexFragmentationArgs): Promise<string> {
  const { tableName, response_format = "markdown" } = args;
  const minPages = coerceInt(args.minPageCount, "minPageCount", {
    min: 1,
    max: 1_000_000_000,
    fallback: 100,
  });
  const dbPool = await getPool();
  const version = await getServerVersionInfo();

  const request = dbPool.request().input("minPageCount", sql.Int, minPages);
  if (tableName) request.input("tableName", sql.NVarChar, tableName);

  const result = await request.query(`
    SELECT
      s.name AS schema_name,
      t.name AS table_name,
      i.name AS index_name,
      i.type_desc,
      ps.partition_number,
      CAST(ps.avg_fragmentation_in_percent AS DECIMAL(5, 1)) AS fragmentation_pct,
      ps.page_count,
      CASE
        WHEN ps.avg_fragmentation_in_percent >= 30 THEN 'REBUILD'
        WHEN ps.avg_fragmentation_in_percent >= 5 THEN 'REORGANIZE'
        ELSE 'OK'
      END AS recommendation
    FROM sys.dm_db_index_physical_stats(DB_ID(), NULL, NULL, NULL, 'LIMITED') ps
    INNER JOIN sys.indexes i ON ps.object_id = i.object_id AND ps.index_id = i.index_id
    INNER JOIN sys.tables t ON ps.object_id = t.object_id
    INNER JOIN sys.schemas s ON t.schema_id = s.schema_id
    WHERE ps.index_id > 0
      AND ps.alloc_unit_type_desc = 'IN_ROW_DATA'
      AND ps.page_count >= @minPageCount
      ${tableName ? "AND t.name = @tableName" : ""}
    ORDER BY ps.avg_fragmentation_in_percent DESC
  `);

  const rows = result.recordset;
  const online = supportsOnlineRebuild(version.editionClass);
  const statements = rows
    .filter((r) => r.recommendation !== "OK")
    .map((r) =>
      r.recommendation === "REBUILD"
        ? `ALTER INDEX [${r.index_name}] ON [${r.schema_name}].[${r.table_name}] REBUILD${online ? " WITH (ONLINE = ON)" : ""};`
        : `ALTER INDEX [${r.index_name}] ON [${r.schema_name}].[${r.table_name}] REORGANIZE;`
    );

  if (response_format === "json") {
    return JSON.stringify(
      { server: compatibilityNote(version), onlineRebuildSupported: online, indexes: rows, maintenanceStatements: statements },
      null,
      2
    );
  }

  const lines: string[] = [`_Server: ${compatibilityNote(version)}_`, ""];
  if (rows.length === 0) {
    lines.push(`✅ **No indexes with ≥ ${minPages} pages found${tableName ? ` on table '${tableName}'` : ""}.**`);
    return lines.join("\n");
  }

  const needsAction = rows.filter((r) => r.recommendation !== "OK").length;
  lines.push(`## Index Fragmentation (${rows.length} indexes, ${needsAction} need maintenance)`);
  lines.push("");
  lines.push(
    toMarkdownTable(
      rows.map((r) => ({
        table: `${r.schema_name}.${r.table_name}`,
        index: r.index_name,
        type: r.type_desc,
        "frag %": r.fragmentation_pct,
        pages: r.page_count,
        recommendation: r.recommendation === "OK" ? "✅ OK" : r.recommendation === "REBUILD" ? "🔴 REBUILD" : "🟡 REORGANIZE",
      }))
    )
  );

  if (statements.length > 0) {
    lines.push("");
    lines.push("### Suggested maintenance statements");
    if (!online) {
      lines.push("");
      lines.push(`_ONLINE = ON is not available on ${version.editionClass} edition — REBUILD will lock the table; run during a maintenance window._`);
    }
    lines.push("");
    lines.push("```sql");
    lines.push(statements.join("\n"));
    lines.push("```");
    lines.push("");
    lines.push("_Thresholds: ≥ 30% → REBUILD, 5–30% → REORGANIZE, < 5% → leave alone. This server does not execute these statements._");
  }
  return lines.join("\n");
}

// A Map (not a plain object) so a metric name like "constructor" or
// "__proto__" can't resolve to an inherited Object.prototype value instead of
// failing the lookup below.
const TOP_QUERY_METRICS: Map<string, { column: string; label: string }> = new Map([
  ["cpu", { column: "qs.total_worker_time", label: "total CPU" }],
  ["duration", { column: "qs.total_elapsed_time", label: "total duration" }],
  ["reads", { column: "qs.total_logical_reads", label: "total logical reads" }],
  ["writes", { column: "qs.total_logical_writes", label: "total logical writes" }],
  ["memory", { column: "qs.total_grant_kb", label: "total memory grant" }],
  ["executions", { column: "qs.execution_count", label: "execution count" }],
]);

async function handleTopQueries(args: TopQueriesArgs): Promise<string> {
  const { metric = "cpu", response_format = "markdown" } = args;
  const metricDef = TOP_QUERY_METRICS.get(metric);
  if (!metricDef) {
    throw new Error(`Unknown metric '${metric}'. Use one of: ${Array.from(TOP_QUERY_METRICS.keys()).join(", ")}.`);
  }
  const limit = coerceInt(args.top, "top", { min: 1, max: 50, fallback: 10 });
  const dbPool = await getPool();

  const result = await dbPool.request().input("top", sql.Int, limit).query(`
    SELECT TOP (@top)
      DB_NAME(t.dbid) AS database_name,
      qs.execution_count,
      qs.total_worker_time / 1000 AS total_cpu_ms,
      qs.total_worker_time / NULLIF(qs.execution_count, 0) / 1000 AS avg_cpu_ms,
      qs.total_elapsed_time / 1000 AS total_elapsed_ms,
      qs.total_elapsed_time / NULLIF(qs.execution_count, 0) / 1000 AS avg_elapsed_ms,
      qs.total_logical_reads,
      qs.total_logical_reads / NULLIF(qs.execution_count, 0) AS avg_logical_reads,
      qs.total_logical_writes,
      qs.total_grant_kb / 1024 AS total_grant_mb,
      qs.max_grant_kb / 1024 AS max_grant_mb,
      CONVERT(varchar(19), qs.last_execution_time, 120) AS last_execution,
      SUBSTRING(t.text, (qs.statement_start_offset / 2) + 1,
        ((CASE qs.statement_end_offset WHEN -1 THEN DATALENGTH(t.text)
          ELSE qs.statement_end_offset END - qs.statement_start_offset) / 2) + 1) AS query_text
    FROM sys.dm_exec_query_stats qs
    CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) t
    ORDER BY ${metricDef.column} DESC
  `);

  hideOthersSql(result.recordset);
  if (response_format === "json") {
    return JSON.stringify({ metric, rankedBy: metricDef.label, queries: result.recordset }, null, 2);
  }

  if (result.recordset.length === 0) return "_No query statistics in the plan cache._";
  const lines = [`## Top ${result.recordset.length} queries by ${metricDef.label}`, ""];
  lines.push(
    toMarkdownTable(
      result.recordset.map((q) => ({
        db: q.database_name ?? "",
        execs: q.execution_count,
        "avg cpu ms": q.avg_cpu_ms,
        "avg elapsed ms": q.avg_elapsed_ms,
        "avg reads": q.avg_logical_reads,
        "grant MB": q.max_grant_mb ?? 0,
        last_run: q.last_execution,
        query: String(q.query_text ?? "").replace(/\s+/g, " ").slice(0, 90),
      }))
    )
  );
  lines.push("");
  lines.push("_Stats come from the plan cache (sys.dm_exec_query_stats) and reset when plans are evicted or the server restarts._");
  return lines.join("\n");
}

// Wait types that are normal background noise and never actionable.
const BENIGN_WAITS = [
  "BROKER_EVENTHANDLER", "BROKER_RECEIVE_WAITFOR", "BROKER_TASK_STOP", "BROKER_TO_FLUSH",
  "CHECKPOINT_QUEUE", "CLR_AUTO_EVENT", "CLR_MANUAL_EVENT", "DIRTY_PAGE_POLL",
  "DISPATCHER_QUEUE_SEMAPHORE", "FT_IFTS_SCHEDULER_IDLE_WAIT", "HADR_CLUSAPI_CALL",
  "HADR_FILESTREAM_IOMGR_IOCOMPLETION", "HADR_LOGCAPTURE_WAIT", "HADR_NOTIFICATION_DEQUEUE",
  "HADR_TIMER_TASK", "HADR_WORK_QUEUE", "LAZYWRITER_SLEEP", "LOGMGR_QUEUE",
  "ONDEMAND_TASK_QUEUE", "PARALLEL_REDO_DRAIN_WORKER", "PARALLEL_REDO_WORKER_WAIT_WORK",
  "QDS_CLEANUP_STALE_QUERIES_TASK_MAIN_LOOP_SLEEP", "QDS_PERSIST_TASK_MAIN_LOOP_SLEEP",
  "REQUEST_FOR_DEADLOCK_SEARCH", "SLEEP_SYSTEMTASK", "SLEEP_TASK", "SOS_WORK_DISPATCHER",
  "SP_SERVER_DIAGNOSTICS_SLEEP", "SQLTRACE_BUFFER_FLUSH", "SQLTRACE_INCREMENTAL_FLUSH_SLEEP",
  "TRACEWRITE", "WAIT_XTP_HOST_WAIT", "WAITFOR", "XE_DISPATCHER_WAIT", "XE_TIMER_EVENT",
];

// Rule-based interpretation of dominant wait types.
const WAIT_ADVICE: Array<{ match: RegExp; advice: string }> = [
  { match: /^CXPACKET|^CXCONSUMER/, advice: "Parallelism waits — review MAXDOP and 'cost threshold for parallelism'; look for large scans that need indexes (mssql_analyze_indexes)." },
  { match: /^PAGEIOLATCH_/, advice: "Data-file I/O waits — storage is slow or queries read too much; check mssql_top_queries (metric: reads) and missing indexes." },
  { match: /^WRITELOG$/, advice: "Transaction-log write latency — check log-disk speed and look for many tiny transactions." },
  { match: /^LCK_M_/, advice: "Lock waits — blocking is occurring; run mssql_find_blocking to identify the lead blocker." },
  { match: /^SOS_SCHEDULER_YIELD$/, advice: "CPU pressure — check mssql_top_queries (metric: cpu) and consider plan/index tuning before adding cores." },
  { match: /^RESOURCE_SEMAPHORE/, advice: "Memory-grant pressure — large sorts/hashes are queuing; tune queries with big grants (mssql_top_queries metric: memory)." },
  { match: /^ASYNC_NETWORK_IO$/, advice: "Client is consuming results slowly — application-side issue (row-by-row processing, slow network), not the database." },
  { match: /^PAGELATCH_/, advice: "In-memory page contention — often tempdb; consider multiple equally-sized tempdb data files." },
];

async function handlePerformanceHealth(args: PerformanceHealthArgs): Promise<string> {
  const { response_format = "markdown" } = args;
  const dbPool = await getPool();
  const version = await getServerVersionInfo();

  const waitList = BENIGN_WAITS.map((w) => `'${w}'`).join(",");
  const waitsQuery = `
    SELECT TOP 15
      wait_type,
      waiting_tasks_count,
      wait_time_ms / 1000 AS wait_time_s,
      signal_wait_time_ms / 1000 AS signal_wait_s,
      CAST(100.0 * wait_time_ms / NULLIF(SUM(wait_time_ms) OVER (), 0) AS DECIMAL(5, 1)) AS pct_of_total
    FROM sys.dm_os_wait_stats
    WHERE wait_type NOT IN (${waitList})
      AND wait_type NOT LIKE 'SLEEP%'
      AND wait_time_ms > 0
    ORDER BY wait_time_ms DESC
  `;

  const countersQuery = `
    SELECT RTRIM(counter_name) AS counter_name, RTRIM(instance_name) AS instance_name, cntr_value
    FROM sys.dm_os_performance_counters
    WHERE (object_name LIKE '%Buffer Manager%' AND counter_name IN ('Page life expectancy', 'Lazy writes/sec', 'Page reads/sec'))
       OR (object_name LIKE '%Memory Manager%' AND counter_name IN ('Total Server Memory (KB)', 'Target Server Memory (KB)', 'Memory Grants Pending'))
       OR (object_name LIKE '%SQL Statistics%' AND counter_name IN ('Batch Requests/sec', 'SQL Compilations/sec', 'SQL Re-Compilations/sec'))
  `;

  const [waitsResult, countersResult] = await Promise.all([
    dbPool.request().query(waitsQuery),
    dbPool.request().query(countersQuery),
  ]);

  const waits = waitsResult.recordset;
  const counters = countersResult.recordset;
  const counter = (name: string): number | null =>
    counters.find((c) => c.counter_name === name)?.cntr_value ?? null;

  // Rule-based recommendations.
  const recommendations: string[] = [];
  for (const w of waits.slice(0, 5)) {
    if (w.pct_of_total < 5) continue;
    const rule = WAIT_ADVICE.find((r) => r.match.test(w.wait_type));
    if (rule) recommendations.push(`**${w.wait_type}** (${w.pct_of_total}% of waits): ${rule.advice}`);
  }
  const ple = counter("Page life expectancy");
  if (ple !== null && ple < 300) {
    recommendations.push(
      `**Page life expectancy is low (${ple}s)**: buffer pool is under memory pressure — add memory, reduce large scans, or check for queries reading far more than needed.`
    );
  }
  const grantsPending = counter("Memory Grants Pending");
  if (grantsPending !== null && grantsPending > 0) {
    recommendations.push(
      `**${grantsPending} memory grant(s) pending**: queries are waiting for workspace memory right now — investigate large sorts/hashes (mssql_top_queries metric: memory).`
    );
  }
  const totalMem = counter("Total Server Memory (KB)");
  const targetMem = counter("Target Server Memory (KB)");
  if (totalMem !== null && targetMem !== null && totalMem < targetMem * 0.9) {
    recommendations.push(
      `**Total server memory (${Math.round(totalMem / 1024)} MB) is below target (${Math.round(targetMem / 1024)} MB)**: the instance is still ramping up, or the OS is under external memory pressure.`
    );
  }
  if (recommendations.length === 0) {
    recommendations.push("No obvious pressure points detected from wait stats and memory counters.");
  }

  if (response_format === "json") {
    return JSON.stringify(
      { server: compatibilityNote(version), topWaits: waits, counters, recommendations: recommendations.map((r) => r.replace(/\*\*/g, "")) },
      null,
      2
    );
  }

  const lines: string[] = [
    `_Server: ${compatibilityNote(version)}_`,
    "",
    "## 🩺 Performance Health Check",
    "",
    "### Top waits (cumulative since restart, benign waits filtered)",
    toMarkdownTable(waits, "_No significant waits recorded._"),
    "",
    "### Memory & workload counters",
    toMarkdownTable(
      counters.map((c) => ({ counter: c.counter_name, instance: c.instance_name || "-", value: c.cntr_value })),
      "_No counters available._"
    ),
    "",
    "### 💡 Recommendations",
    ...recommendations.map((r) => `- ${r}`),
    "",
    "_Wait stats are cumulative since the last restart (or manual clear) — a busy server always shows waits; focus on the distribution, not absolute numbers._",
  ];
  return lines.join("\n");
}

async function handleFindBlocking(args: FindBlockingArgs): Promise<string> {
  const { response_format = "markdown" } = args;
  const dbPool = await getPool();
  const version = await getServerVersionInfo();

  // Sessions currently blocked by someone.
  const blockedQuery = `
    SELECT
      r.session_id,
      r.blocking_session_id,
      s.login_name,
      s.host_name,
      s.program_name,
      DB_NAME(r.database_id) AS database_name,
      r.command,
      r.status,
      r.wait_type,
      r.wait_time AS wait_ms,
      r.wait_resource,
      s.open_transaction_count,
      SUBSTRING(t.text, (r.statement_start_offset / 2) + 1,
        ((CASE r.statement_end_offset WHEN -1 THEN DATALENGTH(t.text)
          ELSE r.statement_end_offset END - r.statement_start_offset) / 2) + 1) AS current_statement
    FROM sys.dm_exec_requests r
    INNER JOIN sys.dm_exec_sessions s ON r.session_id = s.session_id
    OUTER APPLY sys.dm_exec_sql_text(r.sql_handle) t
    WHERE r.blocking_session_id <> 0
    ORDER BY r.wait_time DESC
  `;

  // Lead blockers: sessions that block others but are not blocked themselves.
  // These are often IDLE sessions holding an open transaction, so they must be
  // fetched from dm_exec_sessions (not dm_exec_requests) with their most
  // recent SQL text.
  const leadBlockersQuery = `
    SELECT
      s.session_id,
      s.login_name,
      s.host_name,
      s.program_name,
      s.status,
      s.open_transaction_count,
      CONVERT(varchar(19), s.last_request_end_time, 120) AS last_request_end_time,
      t.text AS last_sql
    FROM sys.dm_exec_sessions s
    LEFT JOIN sys.dm_exec_connections c ON s.session_id = c.session_id
    OUTER APPLY sys.dm_exec_sql_text(c.most_recent_sql_handle) t
    WHERE s.session_id IN (
        SELECT blocking_session_id FROM sys.dm_exec_requests WHERE blocking_session_id <> 0
      )
      AND s.session_id NOT IN (
        SELECT session_id FROM sys.dm_exec_requests WHERE blocking_session_id <> 0
      )
  `;

  const [blockedResult, leadResult] = await Promise.all([
    dbPool.request().query(blockedQuery),
    dbPool.request().query(leadBlockersQuery),
  ]);

  const blocked = hideOthersSql(blockedResult.recordset);
  const leadBlockers = hideOthersSql(leadResult.recordset);

  // Build blocking chains (victim ← ... ← lead blocker) in JS.
  const blockerOf = new Map<number, number>();
  for (const b of blocked) blockerOf.set(b.session_id, b.blocking_session_id);
  const chains = blocked.map((b) => {
    const chain: number[] = [b.session_id];
    let current = b.blocking_session_id;
    while (current && !chain.includes(current)) {
      chain.push(current);
      current = blockerOf.get(current) ?? 0;
    }
    return chain;
  });

  if (response_format === "json") {
    return JSON.stringify(
      {
        server: compatibilityNote(version),
        blockedCount: blocked.length,
        chains: chains.map((c) => c.join(" <- ")),
        blockedSessions: blocked,
        leadBlockers,
      },
      null,
      2
    );
  }

  const lines: string[] = [`_Server: ${compatibilityNote(version)}_`, ""];

  if (blocked.length === 0) {
    lines.push("✅ **No blocking detected right now.**");
    return lines.join("\n");
  }

  lines.push(`## 🚫 Blocking detected: ${blocked.length} blocked session(s)`);
  lines.push("");
  lines.push("**Blocking chains** (blocked ← blocker):");
  for (const c of chains) lines.push(`- ${c.join(" ← ")}`);

  lines.push("");
  lines.push("### Blocked sessions");
  lines.push(
    toMarkdownTable(
      blocked.map((b) => ({
        session: b.session_id,
        blocked_by: b.blocking_session_id,
        login: b.login_name,
        db: b.database_name,
        wait_type: b.wait_type,
        wait_ms: b.wait_ms,
        wait_resource: b.wait_resource,
        statement: String(b.current_statement ?? "").replace(/\s+/g, " ").slice(0, 100),
      }))
    )
  );

  lines.push("");
  lines.push("### Lead blockers (root cause)");
  if (leadBlockers.length === 0) {
    lines.push("_All blockers are themselves blocked (possible chain into a lock cycle)._ ");
  } else {
    lines.push(
      toMarkdownTable(
        leadBlockers.map((l) => ({
          session: l.session_id,
          login: l.login_name,
          host: l.host_name,
          program: String(l.program_name ?? "").slice(0, 40),
          status: l.status,
          open_trans: l.open_transaction_count,
          last_request_end: l.last_request_end_time,
          last_sql: String(l.last_sql ?? "").replace(/\s+/g, " ").slice(0, 100),
        }))
      )
    );
    lines.push("");
    lines.push(
      "_A lead blocker with status 'sleeping' and open_trans > 0 is an application holding an uncommitted transaction._"
    );
  }

  return lines.join("\n");
}

// Extract a readable summary from a deadlock graph XML using light regex
// parsing (no XML parser dependency). Best-effort: the full XML is always
// returned alongside.
function summarizeDeadlockXml(xml: string): {
  victims: string[];
  processes: Array<{ id: string; spid: string; loginName: string; inputBuffer: string }>;
} {
  const victims: string[] = [];
  const victimRe = /<victimProcess\s+id="([^"]+)"/g;
  let vm: RegExpExecArray | null;
  while ((vm = victimRe.exec(xml)) !== null) victims.push(vm[1]);

  const processes: Array<{ id: string; spid: string; loginName: string; inputBuffer: string }> = [];
  const processRe = /<process\s+id="([^"]+)"([^>]*)>([\s\S]*?)<\/process>/g;
  let pm: RegExpExecArray | null;
  while ((pm = processRe.exec(xml)) !== null) {
    const attrs = pm[2];
    const body = pm[3];
    const spid = /spid="(\d+)"/.exec(attrs)?.[1] ?? "?";
    const loginName = /loginname="([^"]*)"/i.exec(attrs)?.[1] ?? "?";
    const inputBufRaw = /<inputbuf>([\s\S]*?)<\/inputbuf>/.exec(body)?.[1] ?? "";
    const statement = inputBufRaw
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&amp;/g, "&");
    const inputBuffer = (callContext.getStore()?.mask ? hideLiterals(statement) : statement).replace(/\s+/g, " ").trim();
    processes.push({ id: pm[1], spid, loginName, inputBuffer });
  }
  return { victims, processes };
}

async function handleGetDeadlocks(args: GetDeadlocksArgs): Promise<string> {
  const { source = "ring_buffer", response_format = "markdown" } = args;
  const max = coerceInt(args.maxEvents, "maxEvents", { min: 1, max: 25, fallback: 5 });
  const dbPool = await getPool();
  const version = await getServerVersionInfo();

  // Azure SQL Database has no server-scoped system_health session. Deadlocks
  // are captured instead by DATABASE-scoped Extended Events sessions
  // (sqlserver.database_xml_deadlock_report); read any running one that has a
  // ring_buffer target.
  if (version.editionClass === "Azure SQL Database") {
    const setupScript = [
      "CREATE EVENT SESSION [mcp_deadlocks] ON DATABASE",
      "  ADD EVENT sqlserver.database_xml_deadlock_report",
      "  ADD TARGET package0.ring_buffer (SET max_memory = 4096);",
      "ALTER EVENT SESSION [mcp_deadlocks] ON DATABASE STATE = START;",
    ].join("\n");
    let azureEvents: Array<{ deadlock_time_utc: unknown; deadlock_xml: string }> = [];
    let readError: string | null = null;
    try {
      const r = await dbPool.request().input("maxEvents", sql.Int, max).query(`
        SELECT TOP (@maxEvents)
          xed.value('@timestamp', 'datetime2') AS deadlock_time_utc,
          CONVERT(nvarchar(max), xed.query('(data[@name="xml_report"]/value/deadlock)[1]')) AS deadlock_xml
        FROM (
          SELECT CAST(t.target_data AS xml) AS target_data
          FROM sys.dm_xe_database_session_targets t
          INNER JOIN sys.dm_xe_database_sessions s ON s.address = t.event_session_address
          WHERE t.target_name = 'ring_buffer'
        ) x
        CROSS APPLY x.target_data.nodes('RingBufferTarget/event[@name="database_xml_deadlock_report"]') AS e(xed)
        ORDER BY deadlock_time_utc DESC
      `);
      azureEvents = r.recordset;
    } catch (err) {
      readError = describeError(err);
    }
    const events = azureEvents.map((row) => ({ deadlock_time_utc: row.deadlock_time_utc, ...summarizeDeadlockXml(row.deadlock_xml ?? ""), deadlock_xml: row.deadlock_xml ?? "" }));
    if (response_format === "json") {
      return JSON.stringify(
        { server: compatibilityNote(version), source: "database-scoped XE (ring_buffer)", eventCount: events.length, events, ...(readError ? { error: readError } : {}), ...(events.length === 0 ? { setupScript } : {}) },
        null,
        2
      );
    }
    const lines = [`_Server: ${compatibilityNote(version)} • Source: database-scoped Extended Events_`, ""];
    if (readError) lines.push(`⚠️ Could not read database-scoped XE sessions: ${readError} (needs VIEW DATABASE STATE).`, "");
    if (events.length === 0) {
      lines.push(
        "✅ **No deadlock events found in any database-scoped Extended Events ring buffer.**",
        "",
        "Azure SQL Database has no system_health session. To capture deadlocks, an administrator can create a database-scoped session once:",
        "```sql",
        setupScript,
        "```"
      );
      return lines.join("\n");
    }
    lines.push(`## 💀 ${events.length} deadlock event(s) (most recent first)`);
    events.forEach((e, i) => {
      lines.push("", `### ${i + 1}. Deadlock at ${e.deadlock_time_utc} (UTC)`);
      lines.push(`- **Victim process(es)**: ${e.victims.length > 0 ? e.victims.join(", ") : "unknown"}`);
      for (const p of e.processes) lines.push(`  - spid ${p.spid} (${p.loginName})${e.victims.includes(p.id) ? " ⚠️ VICTIM" : ""}: \`${p.inputBuffer.slice(0, 150)}\``);
    });
    return lines.join("\n");
  }

  const ringBufferQuery = `
    SELECT TOP (@maxEvents)
      xed.value('@timestamp', 'datetime2') AS deadlock_time_utc,
      CONVERT(nvarchar(max), xed.query('.')) AS deadlock_xml
    FROM (
      SELECT CAST(st.target_data AS xml) AS target_data
      FROM sys.dm_xe_session_targets st
      INNER JOIN sys.dm_xe_sessions s ON s.address = st.event_session_address
      WHERE s.name = 'system_health' AND st.target_name = 'ring_buffer'
    ) t
    CROSS APPLY t.target_data.nodes('RingBufferTarget/event[@name="xml_deadlock_report"]') AS x(xed)
    ORDER BY deadlock_time_utc DESC
  `;

  const fileQuery = `
    SELECT TOP (@maxEvents)
      CAST(f.event_data AS xml).value('(event/@timestamp)[1]', 'datetime2') AS deadlock_time_utc,
      CONVERT(nvarchar(max),
        CAST(f.event_data AS xml).query('(event/data[@name="xml_report"]/value/deadlock)[1]')) AS deadlock_xml
    FROM sys.fn_xe_file_target_read_file('system_health*.xel', NULL, NULL, NULL) f
    WHERE f.object_name = 'xml_deadlock_report'
    ORDER BY deadlock_time_utc DESC
  `;

  const result = await dbPool
    .request()
    .input("maxEvents", sql.Int, max)
    .query(source === "file" ? fileQuery : ringBufferQuery);

  const events = result.recordset.map((row) => {
    const xml: string = row.deadlock_xml ?? "";
    const summary = summarizeDeadlockXml(xml);
    return { deadlock_time_utc: row.deadlock_time_utc, ...summary, deadlock_xml: xml };
  });

  if (response_format === "json") {
    return JSON.stringify(
      { server: compatibilityNote(version), source, eventCount: events.length, events },
      null,
      2
    );
  }

  const lines: string[] = [`_Server: ${compatibilityNote(version)} • Source: ${source}_`, ""];

  if (events.length === 0) {
    lines.push(
      `✅ **No deadlock events found in the ${source === "file" ? "system_health event files" : "system_health ring buffer"}.**`
    );
    if (source !== "file") {
      lines.push("");
      lines.push(
        "_The ring buffer only keeps recent events. Try `source: \"file\"` to search further back._"
      );
    }
    return lines.join("\n");
  }

  lines.push(`## 💀 ${events.length} deadlock event(s) (most recent first)`);
  events.forEach((e, i) => {
    lines.push("");
    lines.push(`### ${i + 1}. Deadlock at ${e.deadlock_time_utc} (UTC)`);
    lines.push(`- **Victim process(es)**: ${e.victims.length > 0 ? e.victims.join(", ") : "unknown"}`);
    lines.push("- **Processes involved:**");
    for (const p of e.processes) {
      const isVictim = e.victims.includes(p.id) ? " ⚠️ VICTIM" : "";
      lines.push(`  - spid ${p.spid} (${p.loginName})${isVictim}: \`${p.inputBuffer.slice(0, 150) || "(no input buffer)"}\``);
    }
    lines.push("");
    lines.push("<details><summary>Deadlock graph XML</summary>");
    lines.push("");
    lines.push("```xml");
    lines.push(e.deadlock_xml.length > 8000 ? e.deadlock_xml.slice(0, 8000) + "\n<!-- truncated -->" : e.deadlock_xml);
    lines.push("```");
    lines.push("</details>");
  });

  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Per-call database switching
// ---------------------------------------------------------------------------
function databaseAllowed(name: string): boolean {
  const allowed = currentProfile().allowedDatabases;
  return !allowed || allowed.some((d) => d.toLowerCase() === name.toLowerCase());
}

function validateDatabaseName(name: unknown): string {
  if (typeof name !== "string" || name.trim() === "" || name.length > 128 || /[\u0000-\u001f]/.test(name)) {
    throw new Error("'database' must be a database name (1–128 characters).");
  }
  const db = name.trim().replace(/^\[|\]$/g, "");
  // Real database names are ordinary identifiers; refusing anything else keeps
  // garbage input from opening (and failing) a connection pool per variant.
  if (!/^[\p{L}\p{M}\p{N}_ $#@.\-]+$/u.test(db)) {
    throw new Error(`Invalid database name '${db}'.`);
  }
  if (!databaseAllowed(db)) {
    const allowed = currentProfile().allowedDatabases ?? [];
    throw new Error(`Database '${db}' is not allowed on connection '${currentProfile().name}'. Allowed: ${allowed.join(", ")}.`);
  }
  return db;
}

/** Run fn against another database of the current connection (allow-list enforced). */
async function withDatabase<T>(database: string, fn: () => Promise<T>): Promise<T> {
  const ctx = currentCtx();
  const db = validateDatabaseName(database);
  return callContext.run({ ...ctx, database: db }, fn);
}

// ---------------------------------------------------------------------------
// mssql_explain — estimated or actual execution plan
// ---------------------------------------------------------------------------
interface ExplainArgs {
  query: string;
  parameters?: Record<string, unknown>;
  mode?: "estimated" | "actual";
  includeXml?: boolean;
  response_format?: "json" | "markdown";
}

async function handleExplain(args: ExplainArgs): Promise<string> {
  const mode = args.mode ?? "estimated";
  if (mode !== "estimated" && mode !== "actual") throw new Error("mode must be 'estimated' or 'actual'.");
  const response_format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const params = parseParameters(args.parameters);
  // The same guard as mssql_query: an ACTUAL plan runs the statement, and even
  // an estimated plan must not become a way to probe objects the policy hides.
  const guard = await guardStatement(args.query, params);
  if (mode === "actual" && !guard.isRead) {
    const pending = await confirmWrite(args.query, params, args as { confirmationToken?: unknown });
    if (pending !== null) return pending;
  }
  const started = Date.now();
  const captured = await capturePlan(args.query, params, mode);
  auditLog({ event: "explain", tool: "mssql_explain", mode, query: truncateForLog(args.query), durationMs: Date.now() - started });
  if (captured.plans.length === 0) throw new Error("SQL Server returned no plan for this statement.");
  const summaries: PlanSummary[] = captured.plans.map((xml) => describePlan(xml));
  if (mode === "estimated") for (const sm of summaries) for (const st of sm.statements) st.text = stripDeclaredParams(st.text, params);

  if (response_format === "json") {
    return JSON.stringify(
      {
        mode,
        rolledBack: mode === "actual",
        plans: summaries,
        ...(args.includeXml ? { xml: captured.plans } : {}),
        ...(mode === "actual" ? { rowsAffected: captured.rowsAffected, resultSets: captured.resultSets.map((r) => ({ columns: r.columns, rowCount: r.rows.length, truncated: r.truncated })) } : {}),
      },
      null,
      2
    );
  }

  const lines: string[] = [`## ${mode === "actual" ? "Actual" : "Estimated"} execution plan`, ""];
  if (mode === "actual") lines.push("_The statement was executed inside a transaction that was then rolled back._", "");
  summaries.forEach((s, i) => {
    if (summaries.length > 1) lines.push(`### Plan ${i + 1}`);
    for (const st of s.statements) {
      lines.push(
        `**${st.type || "Statement"}** — estimated rows ${st.estimatedRows ?? "?"}, estimated cost ${st.subtreeCost ?? "?"}` +
          (st.degreeOfParallelism && st.degreeOfParallelism > 1 ? `, DOP ${st.degreeOfParallelism}` : "") +
          (st.memoryGrantKb ? `, memory grant ${Math.round(st.memoryGrantKb / 1024)} MB` : "")
      );
      lines.push("```sql", st.text.slice(0, 1500), "```");
    }
    if (s.operators.length > 0) {
      lines.push("", "| Node | Operator | Object | Est. rows | " + (s.hasActuals ? "Actual rows | " : "") + "Subtree cost |");
      lines.push("| --- | --- | --- | --- | " + (s.hasActuals ? "--- | " : "") + "--- |");
      for (const op of s.operators) {
        const misestimate =
          s.hasActuals && op.estimateRows !== null && op.actualRows !== null && op.estimateRows > 0 &&
          (op.actualRows / op.estimateRows > 10 || op.estimateRows / Math.max(op.actualRows, 1) > 10)
            ? " ⚠️"
            : "";
        lines.push(
          `| ${op.nodeId} | ${op.physicalOp}${op.logicalOp && op.logicalOp !== op.physicalOp ? ` (${op.logicalOp})` : ""} | ${markdownCell(op.object ?? "")} | ${op.estimateRows ?? ""} | ` +
            (s.hasActuals ? `${op.actualRows ?? ""}${misestimate} | ` : "") +
            `${op.subtreeCost ?? ""} |`
        );
      }
    }
    if (s.missingIndexes.length > 0) {
      lines.push("", "**Missing index suggestions (optimizer):**");
      for (const mi of s.missingIndexes) lines.push(`- impact ${mi.impact ?? "?"}%: \`${mi.createStatement}\``);
    }
    if (s.warnings.length > 0) lines.push("", `**Plan warnings:** ${s.warnings.join(", ")}`);
    lines.push("");
  });
  if (mode === "actual" && captured.rowsAffected.some((n) => n > 0)) {
    lines.push(`_Rows affected (rolled back): ${captured.rowsAffected.join(", ")}_`);
  }
  if (args.includeXml) {
    for (const xml of captured.plans) lines.push("<details><summary>Showplan XML</summary>", "", "```xml", xml.length > 60000 ? `${xml.slice(0, 60000)}\n<!-- truncated -->` : xml, "```", "</details>");
  }
  lines.push("_⚠️ marks operators whose actual row count differs from the estimate by more than 10× — usually stale statistics or a parameter-sensitive plan._");
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// mssql_execute_procedure
// ---------------------------------------------------------------------------
interface ExecuteProcedureArgs {
  procedure: string;
  parameters?: Record<string, unknown>;
  maxRows?: number;
  confirmationToken?: string;
  response_format?: "json" | "markdown";
}

async function handleExecuteProcedure(args: ExecuteProcedureArgs): Promise<string> {
  const response_format = parseFormat(args.response_format, "json", ["json", "markdown"]);
  const maxRows = coerceInt(args.maxRows, "maxRows", { min: 1, max: 1000, fallback: 100 });
  return withObjectName(args.procedure, async (parts) => {
    if (!parts) throw new Error("procedure is required.");
    const quoted = quoteTableName(args.procedure);
    const params = parseParameters(args.parameters);
    const profile = currentProfile();

    // Statement built from validated, bracket-quoted name and named parameters only.
    const assignments = params.map((p) => `@${p.name} = @${p.name}${p.output ? " OUTPUT" : ""}`).join(", ");
    const statement = `EXEC @__mcp_rc = ${quoted}${assignments ? ` ${assignments}` : ""}`;

    // Write mode: an allow-list, when configured, still applies; read-only mode
    // goes through the full read-only EXEC check (allow-list + definition scan).
    if (!profile.readOnly && profile.allowedProcedures.size > 0 && !profile.allowedProcedures.has(normalizeProcName(quoted))) {
      rejectStatement("procedure", `Stored procedure '${args.procedure}' is not on the allowed list for this connection.`, statement);
    }
    const guard = await guardStatement(`EXEC ${quoted}${assignments ? ` ${assignments}` : ""}`, params);
    if (!guard.isRead) {
      // The preview compiles the exact statement, including the return-value variable.
      const previewParams: BoundParam[] = [...params, { name: "__mcp_rc", value: null, type: "int", output: true }];
      const pending = await confirmWrite(statement, previewParams, args);
      if (pending !== null) return pending;
    }

    const started = Date.now();
    const req = (await getPool()).request();
    bindParameters(req, params);
    req.output("__mcp_rc", sql.Int);
    const result = await req.query(statement);
    const recordsets = (result.recordsets ?? []) as unknown as Array<Array<Record<string, unknown>>>;
    const outputs = { ...(result.output ?? {}) } as Record<string, unknown>;
    // 0 is "success"; any other value could carry data out of the procedure.
    const returnValue = guard.masker && outputs.__mcp_rc !== 0 ? maskValue(guard.masker, outputs.__mcp_rc ?? null, guard.masker.sensitive) : (outputs.__mcp_rc ?? null);
    delete outputs.__mcp_rc;
    auditLog({
      event: "query",
      tool: "mssql_execute_procedure",
      mode: profile.readOnly ? "read-only" : "write",
      query: truncateForLog(statement),
      resultSets: recordsets.length,
      durationMs: Date.now() - started,
    });

    const { masker } = guard;
    if (masker) for (const [k, v] of Object.entries(outputs)) outputs[k] = maskValue(masker, v, hiddenAs(masker, k, -1));
    const sets = recordsets.map((rs, i) => {
      const bigint = bigintColumns((rs as { columns?: unknown }).columns);
      return { rowCount: rs.length, truncated: rs.length > maxRows, rows: rs.slice(0, maxRows).map((r) => (masker ? maskRow(masker, r, i, bigint) : r)) };
    });
    if (response_format === "json") {
      return JSON.stringify({ procedure: args.procedure, returnValue, outputParameters: outputs, rowsAffected: result.rowsAffected, resultSets: sets }, null, 2);
    }
    const lines = [`## EXEC ${quoted}`, "", `- Return value: **${returnValue ?? "null"}**`];
    if (Object.keys(outputs).length > 0) lines.push(`- Output parameters: ${Object.entries(outputs).map(([k, v]) => `@${k} = ${markdownCell(v)}`).join(", ")}`);
    sets.forEach((s, i) => {
      lines.push("", `**Result set ${i + 1}** (${s.rowCount} row${s.rowCount === 1 ? "" : "s"}${s.truncated ? `, first ${maxRows} shown` : ""})`, toMarkdownTable(s.rows));
    });
    return lines.join("\n");
  });
}

// ---------------------------------------------------------------------------
// mssql_export_query — stream a result set to a file under the export dir
// ---------------------------------------------------------------------------
interface ExportArgs {
  query: string;
  parameters?: Record<string, unknown>;
  fileName: string;
  format?: "csv" | "json" | "jsonl";
  overwrite?: boolean;
}

function exportDir(): string | null {
  const dir = settings().export?.dir;
  return dir ? path.resolve(dir) : null;
}

async function handleExportQuery(args: ExportArgs): Promise<string> {
  const dir = exportDir();
  if (!dir) throw new Error("Export is disabled. Set MSSQL_EXPORT_DIR (or export.dir / --export-dir) to a directory to enable it.");
  const format = args.format ?? "csv";
  if (!["csv", "json", "jsonl"].includes(format)) throw new Error("format must be csv, json or jsonl.");
  if (typeof args.fileName !== "string" || !/^[\p{L}\p{N}][\p{L}\p{N}._-]{0,150}$/u.test(args.fileName) || args.fileName.includes("..")) {
    throw new Error("fileName must be a plain file name (letters, digits, '.', '_', '-'; no directories).");
  }
  // Windows device names open the device, not a file, whatever the extension.
  if (/^(?:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³]|CONIN\$|CONOUT\$)(?:\.|$)/i.test(args.fileName)) {
    throw new Error("fileName must not be a reserved device name (CON, NUL, COM1, ...).");
  }
  const fileName = args.fileName.toLowerCase().endsWith(`.${format}`) ? args.fileName : `${args.fileName}.${format}`;
  const target = path.join(dir, fileName);
  if (path.dirname(target) !== dir) throw new Error("fileName must not contain directories.");
  const maxRows = settings().export?.maxRows ?? 1_000_000;
  const params = parseParameters(args.parameters);
  const guard = await guardStatement(args.query, params);
  // An export is a read. Writes are refused outright rather than routed
  // through write confirmation: `UPDATE ... OUTPUT inserted.*` used to run
  // here immediately even with confirmation set to "token".
  if (!guard.isRead) {
    rejectStatement("export", "mssql_export_query only runs read-only statements. Use mssql_query for writes (with confirmation if configured).", args.query);
  }
  fs.mkdirSync(dir, { recursive: true });
  if (args.overwrite) {
    // Overwriting follows symlinks with flag "w"; only replace a regular file.
    let st: fs.Stats | null = null;
    try {
      st = fs.lstatSync(target);
    } catch {
      st = null;
    }
    if (st && !st.isFile()) throw new Error(`'${fileName}' in the export directory is not a regular file (symlink, directory or device); refusing to overwrite it.`);
  }

  const c = fs.constants;
  const overwriteFlags = c.O_WRONLY | c.O_CREAT | c.O_TRUNC | (c.O_NOFOLLOW ?? 0);
  const out = fs.createWriteStream(target, { flags: (args.overwrite ? overwriteFlags : "wx") as string, encoding: "utf8", mode: 0o640 });
  await new Promise<void>((resolve, reject) => {
    out.once("open", () => resolve());
    out.once("error", (err: NodeJS.ErrnoException) =>
      reject(err.code === "EEXIST" ? new Error(`File '${fileName}' already exists in the export directory (pass overwrite: true).`) : err)
    );
  });

  const started = Date.now();
  const request = (await getPool()).request();
  request.stream = true;
  bindParameters(request, params);
  let columns: string[] = [];
  let recordset = -1;
  let bigint = new Set<string>();
  let rows = 0;
  let truncated = false;
  let first = true;
  let streamError: Error | null = null;
  let pendingWrite: Promise<void> = Promise.resolve();
  const write = (chunk: string) => {
    if (!out.write(chunk)) {
      request.pause();
      pendingWrite = new Promise<void>((r) =>
        out.once("drain", () => {
          request.resume();
          r();
        })
      );
    }
  };
  request.on("recordset", (cols: Record<string, unknown>) => {
    recordset += 1;
    if (recordset === 0) {
      columns = Object.keys(cols ?? {});
      bigint = bigintColumns(cols);
      if (format === "csv") write(columns.map(csvCell).join(",") + "\r\n");
      if (format === "json") write("[\n");
    }
  });
  request.on("row", (raw: Record<string, unknown>) => {
    if (recordset !== 0 || truncated) return;
    const row = guard.masker ? maskRow(guard.masker, raw, 0, bigint) : raw;
    if (rows >= maxRows) {
      truncated = true;
      request.cancel();
      return;
    }
    rows += 1;
    if (format === "csv") write(columns.map((c) => csvCell(row[c])).join(",") + "\r\n");
    else if (format === "jsonl") write(JSON.stringify(row) + "\n");
    else {
      write((first ? "" : ",\n") + JSON.stringify(row));
      first = false;
    }
  });
  request.on("error", (err: Error) => {
    if (!streamError) streamError = err;
  });
  try {
    await request.query(args.query);
    await pendingWrite;
    if (streamError && !truncated) throw streamError;
    if (format === "json") write("\n]\n");
  } catch (err) {
    out.destroy();
    fs.rmSync(target, { force: true });
    throw err;
  }
  await new Promise<void>((r) => out.end(() => r()));
  const bytes = fs.statSync(target).size;
  auditLog({ event: "export", tool: "mssql_export_query", query: truncateForLog(args.query), file: target, rows, bytes, truncated, durationMs: Date.now() - started });
  return JSON.stringify({ file: target, format, rows, bytes, truncated, ...(truncated ? { note: `Stopped at the export row limit (${maxRows}).` } : {}) }, null, 2);
}

// ---------------------------------------------------------------------------
// Background jobs — long queries that outlive a single tool call
// ---------------------------------------------------------------------------
interface Job {
  id: string;
  owner: string;
  status: "running" | "succeeded" | "failed" | "cancelled";
  connection: string;
  database: string | null;
  query: string;
  startedAt: number;
  finishedAt: number | null;
  columns: string[];
  rows: Record<string, unknown>[];
  rowCount: number;
  truncated: boolean;
  rowsAffected: number;
  error: string | null;
  cancel: (() => void) | null;
}

const JOBS = new Map<string, Job>();

function jobOwner(): string {
  const id = currentCtx().identity;
  return `${id.transport}:${callerKeyOf(id)}`;
}

function sweepJobs(): void {
  const ttl = (settings().jobs?.ttlSeconds ?? 3600) * 1000;
  const now = Date.now();
  for (const [id, job] of JOBS) if (job.finishedAt && now - job.finishedAt > ttl) JOBS.delete(id);
}

function getOwnJob(id: unknown): Job {
  if (typeof id !== "string") throw new Error("jobId is required.");
  const job = JOBS.get(id);
  if (!job || job.owner !== jobOwner()) throw new Error(`No job '${id}' (jobs expire ${settings().jobs?.ttlSeconds ?? 3600}s after finishing).`);
  return job;
}

async function handleJobStart(args: { query: string; parameters?: Record<string, unknown> }): Promise<string> {
  sweepJobs();
  const maxConcurrent = settings().jobs?.maxConcurrent ?? 4;
  const running = [...JOBS.values()].filter((j) => j.status === "running" && j.owner === jobOwner()).length;
  if (running >= maxConcurrent) throw new Error(`Too many running jobs (${running}/${maxConcurrent}); wait for one to finish or cancel one.`);
  const params = parseParameters(args.parameters);
  const guard = await guardStatement(args.query, params);
  if (!guard.isRead) throw new Error("Background jobs only run read-only statements. Use mssql_query for writes (with confirmation if configured).");

  const ctx = currentCtx();
  const maxRows = settings().jobs?.maxRows ?? 10000;
  const job: Job = {
    id: crypto.randomUUID(),
    owner: jobOwner(),
    status: "running",
    connection: ctx.profile.name,
    database: ctx.database,
    query: args.query,
    startedAt: Date.now(),
    finishedAt: null,
    columns: [],
    rows: [],
    rowCount: 0,
    truncated: false,
    rowsAffected: 0,
    error: null,
    cancel: null,
  };
  JOBS.set(job.id, job);

  // Detached from the tool call's cancellation signal: the job keeps running
  // after this call returns, and is cancelled only through mssql_job_cancel.
  const jobCtx: CallContext = { ...ctx, signal: undefined, toolName: "mssql_job" };
  void callContext.run(jobCtx, async () => {
    try {
      const request = (await getPool()).request();
      request.stream = true;
      bindParameters(request, params);
      job.cancel = () => request.cancel();
      let set = -1;
      let bigint = new Set<string>();
      let streamError: Error | null = null;
      request.on("recordset", (cols: Record<string, unknown>) => {
        set += 1;
        if (set === 0) {
          job.columns = Object.keys(cols ?? {});
          bigint = bigintColumns(cols);
        }
      });
      request.on("row", (row: Record<string, unknown>) => {
        if (set !== 0) return;
        job.rowCount += 1;
        if (job.rows.length < maxRows) job.rows.push(guard.masker ? maskRow(guard.masker, row, 0, bigint) : row);
        else job.truncated = true;
      });
      request.on("rowsaffected", (n: number) => (job.rowsAffected += n));
      request.on("error", (err: Error) => {
        if (!streamError) streamError = err;
      });
      await request.query(args.query);
      if (job.status === "running") {
        if (streamError) throw streamError;
        job.status = "succeeded";
      }
    } catch (err) {
      if (job.status === "running") {
        job.status = "failed";
        job.error = describeError(err);
      }
    } finally {
      job.finishedAt = Date.now();
      job.cancel = null;
      auditLog({ event: "job", jobId: job.id, status: job.status, rows: job.rowCount, query: truncateForLog(job.query), durationMs: job.finishedAt - job.startedAt });
    }
  });
  return JSON.stringify({ jobId: job.id, status: job.status, note: "Poll with mssql_job_status; cancel with mssql_job_cancel." }, null, 2);
}

function jobSummary(job: Job) {
  return {
    jobId: job.id,
    status: job.status,
    connection: job.connection,
    database: job.database,
    query: truncateForLog(job.query, 200),
    startedAt: new Date(job.startedAt).toISOString(),
    finishedAt: job.finishedAt ? new Date(job.finishedAt).toISOString() : null,
    elapsedMs: (job.finishedAt ?? Date.now()) - job.startedAt,
    rowCount: job.rowCount,
    truncated: job.truncated,
    rowsAffected: job.rowsAffected,
    error: job.error,
  };
}

async function handleJobStatus(args: { jobId: string; offset?: number; maxRows?: number; response_format?: string }): Promise<string> {
  const job = getOwnJob(args.jobId);
  const offset = coerceInt(args.offset, "offset", { min: 0, max: 10_000_000, fallback: 0 });
  const limit = coerceInt(args.maxRows, "maxRows", { min: 1, max: 1000, fallback: 100 });
  const format = parseFormat(args.response_format, "json");
  const page = job.status === "running" ? [] : job.rows.slice(offset, offset + limit);
  if (format === "csv") return toCsv(page, job.columns);
  if (format === "markdown") {
    const s = jobSummary(job);
    return [
      `**Job ${s.jobId}: ${s.status}** — ${s.rowCount} rows, ${s.elapsedMs} ms${s.error ? ` — error: ${s.error}` : ""}`,
      "",
      job.status === "running" ? "_Still running; rows are returned once it finishes._" : toMarkdownTable(page),
    ].join("\n");
  }
  return JSON.stringify(
    {
      ...jobSummary(job),
      columns: job.columns,
      offset,
      returnedRows: page.length,
      hasMore: offset + page.length < job.rows.length,
      rows: page,
    },
    null,
    2
  );
}

async function handleJobCancel(args: { jobId: string }): Promise<string> {
  const job = getOwnJob(args.jobId);
  if (job.status !== "running") return JSON.stringify({ jobId: job.id, status: job.status, note: "Job already finished." }, null, 2);
  job.status = "cancelled";
  job.cancel?.();
  auditLog({ event: "job-cancel", jobId: job.id });
  return JSON.stringify({ jobId: job.id, status: "cancelled" }, null, 2);
}

async function handleJobList(): Promise<string> {
  sweepJobs();
  const own = [...JOBS.values()].filter((j) => j.owner === jobOwner()).map(jobSummary);
  return JSON.stringify({ jobs: own }, null, 2);
}

// ---------------------------------------------------------------------------
// mssql_search_objects — find objects and columns by name
// ---------------------------------------------------------------------------
const OBJECT_TYPE_CODES: Record<string, string[]> = {
  table: ["U"],
  view: ["V"],
  procedure: ["P", "PC"],
  function: ["FN", "IF", "TF", "FS", "FT"],
  trigger: ["TR"],
  synonym: ["SN"],
  sequence: ["SO"],
};

async function handleSearchObjects(args: { pattern: string; types?: string[]; schemaName?: string; includeColumns?: boolean; limit?: number; response_format?: string }): Promise<string> {
  if (typeof args.pattern !== "string" || !args.pattern.trim()) throw new Error("pattern must not be empty.");
  const format = parseFormat(args.response_format, "markdown");
  const limit = coerceInt(args.limit, "limit", { min: 1, max: 1000, fallback: 100 });
  const types = args.types && args.types.length > 0 ? args.types : Object.keys(OBJECT_TYPE_CODES);
  for (const t of types) if (!OBJECT_TYPE_CODES[t]) throw new Error(`Unknown object type '${t}'. Use: ${Object.keys(OBJECT_TYPE_CODES).join(", ")}.`);
  const codes = types.flatMap((t) => OBJECT_TYPE_CODES[t]);
  // '*' and '?' are user-friendly wildcards; everything else is literal.
  const like = args.pattern.replace(/[\\%_\[\]]/g, (c) => `\\${c}`).replace(/\*/g, "%").replace(/\?/g, "_");
  const pattern = /[%_]/.test(like.replace(/\\[%_]/g, "")) ? like : `%${like}%`;

  const request = (await getPool()).request().input("pattern", sql.NVarChar, pattern).input("limit", sql.Int, limit);
  if (args.schemaName) request.input("schemaName", sql.NVarChar, args.schemaName);
  const codeList = codes.map((c) => `'${c}'`).join(",");
  const schemaFilter = args.schemaName ? "AND s.name = @schemaName" : "";
  const result = await request.query(`
    SELECT TOP (@limit) * FROM (
      SELECT s.name AS schema_name, o.name AS object_name, NULL AS column_name, o.type_desc,
             CONVERT(varchar(19), o.modify_date, 120) AS modify_date
      FROM sys.objects o INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
      WHERE o.type IN (${codeList}) AND o.is_ms_shipped = 0 AND o.name LIKE @pattern ESCAPE '\\' ${schemaFilter}
      ${args.includeColumns === false ? "" : `
      UNION ALL
      SELECT s.name, o.name, c.name, 'COLUMN (' + o.type_desc + ')', CONVERT(varchar(19), o.modify_date, 120)
      FROM sys.columns c
      INNER JOIN sys.objects o ON o.object_id = c.object_id
      INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
      WHERE o.type IN ('U', 'V') AND o.is_ms_shipped = 0 AND c.name LIKE @pattern ESCAPE '\\' ${schemaFilter}`}
    ) x
    ORDER BY CASE WHEN column_name IS NULL THEN 0 ELSE 1 END, schema_name, object_name, column_name
  `);
  const rows = result.recordset.filter(
    (r: Record<string, any>) =>
      tableVisibleUnderPolicy(r.schema_name, r.object_name) && (!r.column_name || columnVisibleUnderPolicy(r.schema_name, r.object_name, r.column_name))
  );
  if (format === "json") return JSON.stringify({ pattern: args.pattern, matches: rows }, null, 2);
  if (format === "csv") return toCsv(rows);
  if (rows.length === 0) return `_No objects or columns match '${args.pattern}'._`;
  return [`**${rows.length} match(es) for '${args.pattern}':**`, "", toMarkdownTable(rows)].join("\n");
}

// ---------------------------------------------------------------------------
// mssql_get_constraints — check, default, unique, primary and foreign keys
// ---------------------------------------------------------------------------
async function handleGetConstraints(args: { tableName?: string; types?: string[]; response_format?: string }): Promise<string> {
  const format = parseFormat(args.response_format, "markdown");
  const allTypes = ["primary_key", "unique", "foreign_key", "check", "default"];
  const types = args.types && args.types.length > 0 ? args.types : allTypes;
  for (const t of types) if (!allTypes.includes(t)) throw new Error(`Unknown constraint type '${t}'. Use: ${allTypes.join(", ")}.`);
  return withObjectName(args.tableName, async (parts) => {
    const request = (await getPool()).request();
    let tableFilter = "";
    if (parts) {
      request.input("tableName", sql.NVarChar, parts.name);
      tableFilter = " AND t.name = @tableName";
      if (parts.schema) {
        request.input("schemaName", sql.NVarChar, parts.schema);
        tableFilter += " AND s.name = @schemaName";
      }
    }
    const pieces: string[] = [];
    if (types.includes("primary_key") || types.includes("unique")) {
      const kinds = [types.includes("primary_key") ? "'PK'" : null, types.includes("unique") ? "'UQ'" : null].filter(Boolean).join(",");
      pieces.push(`
        SELECT s.name COLLATE DATABASE_DEFAULT AS schema_name, t.name COLLATE DATABASE_DEFAULT AS table_name, kc.name COLLATE DATABASE_DEFAULT AS constraint_name,
          CASE kc.type WHEN 'PK' THEN 'PRIMARY KEY' ELSE 'UNIQUE' END COLLATE DATABASE_DEFAULT AS constraint_type,
          STUFF((SELECT ', ' + c.name FROM sys.index_columns ic INNER JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
                 WHERE ic.object_id = kc.parent_object_id AND ic.index_id = kc.unique_index_id ORDER BY ic.key_ordinal FOR XML PATH(''), TYPE).value('.', 'nvarchar(max)'), 1, 2, '') COLLATE DATABASE_DEFAULT AS columns,
          CAST(NULL AS nvarchar(max)) COLLATE DATABASE_DEFAULT AS definition, CAST(NULL AS nvarchar(300)) COLLATE DATABASE_DEFAULT AS references_table,
          CAST(0 AS bit) AS is_disabled, CAST(0 AS bit) AS is_not_trusted
        FROM sys.key_constraints kc
        INNER JOIN sys.tables t ON t.object_id = kc.parent_object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE kc.type IN (${kinds})${tableFilter}`);
    }
    if (types.includes("foreign_key")) {
      pieces.push(`
        SELECT s.name COLLATE DATABASE_DEFAULT, t.name COLLATE DATABASE_DEFAULT, fk.name COLLATE DATABASE_DEFAULT, 'FOREIGN KEY' COLLATE DATABASE_DEFAULT,
          STUFF((SELECT ', ' + c.name FROM sys.foreign_key_columns fkc INNER JOIN sys.columns c ON c.object_id = fkc.parent_object_id AND c.column_id = fkc.parent_column_id
                 WHERE fkc.constraint_object_id = fk.object_id ORDER BY fkc.constraint_column_id FOR XML PATH(''), TYPE).value('.', 'nvarchar(max)'), 1, 2, '') COLLATE DATABASE_DEFAULT,
          ('ON DELETE ' + fk.delete_referential_action_desc + ' ON UPDATE ' + fk.update_referential_action_desc) COLLATE DATABASE_DEFAULT,
          (OBJECT_SCHEMA_NAME(fk.referenced_object_id) + '.' + OBJECT_NAME(fk.referenced_object_id)) COLLATE DATABASE_DEFAULT,
          fk.is_disabled, fk.is_not_trusted
        FROM sys.foreign_keys fk
        INNER JOIN sys.tables t ON t.object_id = fk.parent_object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE 1 = 1${tableFilter}`);
    }
    if (types.includes("check")) {
      pieces.push(`
        SELECT s.name COLLATE DATABASE_DEFAULT, t.name COLLATE DATABASE_DEFAULT, cc.name COLLATE DATABASE_DEFAULT, 'CHECK' COLLATE DATABASE_DEFAULT, COL_NAME(cc.parent_object_id, NULLIF(cc.parent_column_id, 0)) COLLATE DATABASE_DEFAULT,
          cc.definition COLLATE DATABASE_DEFAULT, NULL, cc.is_disabled, cc.is_not_trusted
        FROM sys.check_constraints cc
        INNER JOIN sys.tables t ON t.object_id = cc.parent_object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE 1 = 1${tableFilter}`);
    }
    if (types.includes("default")) {
      pieces.push(`
        SELECT s.name COLLATE DATABASE_DEFAULT, t.name COLLATE DATABASE_DEFAULT, dc.name COLLATE DATABASE_DEFAULT, 'DEFAULT' COLLATE DATABASE_DEFAULT, COL_NAME(dc.parent_object_id, dc.parent_column_id) COLLATE DATABASE_DEFAULT,
          dc.definition COLLATE DATABASE_DEFAULT, NULL, CAST(0 AS bit), CAST(0 AS bit)
        FROM sys.default_constraints dc
        INNER JOIN sys.tables t ON t.object_id = dc.parent_object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE 1 = 1${tableFilter}`);
    }
    const result = await request.query(`${pieces.join("\nUNION ALL\n")}\nORDER BY schema_name, table_name, constraint_type, constraint_name`);
    const rows = result.recordset.filter((r: Record<string, any>) => tableVisibleUnderPolicy(r.schema_name, r.table_name));
    if (format === "json") return JSON.stringify(rows, null, 2);
    if (format === "csv") return toCsv(rows);
    if (rows.length === 0) return "_No constraints found._";
    const out = toMarkdownTable(rows);
    const untrusted = rows.filter((r: Record<string, any>) => r.is_not_trusted || r.is_disabled).length;
    return untrusted > 0
      ? `${out}\n\n_${untrusted} constraint(s) are disabled or NOT TRUSTED — the optimizer cannot rely on them; re-enable WITH CHECK to fix._`
      : out;
  });
}

// ---------------------------------------------------------------------------
// mssql_get_dependencies — what uses an object, and what it uses
// ---------------------------------------------------------------------------
async function handleGetDependencies(args: { objectName: string; direction?: string; response_format?: string }): Promise<string> {
  if (typeof args.objectName !== "string" || !args.objectName.trim()) throw new Error("objectName must not be empty.");
  const format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const direction = args.direction ?? "both";
  if (!["both", "used_by", "uses"].includes(direction)) throw new Error("direction must be both, used_by or uses.");
  return withObjectName(args.objectName, async (parts) => {
    const pool = await getPool();
    const codes = Object.values(OBJECT_TYPE_CODES).flat().map((c) => `'${c}'`).join(",");
    const found = (
      await pool.request().input("name", sql.NVarChar, parts!.name).input("schema", sql.NVarChar, parts!.schema ?? null).query(`
        SELECT o.object_id, s.name AS schema_name, o.name AS object_name, o.type_desc
        FROM sys.objects o INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
        WHERE o.name = @name AND (@schema IS NULL OR s.name = @schema) AND o.type IN (${codes})`)
    ).recordset.filter((o: Record<string, any>) => tableVisibleUnderPolicy(o.schema_name, o.object_name));
    if (found.length === 0) throw new Error(`Object '${args.objectName}' was not found (or is not visible to this connection).`);
    if (found.length > 1) {
      throw new Error(`'${args.objectName}' exists in several schemas; use one of: ${found.map((o: Record<string, any>) => `${o.schema_name}.${o.object_name}`).join(", ")}.`);
    }
    const target = found[0];
    const run = async (text: string): Promise<Array<Record<string, any>>> =>
      (
        await pool
          .request()
          .input("id", sql.Int, target.object_id)
          .input("name", sql.NVarChar, target.object_name)
          .input("schema", sql.NVarChar, target.schema_name)
          .query(text)
      ).recordset;

    // Kept as separate queries: a UNION would need COLLATE on every column.
    const usedBy =
      direction === "uses"
        ? []
        : (
            await Promise.all([
              // referenced_id is NULL for names resolved at run time (no schema given), so those are matched by name.
              run(`
                SELECT DISTINCT 'code' AS via, s.name AS schema_name, o.name AS object_name, o.type_desc, OBJECT_NAME(NULLIF(o.parent_object_id, 0)) AS on_table
                FROM sys.sql_expression_dependencies d
                INNER JOIN sys.objects o ON o.object_id = d.referencing_id
                INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
                WHERE d.referencing_id <> @id AND (d.referenced_id = @id OR (
                  d.referenced_id IS NULL AND d.referenced_server_name IS NULL AND d.referenced_entity_name = @name
                  AND ISNULL(d.referenced_schema_name, @schema) = @schema AND ISNULL(d.referenced_database_name, DB_NAME()) = DB_NAME()))`),
              run(`
                SELECT 'foreign key ' + fk.name AS via, s.name AS schema_name, t.name AS object_name, t.type_desc, NULL AS on_table
                FROM sys.foreign_keys fk INNER JOIN sys.tables t ON t.object_id = fk.parent_object_id INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
                WHERE fk.referenced_object_id = @id`),
              run(`
                SELECT 'trigger on it' AS via, s.name AS schema_name, o.name AS object_name, o.type_desc, OBJECT_NAME(o.parent_object_id) AS on_table
                FROM sys.objects o INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
                WHERE o.type IN ('TR', 'TA') AND o.parent_object_id = @id`),
              run(`
                SELECT 'synonym for it' AS via, s.name AS schema_name, y.name AS object_name, y.type_desc, NULL AS on_table
                FROM sys.synonyms y INNER JOIN sys.schemas s ON s.schema_id = y.schema_id
                WHERE OBJECT_ID(y.base_object_name) = @id`),
            ])
          )
            .flat()
            .filter((r) => tableVisibleUnderPolicy(r.schema_name, r.object_name) && (!r.on_table || tableVisibleUnderPolicy(r.schema_name, r.on_table)));
    const uses =
      direction === "used_by"
        ? []
        : (
            await Promise.all([
              run(`
                SELECT DISTINCT 'code' AS via, d.referenced_server_name AS server_name, d.referenced_database_name AS database_name,
                  COALESCE(d.referenced_schema_name, OBJECT_SCHEMA_NAME(d.referenced_id)) AS schema_name, d.referenced_entity_name AS object_name, o.type_desc
                FROM sys.sql_expression_dependencies d LEFT JOIN sys.objects o ON o.object_id = d.referenced_id
                WHERE d.referencing_id = @id AND ISNULL(d.referenced_id, 0) <> @id`),
              run(`
                SELECT 'foreign key ' + fk.name AS via, NULL AS server_name, NULL AS database_name, s.name AS schema_name, t.name AS object_name, t.type_desc
                FROM sys.foreign_keys fk INNER JOIN sys.tables t ON t.object_id = fk.referenced_object_id INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
                WHERE fk.parent_object_id = @id`),
            ])
          )
            .flat()
            .filter((r) => tableVisibleUnderPolicy(r.schema_name, r.object_name) && (!r.database_name || databaseAllowed(r.database_name)));

    const note = "Direct references inside this database only. Dynamic SQL, application code and other databases that use this object are not tracked by SQL Server.";
    const label = `${target.schema_name}.${target.object_name}`;
    if (format === "json") {
      return JSON.stringify({ object: label, type: target.type_desc, ...(direction !== "uses" ? { usedBy } : {}), ...(direction !== "used_by" ? { uses } : {}), note }, null, 2);
    }
    return [
      `**${label}** (${target.type_desc})`,
      ...(direction !== "uses" ? ["", `### Used by (${usedBy.length})`, toMarkdownTable(usedBy, "_Nothing found._")] : []),
      ...(direction !== "used_by" ? ["", `### Uses (${uses.length})`, toMarkdownTable(uses, "_Nothing found._")] : []),
      "",
      `_${note}_`,
    ].join("\n");
  });
}

// ---------------------------------------------------------------------------
// mssql_health_check — configuration, databases, backups, CHECKDB, Agent, disk
//
// Fixed queries over catalog views, DMVs and msdb history. A section the login
// may not read is reported as unavailable instead of failing the whole check.
// ---------------------------------------------------------------------------
type HealthFinding = { severity: "critical" | "warning" | "info"; section: string; finding: string };
type HealthResult = { findings: Array<Omit<HealthFinding, "section">>; rows: Array<Record<string, unknown>> };

const FULL_BACKUP_MAX_HOURS = 7 * 24;
const LOG_BACKUP_MAX_HOURS = 24;
const CHECKDB_MAX_DAYS = 14;
const SLOW_IO_MS = 20;
const SLOW_IO_MIN_OPERATIONS = 1000;

const nameList = (names: string[]): string => (names.length > 10 ? `${names.slice(0, 10).join(", ")} and ${names.length - 10} more` : names.join(", "));

// One finding per rule, naming every database it applies to.
function applyRules(
  rows: Array<Record<string, any>>,
  rules: Array<[HealthFinding["severity"], string, (r: Record<string, any>) => boolean]>
): HealthResult["findings"] {
  return rules.flatMap(([severity, text, test]) => {
    const hit = rows.filter(test).map((r) => String(r.name));
    return hit.length > 0 ? [{ severity, finding: `${text}: ${nameList(hit)}` }] : [];
  });
}

async function healthRows(text: string): Promise<Array<Record<string, any>>> {
  return (await (await getPool()).request().query(text)).recordset;
}

const HEALTH_SECTIONS: Record<string, (v: ServerVersionInfo) => Promise<HealthResult>> = {
  configuration: async () => {
    const rows = await healthRows(`
      SELECT name, CAST(value_in_use AS bigint) AS value, (SELECT cpu_count FROM sys.dm_os_sys_info) AS cpu_count
      FROM sys.configurations
      WHERE name IN ('max server memory (MB)', 'max degree of parallelism', 'cost threshold for parallelism', 'xp_cmdshell',
                     'Ole Automation Procedures', 'priority boost', 'lightweight pooling', 'cross db ownership chaining')`);
    const cpus = Number(rows[0]?.cpu_count ?? 0);
    // bigint columns arrive as strings.
    const is = (name: string, value: number) => (r: Record<string, any>) => r.name === name && Number(r.value) === value;
    const maxdop = is("max degree of parallelism", 0);
    return {
      findings: applyRules(rows, [
        ["warning", "No memory limit is set, so SQL Server can starve the operating system", is("max server memory (MB)", 2147483647)],
        ["warning", `Parallelism is unlimited on a server with ${cpus} CPUs`, (r) => cpus > 8 && maxdop(r)],
        ["info", "Still at the default of 5, which is low for most workloads", is("cost threshold for parallelism", 5)],
        ["warning", "Risky server option is enabled", (r) => Number(r.value) === 1 && /xp_cmdshell|Ole Automation|priority boost|lightweight pooling|cross db/.test(r.name)],
      ]),
      rows: rows.map((r) => ({ name: r.name, value: r.value })),
    };
  },
  databases: async (v) => {
    const rows = (
      await healthRows(`
        SELECT name, state_desc, recovery_model_desc, compatibility_level, page_verify_option_desc, is_auto_close_on, is_auto_shrink_on, is_trustworthy_on, is_query_store_on
        FROM sys.databases WHERE database_id > 4 OR DB_ID('msdb') IS NULL ORDER BY name`)
    ).filter((r) => databaseAllowed(r.name));
    return {
      findings: applyRules(rows, [
        ["critical", "Database is damaged or cannot recover", (r) => /SUSPECT|EMERGENCY|RECOVERY_PENDING/.test(r.state_desc)],
        ["warning", "Database is not online", (r) => /OFFLINE|RESTORING|RECOVERING/.test(r.state_desc)],
        ["warning", "PAGE_VERIFY is not CHECKSUM, so disk corruption can go unnoticed", (r) => r.page_verify_option_desc !== "CHECKSUM"],
        ["warning", "AUTO_SHRINK is on (causes fragmentation and load)", (r) => r.is_auto_shrink_on],
        ["warning", "AUTO_CLOSE is on (slow reconnects, cold cache)", (r) => r.is_auto_close_on],
        ["warning", "TRUSTWORTHY is on (privilege-escalation risk)", (r) => r.is_trustworthy_on],
        ["info", "Compatibility level is older than the server", (r) => !v.editionClass.startsWith("Azure") && r.compatibility_level < v.major * 10],
        ["info", "Query Store is off", (r) => !r.is_query_store_on],
      ]),
      rows,
    };
  },
  backups: async () => {
    const rows = (
      await healthRows(`
        SELECT d.name, d.database_id, d.recovery_model_desc,
          CONVERT(varchar(19), b.last_full, 120) AS last_full, CONVERT(varchar(19), b.last_diff, 120) AS last_diff, CONVERT(varchar(19), b.last_log, 120) AS last_log,
          DATEDIFF(HOUR, b.last_full, GETDATE()) AS full_age_hours, DATEDIFF(HOUR, b.last_log, GETDATE()) AS log_age_hours
        FROM sys.databases d
        LEFT JOIN (
          SELECT database_name, MAX(CASE WHEN type = 'D' THEN backup_finish_date END) AS last_full,
            MAX(CASE WHEN type = 'I' THEN backup_finish_date END) AS last_diff, MAX(CASE WHEN type = 'L' THEN backup_finish_date END) AS last_log
          FROM msdb.dbo.backupset GROUP BY database_name
        ) b ON b.database_name COLLATE DATABASE_DEFAULT = d.name COLLATE DATABASE_DEFAULT
        WHERE d.name NOT IN ('tempdb', 'model') AND d.state = 0 AND d.source_database_id IS NULL
        ORDER BY d.name`)
    ).filter((r) => databaseAllowed(r.name));
    const needsLog = (r: Record<string, any>) => r.database_id > 4 && r.recovery_model_desc !== "SIMPLE";
    return {
      findings: applyRules(rows, [
        ["critical", "No full backup on record", (r) => r.last_full === null],
        ["warning", `Last full backup is older than ${FULL_BACKUP_MAX_HOURS / 24} days`, (r) => r.full_age_hours > FULL_BACKUP_MAX_HOURS],
        ["warning", `FULL/BULK_LOGGED recovery without a log backup in the last ${LOG_BACKUP_MAX_HOURS} hours (the log keeps growing)`, (r) => needsLog(r) && (r.last_log === null || r.log_age_hours > LOG_BACKUP_MAX_HOURS)],
      ]),
      rows: rows.map(({ database_id, ...r }) => r),
    };
  },
  integrity: async () => {
    const [checkdb, suspect] = await Promise.all([
      healthRows(`
        SELECT name, CONVERT(varchar(19), t, 120) AS last_good_checkdb, DATEDIFF(DAY, t, GETDATE()) AS age_days
        FROM (SELECT name, CAST(DATABASEPROPERTYEX(name, 'LastGoodCheckDbTime') AS datetime) AS t FROM sys.databases WHERE name <> 'tempdb' AND state = 0) x
        ORDER BY name`),
      healthRows(`SELECT DB_NAME(database_id) AS name, COUNT(*) AS pages FROM msdb.dbo.suspect_pages WHERE event_type IN (1, 2, 3) GROUP BY database_id`),
    ]);
    // 1900-01-01 means CHECKDB has never succeeded; NULL means the engine does not report it.
    const rows = checkdb.filter((r) => databaseAllowed(r.name)).map((r) => (String(r.last_good_checkdb).startsWith("1900") ? { ...r, last_good_checkdb: "never", age_days: null } : r));
    return {
      findings: [
        ...applyRules(suspect.filter((r) => r.name && databaseAllowed(r.name)), [["critical", "Damaged pages are recorded in msdb.dbo.suspect_pages", () => true]]),
        ...applyRules(rows, [
          ["warning", "DBCC CHECKDB has never completed cleanly", (r) => r.last_good_checkdb === "never"],
          ["warning", `Last clean DBCC CHECKDB is older than ${CHECKDB_MAX_DAYS} days`, (r) => r.age_days !== null && r.age_days > CHECKDB_MAX_DAYS],
        ]),
      ],
      rows,
    };
  },
  agent_jobs: async () => {
    const rows = await healthRows(`
      SELECT j.name, j.enabled, l.run_status, l.run_date, l.run_time, ISNULL(f.failures, 0) AS failures_7d
      FROM msdb.dbo.sysjobs j
      OUTER APPLY (SELECT TOP 1 h.run_status, h.run_date, h.run_time FROM msdb.dbo.sysjobhistory h WHERE h.job_id = j.job_id AND h.step_id = 0 ORDER BY h.instance_id DESC) l
      OUTER APPLY (SELECT COUNT(*) AS failures FROM msdb.dbo.sysjobhistory h WHERE h.job_id = j.job_id AND h.step_id = 0 AND h.run_status = 0
                   AND h.run_date >= CONVERT(int, CONVERT(char(8), DATEADD(DAY, -7, GETDATE()), 112))) f
      ORDER BY j.name`);
    const status = ["failed", "succeeded", "retry", "canceled", "running"];
    return {
      findings: applyRules(rows, [
        ["warning", "Enabled job failed on its last run", (r) => r.enabled === 1 && r.run_status === 0],
        ["info", "Job failed in the last 7 days but has succeeded since", (r) => r.enabled === 1 && r.run_status === 1 && r.failures_7d > 0],
      ]),
      rows: rows.map((r) => ({
        name: r.name,
        enabled: r.enabled === 1,
        last_status: r.run_status === null ? "no history" : status[r.run_status] ?? String(r.run_status),
        // run_date / run_time are integers: 20261230 and 93005 (09:30:05).
        last_run: r.run_date ? `${String(r.run_date).replace(/(\d{4})(\d\d)(\d\d)/, "$1-$2-$3")} ${String(r.run_time).padStart(6, "0").replace(/(\d\d)(\d\d)(\d\d)/, "$1:$2:$3")}` : null,
        failures_7d: r.failures_7d,
      })),
    };
  },
  disk_latency: async () => {
    // sys.master_files is empty without VIEW ANY DEFINITION, so file names are optional.
    const rows = (
      await healthRows(`
        SELECT DB_NAME(s.database_id) AS database_name, COALESCE(m.name, 'file ' + CAST(s.file_id AS varchar(10))) AS file_name, CASE WHEN s.file_id = 2 THEN 'log' ELSE 'data' END AS kind,
          s.num_of_reads, s.num_of_writes, CAST(s.io_stall_read_ms * 1.0 / NULLIF(s.num_of_reads, 0) AS decimal(12, 1)) AS avg_read_ms,
          CAST(s.io_stall_write_ms * 1.0 / NULLIF(s.num_of_writes, 0) AS decimal(12, 1)) AS avg_write_ms
        FROM sys.dm_io_virtual_file_stats(NULL, NULL) s LEFT JOIN sys.master_files m ON m.database_id = s.database_id AND m.file_id = s.file_id
        ORDER BY s.io_stall DESC`)
    )
      .filter((r) => r.database_name && databaseAllowed(r.database_name))
      .map((r): Record<string, any> => ({ name: `${r.database_name}/${r.file_name}`, ...r }));
    return {
      findings: applyRules(rows, [
        ["warning", `Average read is slower than ${SLOW_IO_MS} ms (since restart)`, (r) => Number(r.num_of_reads) >= SLOW_IO_MIN_OPERATIONS && r.avg_read_ms > SLOW_IO_MS],
        ["warning", `Average write is slower than ${SLOW_IO_MS} ms (since restart)`, (r) => Number(r.num_of_writes) >= SLOW_IO_MIN_OPERATIONS && r.avg_write_ms > SLOW_IO_MS],
      ]),
      rows: rows.map(({ name, ...r }) => r),
    };
  },
};

/** Why a section does not apply to this edition, or null when it does. */
function healthSectionNotApplicable(section: string, edition: EditionClass): string | null {
  if (edition === "Azure SQL Database" && section !== "databases") return "not available on Azure SQL Database";
  if (edition === "Azure SQL Managed Instance" && (section === "backups" || section === "integrity")) return "handled by Azure on Managed Instance";
  if (edition === "Express" && section === "agent_jobs") return "Express edition has no SQL Server Agent";
  return null;
}

async function handleHealthCheck(args: { sections?: string[]; details?: boolean; response_format?: string }): Promise<string> {
  const format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const all = Object.keys(HEALTH_SECTIONS);
  const sections = args.sections && args.sections.length > 0 ? args.sections : all;
  for (const s of sections) if (!all.includes(s)) throw new Error(`Unknown section '${s}'. Use: ${all.join(", ")}.`);
  const version = await getServerVersionInfo();
  const unavailable: Record<string, string> = {};
  const details: Record<string, Array<Record<string, unknown>>> = {};
  const findings: HealthFinding[] = [];
  await Promise.all(
    sections.map(async (section) => {
      const why = healthSectionNotApplicable(section, version.editionClass);
      if (why) {
        unavailable[section] = why;
        return;
      }
      try {
        const r = await HEALTH_SECTIONS[section](version);
        findings.push(...r.findings.map((f) => ({ ...f, section })));
        details[section] = r.rows.slice(0, 200);
      } catch (err) {
        unavailable[section] = describeError(err);
      }
    })
  );
  const order = ["critical", "warning", "info"];
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity) || all.indexOf(a.section) - all.indexOf(b.section));
  const checked = sections.filter((s) => !(s in unavailable));
  const note = "Backups are read from this server's msdb: backups taken on another replica, or by a tool that does not record them there, are not seen.";
  if (format === "json") {
    return JSON.stringify({ server: compatibilityNote(version), checked, unavailable, findings, ...(args.details ? { details } : {}), note }, null, 2);
  }
  return [
    `_Server: ${compatibilityNote(version)}_`,
    "",
    `## Health check: ${order.map((s) => `${findings.filter((f) => f.severity === s).length} ${s}`).join(", ")}`,
    "",
    toMarkdownTable(findings, checked.length > 0 ? "_No problems found in the checked sections._" : "_Nothing could be checked._"),
    "",
    `Checked: ${checked.join(", ") || "nothing"}.`,
    ...Object.entries(unavailable).map(([s, why]) => `- **${s} was NOT checked**: ${why}`),
    ...(args.details ? checked.flatMap((s) => ["", `### ${s}`, toMarkdownTable(details[s])]) : []),
    ...(checked.includes("backups") ? ["", `_${note}_`] : []),
  ].join("\n");
}

// ---------------------------------------------------------------------------
// Name hints for failed queries
//
// "Invalid column name 'x'" costs the caller a schema lookup before it can
// retry, so the error carries the real names. Only names the caller could get
// from mssql_get_schema anyway: the access policy applies, and there is no
// hint when that tool is disabled for the caller.
// ---------------------------------------------------------------------------
const TABLE_AFTER_KEYWORD_RE = new RegExp(String.raw`(?<![\p{L}\p{N}_@#$])(?:FROM|JOIN|UPDATE|INTO|MERGE)\s+(${PROC_NAME_PART}(?:\s*\.\s*${PROC_NAME_PART})*)`, "giu");

// ponytail: tables after a comma (old-style joins) are not picked up; use the plan's table list if that matters.
function tablesInQuery(query: string): string[] {
  const text = scanSql(query)
    .map((t) => (t.type === "comment" ? " " : t.type === "squote" ? "''" : t.type === "dquote" ? `[${unescapeDelimited(t.value, '"').replace(/]/g, "]]")}]` : t.value))
    .join("");
  // Three-part names live in another database; their columns are not looked up here.
  const names = [...text.matchAll(TABLE_AFTER_KEYWORD_RE)].map((m) => m[1]).filter((n) => (n.match(new RegExp(PROC_NAME_PART, "gu")) ?? []).length <= 2);
  return [...new Set(names)].slice(0, 8);
}

function editDistance(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) row[j] = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = row;
  }
  return prev[b.length];
}

/** Up to 5 names close to `wanted`, best first: same name elsewhere, then typos, then partial matches. */
function closestNames<T extends { name: string }>(wanted: string, candidates: T[]): T[] {
  const w = wanted.toLowerCase();
  const allowed = Math.max(1, Math.floor(w.length / 4));
  return candidates
    .map((c) => {
      const n = c.name.toLowerCase();
      const d = Math.abs(n.length - w.length) > allowed ? Infinity : editDistance(w, n);
      const partial = Math.min(n.length, w.length) >= 3 && (n.includes(w) || w.includes(n));
      return { c, score: d <= allowed ? d : partial ? 100 + Math.abs(n.length - w.length) : Infinity };
    })
    .filter((x) => x.score !== Infinity)
    .sort((a, b) => a.score - b.score)
    .slice(0, 5)
    .map((x) => x.c);
}

async function nameErrorHint(error: unknown, query: string): Promise<string> {
  const m = /Invalid (column|object) name '([^']+)'/.exec(error instanceof Error ? error.message : "");
  if (!m || !toolAllowed("mssql_get_schema", currentCtx().identity)) return "";
  let timer: NodeJS.Timeout | undefined;
  try {
    const request = (await getPool()).request();
    // A hint is not worth waiting for: a schema change elsewhere can block metadata reads.
    timer = setTimeout(() => request.cancel(), 2000);
    if (m[1] === "column") {
      const tables = tablesInQuery(query);
      if (tables.length === 0) return "";
      tables.forEach((t, i) => request.input(`t${i}`, sql.NVarChar, t));
      const { recordset } = await request.query(`
        SELECT s.name AS schema_name, o.name AS table_name, c.name AS column_name
        FROM sys.columns c INNER JOIN sys.objects o ON o.object_id = c.object_id INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
        WHERE o.object_id IN (${tables.map((_, i) => `OBJECT_ID(@t${i})`).join(", ")}) ORDER BY s.name, o.name, c.column_id`);
      const byTable = new Map<string, string[]>();
      for (const r of recordset) {
        if (!tableVisibleUnderPolicy(r.schema_name, r.table_name) || !columnVisibleUnderPolicy(r.schema_name, r.table_name, r.column_name)) continue;
        const key = `${r.schema_name}.${r.table_name}`;
        byTable.set(key, [...(byTable.get(key) ?? []), r.column_name]);
      }
      return [...byTable].map(([t, cols]) => `\nColumns of ${t}: ${cols.slice(0, 100).join(", ")}${cols.length > 100 ? `, … (${cols.length} in total)` : ""}`).join("");
    }
    const parts = m[2].split(".");
    if (parts.length > 2) return "";
    const { recordset } = await request.query(`
      SELECT TOP 5000 s.name AS schema_name, o.name AS name FROM sys.objects o INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
      WHERE o.type IN ('U', 'V', 'SN', 'IF', 'TF') AND o.is_ms_shipped = 0`);
    const close = closestNames(
      parts[parts.length - 1],
      (recordset as unknown as Array<{ schema_name: string; name: string }>).filter((r) => tableVisibleUnderPolicy(r.schema_name, r.name))
    );
    return close.length > 0 ? `\nSimilar objects: ${close.map((r) => `${r.schema_name}.${r.name}`).join(", ")}` : "";
  } catch {
    return ""; // the original error matters more than the hint
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// Over-privileged login check
//
// The login is the primary read-only guard. A sysadmin login, or a db_owner in
// read-only mode, leaves only the statement guard, so the operator is told.
// ---------------------------------------------------------------------------
async function privilegedLoginWarning(): Promise<string | null> {
  const { recordset } = await (await getPool()).request().query(
    "SELECT IS_SRVROLEMEMBER('sysadmin') AS sysadmin, HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER') AS control_server, IS_ROLEMEMBER('db_owner') AS db_owner"
  );
  const r = recordset[0] ?? {};
  const role = r.sysadmin === 1 ? "sysadmin" : r.control_server === 1 ? "CONTROL SERVER" : isReadOnly() && r.db_owner === 1 ? "db_owner" : null;
  if (!role) return null;
  return `The login has ${role} rights, so the database itself will not stop a harmful statement${isReadOnly() ? "; only the server's read-only guard does" : ""}. Use a least-privilege login (scripts/create-readonly-login.sql).`;
}

const LOGIN_CHECKED = new Set<string>();

// Runs once per connection after its first successful call, so it never delays
// a call or opens a connection nobody asked for.
function checkLoginOnce(): void {
  const { poolKey, name } = currentProfile();
  if (LOGIN_CHECKED.has(poolKey)) return;
  LOGIN_CHECKED.add(poolKey);
  privilegedLoginWarning()
    .then((w) => w && console.error(`[mssql-mcp] WARNING: connection '${name}': ${w}`))
    .catch(() => LOGIN_CHECKED.delete(poolKey));
}

// ---------------------------------------------------------------------------
// mssql_profile_table — per-column statistics
// ---------------------------------------------------------------------------
const UNPROFILABLE_TYPES = new Set(["text", "ntext", "image", "xml", "geography", "geometry", "hierarchyid", "sql_variant", "timestamp", "rowversion"]);
const NUMERIC_TYPES = new Set(["tinyint", "smallint", "int", "bigint", "decimal", "numeric", "float", "real", "money", "smallmoney"]);

async function handleProfileTable(args: { tableName: string; columns?: string[]; sampleRows?: number; topValues?: number; response_format?: string }): Promise<string> {
  const format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const topValues = coerceInt(args.topValues, "topValues", { min: 0, max: 10, fallback: 3 });
  const sampleRows = args.sampleRows === undefined ? null : coerceInt(args.sampleRows, "sampleRows", { min: 100, max: 100_000_000, fallback: 100000 });
  return withObjectName(args.tableName, async (parts) => {
    if (!parts) throw new Error("tableName is required.");
    const quoted = quoteTableName(args.tableName);
    const pool = await getPool();
    const colResult = await pool
      .request()
      .input("obj", sql.NVarChar, quoted)
      .query(`
        SELECT c.name, TYPE_NAME(c.user_type_id) AS data_type, c.max_length, OBJECT_SCHEMA_NAME(c.object_id) AS schema_name
        FROM sys.columns c WHERE c.object_id = OBJECT_ID(@obj) ORDER BY c.column_id`);
    if (colResult.recordset.length === 0) throw new Error(`Table ${quoted} not found (or not visible to this login).`);
    let cols = colResult.recordset as Array<{ name: string; data_type: string; max_length: number; schema_name: string }>;
    if (args.columns && args.columns.length > 0) {
      const wanted = new Set(args.columns.map((c) => c.toLowerCase()));
      cols = cols.filter((c) => wanted.has(c.name.toLowerCase()));
      if (cols.length === 0) throw new Error("None of the requested columns exist on this table.");
    }
    cols = cols.filter((c) => columnVisibleUnderPolicy(c.schema_name, parts.name, c.name)).slice(0, 60);
    if (cols.length === 0) throw new Error("No columns of this table are visible under the access policy.");

    const q = (n: string) => `[${n.replace(/\]/g, "]]")}]`;
    const source = sampleRows ? `(SELECT TOP (${sampleRows}) * FROM ${quoted}) AS src` : `${quoted} AS src`;
    // Checked as plain columns: inside MIN/MAX/AVG their origin would be unknown.
    const masker = currentCtx().mask ? (await guardStatement(`SELECT ${cols.map((c) => q(c.name)).join(", ")} FROM ${quoted}`, [])).masker : null;
    const hiddenCols = new Set(masker ? cols.filter((c) => hiddenAs(masker, c.name) !== null).map((c) => c.name) : []);
    const selects: string[] = ["COUNT_BIG(*) AS [__rows]"];
    cols.forEach((c, i) => {
      const col = `src.${q(c.name)}`;
      if (hiddenCols.has(c.name)) {
        selects.push(`COUNT_BIG(CASE WHEN ${col} IS NULL THEN NULL ELSE 1 END) AS [c${i}_nonnull]`);
        return;
      }
      selects.push(`COUNT_BIG(${UNPROFILABLE_TYPES.has(c.data_type) ? `CASE WHEN ${col} IS NULL THEN NULL ELSE 1 END` : col}) AS [c${i}_nonnull]`);
      if (!UNPROFILABLE_TYPES.has(c.data_type) && !(c.max_length === -1 && !NUMERIC_TYPES.has(c.data_type))) {
        selects.push(`COUNT_BIG(DISTINCT ${col}) AS [c${i}_distinct]`);
        if (c.data_type !== "bit" && c.data_type !== "uniqueidentifier") {
          selects.push(`CONVERT(nvarchar(200), MIN(${col}), 121) AS [c${i}_min]`, `CONVERT(nvarchar(200), MAX(${col}), 121) AS [c${i}_max]`);
        }
      }
      if (NUMERIC_TYPES.has(c.data_type)) {
        selects.push(`AVG(CAST(${col} AS float)) AS [c${i}_avg]`, `STDEV(CAST(${col} AS float)) AS [c${i}_stdev]`);
      } else if (/char|binary/.test(c.data_type)) {
        selects.push(`AVG(CAST(DATALENGTH(${col}) AS float)) AS [c${i}_avglen]`, `MAX(DATALENGTH(${col})) AS [c${i}_maxlen]`);
      }
    });
    const statsSql = `SELECT ${selects.join(",\n  ")} FROM ${source}`;
    await guardStatement(statsSql, []);
    const started = Date.now();
    const stats = (await pool.request().query(statsSql)).recordset[0] as Record<string, any>;
    const total = Number(stats.__rows ?? 0);

    const profile = await Promise.all(
      cols.map(async (c, i) => {
        const nonNull = Number(stats[`c${i}_nonnull`] ?? 0);
        const entry: Record<string, unknown> = {
          column: c.name,
          type: c.data_type,
          nulls: total - nonNull,
          null_pct: total > 0 ? Math.round(((total - nonNull) / total) * 1000) / 10 : 0,
          distinct: stats[`c${i}_distinct`] ?? null,
          min: masker ? maskValue(masker, stats[`c${i}_min`] ?? null, null, c.data_type !== "bigint") : (stats[`c${i}_min`] ?? null),
          max: masker ? maskValue(masker, stats[`c${i}_max`] ?? null, null, c.data_type !== "bigint") : (stats[`c${i}_max`] ?? null),
        };
        if (hiddenCols.has(c.name)) entry.min = entry.max = `[hidden: ${hiddenAs(masker!, c.name)}]`;
        if (stats[`c${i}_avg`] !== undefined) {
          entry.avg = stats[`c${i}_avg`] === null ? null : Math.round(stats[`c${i}_avg`] * 1000) / 1000;
          entry.stdev = stats[`c${i}_stdev`] === null ? null : Math.round(stats[`c${i}_stdev`] * 1000) / 1000;
        }
        if (stats[`c${i}_avglen`] !== undefined) {
          entry.avg_bytes = stats[`c${i}_avglen`] === null ? null : Math.round(stats[`c${i}_avglen`] * 10) / 10;
          entry.max_bytes = stats[`c${i}_maxlen`];
        }
        if (topValues > 0 && i < 20 && entry.distinct !== null && !UNPROFILABLE_TYPES.has(c.data_type) && c.max_length !== -1) {
          const topSql = `SELECT TOP (${topValues}) CONVERT(nvarchar(200), src.${q(c.name)}, 121) AS value, COUNT_BIG(*) AS cnt FROM ${source} GROUP BY src.${q(c.name)} ORDER BY cnt DESC`;
          const top = await pool.request().query(topSql);
          entry.top_values = top.recordset
            .map((r: Record<string, any>) => `${(masker ? maskValue(masker, r.value, null, c.data_type !== "bigint") : r.value) ?? "NULL"} (${r.cnt})`)
            .join(", ");
        }
        return entry;
      })
    );
    auditLog({ event: "query", tool: "mssql_profile_table", mode: isReadOnly() ? "read-only" : "write", query: truncateForLog(statsSql), durationMs: Date.now() - started });

    if (format === "json") return JSON.stringify({ table: args.tableName, rows: total, sampled: sampleRows !== null, columns: profile }, null, 2);
    return [
      `## Profile of ${quoted}${sampleRows ? ` (first ${sampleRows} rows)` : ""} — ${total} rows`,
      "",
      toMarkdownTable(profile),
      "",
      "_distinct is exact (COUNT DISTINCT); on very large tables pass sampleRows to bound the cost._",
    ].join("\n");
  });
}

// ---------------------------------------------------------------------------
// mssql_query_store — Query Store analysis (read-only)
// ---------------------------------------------------------------------------
const QS_METRICS: Map<string, { expr: string; label: string }> = new Map([
  ["duration", { expr: "SUM(rs.avg_duration * rs.count_executions)", label: "total duration (µs)" }],
  ["cpu", { expr: "SUM(rs.avg_cpu_time * rs.count_executions)", label: "total CPU (µs)" }],
  ["reads", { expr: "SUM(rs.avg_logical_io_reads * rs.count_executions)", label: "total logical reads" }],
  ["writes", { expr: "SUM(rs.avg_logical_io_writes * rs.count_executions)", label: "total logical writes" }],
  ["memory", { expr: "SUM(rs.avg_query_max_used_memory * rs.count_executions)", label: "total memory (8 KB pages)" }],
  ["executions", { expr: "SUM(rs.count_executions)", label: "executions" }],
]);

async function handleQueryStore(args: { mode?: string; metric?: string; hours?: number; top?: number; queryId?: number; response_format?: string }): Promise<string> {
  const mode = args.mode ?? "top";
  const format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const hours = coerceInt(args.hours, "hours", { min: 1, max: 24 * 90, fallback: 24 });
  const top = coerceInt(args.top, "top", { min: 1, max: 100, fallback: 10 });
  const pool = await getPool();

  const status = (
    await pool.request().query(`
      SELECT actual_state_desc, desired_state_desc, readonly_reason, current_storage_size_mb, max_storage_size_mb,
             query_capture_mode_desc, stale_query_threshold_days
      FROM sys.database_query_store_options`)
  ).recordset[0];
  if (!status || status.actual_state_desc === "OFF") {
    const msg = "Query Store is OFF for this database. Enable it with: ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);";
    return format === "json" ? JSON.stringify({ enabled: false, status, message: msg }, null, 2) : `⚠️ ${msg}`;
  }
  if (mode === "status") return format === "json" ? JSON.stringify(status, null, 2) : toMarkdownTable([status]);

  let rows: Array<Record<string, any>>;
  let title: string;
  if (mode === "top") {
    const metric = QS_METRICS.get(args.metric ?? "duration");
    if (!metric) throw new Error(`metric must be one of: ${[...QS_METRICS.keys()].join(", ")}.`);
    title = `Top ${top} queries by ${metric.label}, last ${hours} h (Query Store)`;
    rows = (
      await pool.request().input("hours", sql.Int, hours).input("top", sql.Int, top).query(`
        SELECT TOP (@top)
          q.query_id,
          OBJECT_SCHEMA_NAME(q.object_id) + '.' + OBJECT_NAME(q.object_id) AS in_object,
          COUNT(DISTINCT p.plan_id) AS plans,
          SUM(rs.count_executions) AS executions,
          CAST(${metric.expr} AS bigint) AS metric_total,
          CAST(SUM(rs.avg_duration * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) / 1000.0 AS decimal(18, 2)) AS avg_duration_ms,
          CAST(SUM(rs.avg_cpu_time * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) / 1000.0 AS decimal(18, 2)) AS avg_cpu_ms,
          CAST(SUM(rs.avg_logical_io_reads * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) AS decimal(18, 0)) AS avg_reads,
          CONVERT(varchar(19), MAX(rs.last_execution_time), 120) AS last_execution,
          LEFT(qt.query_sql_text, 300) AS query_text
        FROM sys.query_store_runtime_stats rs
        INNER JOIN sys.query_store_runtime_stats_interval i ON i.runtime_stats_interval_id = rs.runtime_stats_interval_id
        INNER JOIN sys.query_store_plan p ON p.plan_id = rs.plan_id
        INNER JOIN sys.query_store_query q ON q.query_id = p.query_id
        INNER JOIN sys.query_store_query_text qt ON qt.query_text_id = q.query_text_id
        WHERE i.end_time >= DATEADD(hour, -@hours, SYSUTCDATETIME())
        GROUP BY q.query_id, q.object_id, qt.query_sql_text
        ORDER BY metric_total DESC`)
    ).recordset;
  } else if (mode === "regressed") {
    title = `Queries whose average duration regressed: last ${hours} h vs the ${hours} h before (Query Store)`;
    rows = (
      await pool.request().input("hours", sql.Int, hours).input("top", sql.Int, top).query(`
        WITH w AS (
          SELECT p.query_id,
            SUM(CASE WHEN i.start_time >= DATEADD(hour, -@hours, SYSUTCDATETIME()) THEN rs.avg_duration * rs.count_executions END) /
              NULLIF(SUM(CASE WHEN i.start_time >= DATEADD(hour, -@hours, SYSUTCDATETIME()) THEN rs.count_executions END), 0) AS recent_avg_us,
            SUM(CASE WHEN i.start_time < DATEADD(hour, -@hours, SYSUTCDATETIME()) THEN rs.avg_duration * rs.count_executions END) /
              NULLIF(SUM(CASE WHEN i.start_time < DATEADD(hour, -@hours, SYSUTCDATETIME()) THEN rs.count_executions END), 0) AS previous_avg_us,
            SUM(CASE WHEN i.start_time >= DATEADD(hour, -@hours, SYSUTCDATETIME()) THEN rs.count_executions END) AS recent_execs,
            COUNT(DISTINCT p.plan_id) AS plans
          FROM sys.query_store_runtime_stats rs
          INNER JOIN sys.query_store_runtime_stats_interval i ON i.runtime_stats_interval_id = rs.runtime_stats_interval_id
          INNER JOIN sys.query_store_plan p ON p.plan_id = rs.plan_id
          WHERE i.start_time >= DATEADD(hour, -2 * @hours, SYSUTCDATETIME())
          GROUP BY p.query_id
        )
        SELECT TOP (@top) w.query_id,
          CAST(w.previous_avg_us / 1000.0 AS decimal(18, 2)) AS previous_avg_ms,
          CAST(w.recent_avg_us / 1000.0 AS decimal(18, 2)) AS recent_avg_ms,
          CAST(w.recent_avg_us / NULLIF(w.previous_avg_us, 0) AS decimal(10, 2)) AS slowdown_x,
          w.recent_execs, w.plans,
          LEFT(qt.query_sql_text, 300) AS query_text
        FROM w
        INNER JOIN sys.query_store_query q ON q.query_id = w.query_id
        INNER JOIN sys.query_store_query_text qt ON qt.query_text_id = q.query_text_id
        WHERE w.previous_avg_us > 0 AND w.recent_avg_us > w.previous_avg_us * 1.5
        ORDER BY (w.recent_avg_us - w.previous_avg_us) * w.recent_execs DESC`)
    ).recordset;
  } else if (mode === "plan_history") {
    const queryId = coerceInt(args.queryId, "queryId", { min: 1, max: Number.MAX_SAFE_INTEGER, fallback: 0 });
    if (!queryId) throw new Error("plan_history needs queryId (from mode 'top' or 'regressed').");
    title = `Plans for query ${queryId} (Query Store)`;
    rows = (
      await pool.request().input("queryId", sql.BigInt, queryId).query(`
        SELECT p.plan_id, p.is_forced_plan, p.force_failure_count, p.last_force_failure_reason_desc,
          CONVERT(varchar(19), p.last_execution_time, 120) AS last_execution,
          SUM(rs.count_executions) AS executions,
          CAST(SUM(rs.avg_duration * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) / 1000.0 AS decimal(18, 2)) AS avg_duration_ms,
          CAST(SUM(rs.avg_cpu_time * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) / 1000.0 AS decimal(18, 2)) AS avg_cpu_ms,
          CAST(SUM(rs.avg_logical_io_reads * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) AS decimal(18, 0)) AS avg_reads
        FROM sys.query_store_plan p
        LEFT JOIN sys.query_store_runtime_stats rs ON rs.plan_id = p.plan_id
        WHERE p.query_id = @queryId
        GROUP BY p.plan_id, p.is_forced_plan, p.force_failure_count, p.last_force_failure_reason_desc, p.last_execution_time
        ORDER BY avg_duration_ms`)
    ).recordset;
  } else if (mode === "forced_plans") {
    title = "Forced plans (Query Store)";
    rows = (
      await pool.request().query(`
        SELECT p.query_id, p.plan_id, p.force_failure_count, p.last_force_failure_reason_desc,
          CONVERT(varchar(19), p.last_execution_time, 120) AS last_execution, LEFT(qt.query_sql_text, 300) AS query_text
        FROM sys.query_store_plan p
        INNER JOIN sys.query_store_query q ON q.query_id = p.query_id
        INNER JOIN sys.query_store_query_text qt ON qt.query_text_id = q.query_text_id
        WHERE p.is_forced_plan = 1`)
    ).recordset;
  } else {
    throw new Error("mode must be one of: status, top, regressed, plan_history, forced_plans.");
  }
  hideOthersSql(rows);
  if (format === "json") return JSON.stringify({ mode, hours, status, rows }, null, 2);
  return [`## ${title}`, "", toMarkdownTable(rows, "_No data for this window._"), "", `_Query Store: ${status.actual_state_desc}, ${status.current_storage_size_mb}/${status.max_storage_size_mb} MB used._`].join("\n");
}

// ---------------------------------------------------------------------------
// Custom tools defined in the config file
// ---------------------------------------------------------------------------
function customParamType(t: string): ParamTypeName {
  return (t === "boolean" ? "bit" : t) as ParamTypeName;
}

function validateCustomTools(): string[] {
  const errors: string[] = [];
  for (const t of settings().customTools ?? []) {
    try {
      const identity: Identity = { ...STDIO_IDENTITY };
      const profile = resolveProfile(t.connection ?? settings().defaultConnection ?? "default", identity);
      if (findDangerousStatement(t.sql)) errors.push(`Custom tool '${t.name}': its SQL contains an always-blocked statement.`);
      if (profile.readOnly) {
        const c = classifyQuery(t.sql);
        if (c.kind === "rejected") errors.push(`Custom tool '${t.name}': connection '${profile.name}' is read-only and the SQL is not (${c.reason}).`);
      }
      for (const p of t.parameters ?? []) {
        if (!PARAM_TYPES.includes(customParamType(p.type))) errors.push(`Custom tool '${t.name}': parameter '${p.name}' has unsupported type '${p.type}'.`);
      }
    } catch (err) {
      errors.push(`Custom tool '${t.name}': ${(err as Error).message}`);
    }
  }
  return errors;
}

async function handleCustomTool(def: CustomToolSettings, args: Record<string, unknown>): Promise<string> {
  const params: BoundParam[] = [];
  for (const p of def.parameters ?? []) {
    let v = args[p.name];
    if (v === undefined || v === null) {
      if (p.required) throw new Error(`Missing required parameter '${p.name}'.`);
      v = p.default ?? null;
    }
    const type = customParamType(p.type);
    params.push({ name: p.name, value: coerceParamValue(v, type), type, output: false });
  }
  const run = () =>
    handleMssqlQuery({
      query: def.sql,
      maxRows: (args.maxRows as number | undefined) ?? def.maxRows ?? 100,
      offset: args.offset as number | undefined,
      response_format: (args.response_format as QueryArgs["response_format"]) ?? "json",
      parameters: Object.fromEntries(params.map((p) => [p.name, { value: p.value, type: p.type }])),
      confirmationToken: args.confirmationToken as string | undefined,
    });
  return def.database ? withDatabase(def.database, run) : run();
}

// Read the real version out of package.json so the version advertised over MCP
// can't drift from the published one (it sat at 2.0.0 through the 2.0.1
// release). Falls back rather than failing startup if the file isn't reachable.
function packageVersion(): string {
  for (const candidate of [
    path.join(__dirname, "..", "package.json"),
    path.join(__dirname, "package.json"),
  ]) {
    try {
      const parsed = JSON.parse(fs.readFileSync(candidate, "utf8")) as { version?: unknown };
      if (typeof parsed.version === "string" && parsed.version) return parsed.version;
    } catch {
      // try the next candidate
    }
  }
  return "0.0.0-unknown";
}

// ---------------------------------------------------------------------------
// Connections overview
// ---------------------------------------------------------------------------
function visibleConnections(identity: Identity): string[] {
  const role = lookupRole(settings(), identity.role);
  if (identity.role && !role) return [];
  const all = connectionNames();
  const allowed = role?.connections ? all.filter((c) => role.connections!.includes(c)) : all;
  const def = settings().defaultConnection;
  // Default connection first.
  return def && allowed.includes(def) ? [def, ...allowed.filter((c) => c !== def)] : allowed;
}

function describeProfile(p: Profile) {
  const c = p.conn;
  const { host, instance } = splitServerAndInstance(c.server);
  return {
    name: p.name,
    description: c.description ?? null,
    mode: p.readOnly ? "read-only" : "write",
    server: host ?? (c.connectionString ? "(from connection string)" : "localhost"),
    instance: c.instance ?? instance ?? null,
    defaultDatabase: c.database ?? null,
    allowedDatabases: p.allowedDatabases,
    auth: c.auth?.type ?? (c.user ? "sql" : c.connectionString ? "connection string" : "none"),
    applicationIntent: c.applicationIntent ?? "ReadWrite",
    viaSsh: Boolean(c.ssh),
    accessPolicy: p.policy
      ? { allowLists: p.policy.allowLists.length, denyObjects: p.policy.deny.length, denyColumns: p.policy.denyColumns.length }
      : null,
    sessionContextKeys: p.sessionContext ? Object.keys(p.sessionContext) : [],
    writeConfirmation: p.readOnly ? null : p.writeConfirmation,
    allowedProcedures: p.allowedProcedures.size,
  };
}

async function handleListConnections(args: { response_format?: string }): Promise<string> {
  const format = parseFormat(args.response_format, "markdown", ["json", "markdown"]);
  const identity = currentCtx().identity;
  const rows = visibleConnections(identity).map((name) => describeProfile(resolveProfile(name, identity)));
  if (format === "json") return JSON.stringify({ defaultConnection: settings().defaultConnection, role: identity.role, connections: rows }, null, 2);
  return [
    `**Connections${identity.role ? ` for role '${identity.role}'` : ""}** (default: ${settings().defaultConnection})`,
    "",
    toMarkdownTable(
      rows.map((r) => ({
        name: r.name,
        mode: r.mode,
        server: r.instance ? `${r.server}\\${r.instance}` : r.server,
        database: r.defaultDatabase ?? "(login default)",
        allowed_dbs: r.allowedDatabases ? r.allowedDatabases.join(", ") : "any",
        auth: r.auth,
        policy: r.accessPolicy ? "yes" : "no",
        confirm_writes: r.writeConfirmation ?? "-",
        description: r.description ?? "",
      }))
    ),
  ].join("\n");
}

// ---------------------------------------------------------------------------
// Tool availability (enable/disable per server and per role)
// ---------------------------------------------------------------------------
function globToRegExp(pattern: string): RegExp {
  return new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`, "i");
}

function passesFilter(name: string, filter: { enabled?: string[]; disabled?: string[] } | undefined): boolean {
  if (!filter) return true;
  if (filter.enabled && filter.enabled.length > 0 && !filter.enabled.some((p) => globToRegExp(p).test(name))) return false;
  if (filter.disabled && filter.disabled.some((p) => globToRegExp(p).test(name))) return false;
  return true;
}

function toolAllowed(name: string, identity: Identity): boolean {
  const s = settings();
  if (!passesFilter(name, s.tools)) return false;
  const role = lookupRole(s, identity.role);
  // An identity whose role is not defined gets no tools (fail closed).
  if (identity.role && !role) return false;
  if (role && !passesFilter(name, role.tools)) return false;
  if (name === "mssql_export_query" && !exportDir()) return false;
  return true;
}

function viewFor(identity: Identity): ToolView {
  const conns = visibleConnections(identity);
  const profiles = conns.map((c) => resolveProfile(c, identity));
  const def = profiles[0];
  return {
    readOnly: def ? def.readOnly : true,
    anyWritable: profiles.some((p) => !p.readOnly),
    connections: conns,
    allowedDatabases: def?.allowedDatabases ?? null,
    exportEnabled: Boolean(exportDir()),
  };
}

function listToolsFor(identity: Identity): Tool[] {
  return buildToolDefinitions(viewFor(identity)).filter((t) => toolAllowed(t.name, identity));
}

const UNSCOPED_TOOLS = new Set(["mssql_list_connections", "mssql_job_status", "mssql_job_cancel", "mssql_job_list"]);

// ---------------------------------------------------------------------------
// Query hooks and user approval (see hooks.ts)
//
// Everything here runs in addition to the guard, the access policy and write
// confirmation: it can stop a call those would allow, never the reverse.
// ---------------------------------------------------------------------------
const HOOKED_TOOLS = [
  "mssql_query", "mssql_explain", "mssql_execute_procedure", "mssql_job_start", "mssql_job_status",
  "mssql_export_query", "mssql_sample_data", "mssql_profile_table",
];

function hookApplies(hook: { tools?: string[] } | undefined, name: string, custom: boolean): boolean {
  if (!hook) return false;
  return hook.tools ? hook.tools.some((p) => globToRegExp(p).test(name)) : custom || HOOKED_TOOLS.includes(name);
}

function hookPayload(event: "pre" | "post", name: string, args: Record<string, unknown>, custom: CustomToolSettings | undefined): Record<string, unknown> {
  const { profile, identity } = currentCtx();
  return {
    event,
    tool: name,
    connection: profile.name,
    database: args.database ?? custom?.database ?? profile.conn.database ?? null,
    mode: profile.readOnly ? "read-only" : "write",
    user: identity.user,
    role: identity.role,
    query: custom ? custom.sql : typeof args.query === "string" ? args.query : null,
    arguments: args,
  };
}

async function askUser(name: string, args: Record<string, unknown>, custom: CustomToolSettings | undefined, reason: string): Promise<void> {
  const { server, profile, signal } = currentCtx();
  if (!server?.getClientCapabilities()?.elicitation) {
    auditLog({ event: "approval", tool: name, outcome: "unavailable" });
    throw new Error("This call needs the user's approval, but the client cannot show the question (no MCP elicitation support). Nothing was executed.");
  }
  const { query, ...rest } = args;
  const statement = custom?.sql ?? (typeof query === "string" ? query : null);
  const answer = await server.elicitInput(
    {
      // Shown in full: the user must not approve text they cannot see.
      message: [
        `Allow ${name} on connection '${profile.name}' (${profile.readOnly ? "read-only" : "WRITE"})?`,
        ...(reason ? [`Reason: ${reason}`] : []),
        ...(statement ? ["", statement] : []),
        ...(Object.keys(rest).length > 0 ? ["", `Arguments: ${JSON.stringify(rest)}`] : []),
      ].join("\n"),
      requestedSchema: {
        type: "object",
        properties: { confirm: { type: "boolean", title: "Allow this call", description: "Run it now" } },
        required: ["confirm"],
      },
    },
    { timeout: 5 * 60_000, signal }
  );
  const approved = answer.action === "accept" && (answer.content as { confirm?: unknown } | undefined)?.confirm === true;
  auditLog({ event: "approval", tool: name, outcome: approved ? "approved" : "declined" });
  if (!approved) throw new Error(`The user did not approve this call (${answer.action}). Nothing was executed.`);
}

async function beforeTool(name: string, args: Record<string, unknown>, custom: CustomToolSettings | undefined): Promise<void> {
  const hooks = settings().hooks;
  let ask = (hooks?.askUser ?? []).some((p) => globToRegExp(p).test(name));
  let reason = "";
  if (hooks?.pre && hookApplies(hooks.pre, name, Boolean(custom))) {
    const d = await runHook(hooks.pre, hookPayload("pre", name, args, custom), currentCtx().signal);
    if (d.decision === "deny") {
      auditLog({ event: "hook", hook: "pre", tool: name, outcome: "denied", reason: d.reason });
      throw new Error(`Refused by the pre-query hook${d.reason ? `: ${d.reason}` : ""}. Nothing was executed.`);
    }
    if (d.decision === "ask") {
      ask = true;
      reason = d.reason;
    }
  }
  if (ask) await askUser(name, args, custom, reason);
}

/** The post hook may only withhold a result; the statement has already run. */
async function afterTool(name: string, args: Record<string, unknown>, custom: CustomToolSettings | undefined, outcome: { result: string } | { error: string }): Promise<void> {
  const post = settings().hooks?.post;
  if (!post || !hookApplies(post, name, Boolean(custom))) return;
  const d = await runHook(post, { ...hookPayload("post", name, args, custom), ...outcome }, currentCtx().signal);
  if (d.decision === "allow" || "error" in outcome) return;
  auditLog({ event: "hook", hook: "post", tool: name, outcome: "withheld", reason: d.reason });
  throw new Error(`The statement ran, but the post-query hook withheld its result${d.reason ? `: ${d.reason}` : ""}. Do not repeat a write because of this message.`);
}

async function dispatchToolCall(
  name: string,
  rawArgs: Record<string, unknown> | undefined,
  identity: Identity,
  extra: { signal?: AbortSignal },
  server: Server | undefined
): Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }> {
  const startedAt = Date.now();
  const args = { ...(rawArgs ?? {}) };
  const custom = (settings().customTools ?? []).find((t) => t.name === name);
  const handler: ToolHandler | undefined = Object.prototype.hasOwnProperty.call(TOOL_HANDLERS, name) ? TOOL_HANDLERS[name] : undefined;
  let connectionName = settings().defaultConnection ?? "default";
  let hint = "";
  const mask = maskStateFor(identity);
  const span = startToolSpan(name, { "mcp.transport": identity.transport, "enduser.id": identity.user ?? undefined, "mcp.role": identity.role ?? undefined });
  try {
    if ((!handler && !custom) || !toolAllowed(name, identity)) {
      throw new Error(handler || custom ? `Tool '${name}' is disabled on this server.` : `Unknown tool: ${name}`);
    }
    if (custom?.connection) connectionName = custom.connection;
    if (args.connection !== undefined && !custom) {
      if (typeof args.connection !== "string") throw new Error("'connection' must be a string.");
      connectionName = args.connection;
    }
    const profile = resolveProfile(connectionName, identity);
    const baseCtx: CallContext = { profile, database: null, identity, signal: extra.signal, server, toolName: name, mask };
    const execute = async (): Promise<string> => {
      const run = async () => {
        try {
          return await (custom ? handleCustomTool(custom, args) : handler!(args));
        } catch (err) {
          // Looked up here, while the call's database is still selected.
          if (!custom && !mask?.sensitive && typeof args.query === "string") hint = await nameErrorHint(err, args.query);
          throw err;
        }
      };
      if (!UNSCOPED_TOOLS.has(name) && args.database !== undefined && args.database !== null && args.database !== "") {
        return withDatabase(String(args.database), run);
      }
      return run();
    };
    const text = await callContext.run(baseCtx, async () => {
      await beforeTool(name, args, custom);
      let result: string;
      try {
        result = await execute();
        // Definitions, plans and other sessions' statements can quote data too.
        if (mask) result = scrubResult(result, mask.hide);
      } catch (err) {
        await afterTool(name, args, custom, { error: `${describeError(err)}${hint}` });
        throw err;
      }
      await afterTool(name, args, custom, { result });
      if (!UNSCOPED_TOOLS.has(name)) checkLoginOnce();
      return result;
    });
    span.end("ok");
    recordToolCall(name, "ok", Date.now() - startedAt, connectionName);
    auditLog({ event: "call", tool: name, outcome: "ok", durationMs: Date.now() - startedAt, connection: connectionName });
    return { content: [{ type: "text", text }] };
  } catch (error) {
    const logged = maskingOn() ? new Error(errorForLog(error)) : error;
    span.end("error", logged);
    recordToolCall(name, "error", Date.now() - startedAt, connectionName);
    // Full detail (stack, driver metadata) goes to the operator's log only;
    // the caller gets the sanitized form. See describeError(). The statement
    // text of a failed/rejected query is logged too (truncated), so the audit
    // trail shows what was attempted, not only that something failed.
    auditLog({
      event: "call",
      tool: name,
      outcome: "error",
      durationMs: Date.now() - startedAt,
      connection: connectionName,
      ...(typeof args.query === "string" ? { query: truncateForLog(args.query) } : {}),
      error: maskingOn() ? errorForLog(error) : error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
    if (!(SETTINGS?.audit?.enabled ?? AUDIT_LOG)) console.error(`[mssql-mcp] ${name} failed:`, maskingOn() ? errorForLog(error) : error);
    return { content: [{ type: "text", text: `Error: ${describeError(error, mask)}${hint}` }], isError: true };
  }
}

// ---------------------------------------------------------------------------
// MCP resources: browsable schema
//   mssql://{connection}/databases
//   mssql://{connection}/{database}/tables
//   mssql://{connection}/{database}/table/{schema}/{table}   (template)
// ---------------------------------------------------------------------------
function resourceUri(...parts: string[]): string {
  return `mssql://${parts.map((p) => encodeURIComponent(p)).join("/")}`;
}

async function listResourcesFor(identity: Identity) {
  const resources: Array<{ uri: string; name: string; description: string; mimeType: string }> = [];
  for (const conn of visibleConnections(identity)) {
    const profile = resolveProfile(conn, identity);
    resources.push({
      uri: resourceUri(conn, "databases"),
      name: `${conn}: databases`,
      description: `Databases visible on connection '${conn}'.`,
      mimeType: "application/json",
    });
    const db = profile.conn.database;
    if (db) {
      resources.push({
        uri: resourceUri(conn, db, "tables"),
        name: `${conn}/${db}: tables`,
        description: `Tables in ${db} with row counts.`,
        mimeType: "application/json",
      });
    }
  }
  return resources;
}

async function readResourceFor(uri: string, identity: Identity): Promise<string> {
  const m = /^mssql:\/\/([^/]+)\/(.+)$/.exec(uri);
  if (!m) throw new Error(`Unknown resource URI '${uri}'.`);
  const conn = decodeURIComponent(m[1]);
  const rest = m[2].split("/").map((p) => decodeURIComponent(p));
  const profile = resolveProfile(conn, identity);
  const mask = maskStateFor(identity);
  const ctx: CallContext = { profile, database: null, identity, toolName: "resource", mask };
  const text = await callContext.run(ctx, async () => {
    if (rest.length === 1 && rest[0] === "databases") return handleListDatabases({ response_format: "json" });
    if (rest.length === 2 && rest[1] === "tables") return withDatabase(rest[0], () => handleListTables({ response_format: "json" }));
    if (rest.length === 4 && rest[1] === "table") {
      return withDatabase(rest[0], async () => {
        const name = `${rest[2]}.${rest[3]}`;
        if (!tableVisibleUnderPolicy(rest[2], rest[3])) {
          throw new Error(`Access policy: ${name} is not available on connection '${profile.name}'.`);
        }
        const [schema, constraints] = await Promise.all([
          handleMssqlGetSchema({ tableName: name, response_format: "json" }),
          handleGetConstraints({ tableName: name, response_format: "json" }),
        ]);
        return JSON.stringify({ table: name, schema: JSON.parse(schema), constraints: JSON.parse(constraints) }, null, 2);
      });
    }
    throw new Error(`Unknown resource URI '${uri}'.`);
  });
  return mask ? scrubResult(text, mask.hide) : text;
}

// ---------------------------------------------------------------------------
// MCP prompts: reusable investigation playbooks
// ---------------------------------------------------------------------------
const PROMPTS: Array<{ name: string; description: string; arguments: Array<{ name: string; description: string; required: boolean }>; build: (a: Record<string, string>) => string }> = [
  {
    name: "answer_data_question",
    description: "Answer a business question with a safe, parameterized SQL query.",
    arguments: [{ name: "question", description: "The question to answer from the data.", required: true }],
    build: (a) =>
      `Answer this question from the SQL Server data: "${a.question}"\n\n` +
      "1. Find the relevant tables with mssql_search_objects and mssql_list_tables; read their columns with mssql_get_schema and keys with mssql_get_relationships.\n" +
      "2. Look at a few rows with mssql_sample_data to confirm the meaning of columns and codes.\n" +
      "3. Write ONE read-only query. Put literal values in 'parameters' rather than in the SQL text. Aggregate in SQL instead of fetching raw rows.\n" +
      "4. For anything that may scan a large table, check mssql_explain first.\n" +
      "5. Run it with mssql_query and answer in plain language, stating any assumptions about the data.",
  },
  {
    name: "optimize_query",
    description: "Diagnose and speed up a slow query using its execution plan.",
    arguments: [{ name: "query", description: "The slow SQL statement.", required: true }],
    build: (a) =>
      `Make this query faster:\n\n\`\`\`sql\n${a.query}\n\`\`\`\n\n` +
      "1. Get the estimated plan with mssql_explain (mode 'estimated'). If it is a read and safe to run, also get mode 'actual' to compare estimated vs actual rows.\n" +
      "2. Identify the costliest operators, scans on large tables, key lookups, spills, implicit conversions and misestimates (⚠️).\n" +
      "3. Check existing indexes with mssql_analyze_indexes and table sizes with mssql_list_tables.\n" +
      "4. Propose concrete changes (rewrite, index with exact CREATE INDEX statement, statistics update) and explain the expected effect. Do not execute DDL.",
  },
  {
    name: "diagnose_slow_server",
    description: "Find out why the SQL Server is slow right now.",
    arguments: [],
    build: () =>
      "Investigate current SQL Server performance:\n" +
      "1. mssql_performance_health for waits, memory and recommendations; mssql_health_check for risky settings and slow disks.\n" +
      "2. mssql_find_blocking for live blocking chains.\n" +
      "3. mssql_top_queries (metric cpu, then reads) and mssql_query_store mode 'regressed' for queries that got slower.\n" +
      "4. mssql_monitor_usage for sessions and buffer usage.\n" +
      "Summarize the most likely root cause first, with evidence, then secondary issues and concrete next steps.",
  },
  {
    name: "investigate_blocking",
    description: "Explain current blocking and recent deadlocks.",
    arguments: [],
    build: () =>
      "1. Run mssql_find_blocking. For each chain name the lead blocker, what it is running or holding (open transaction?), and how long victims have waited.\n" +
      "2. Run mssql_get_deadlocks for recent deadlocks and explain each: the resources, the access order of both sides, and the victim.\n" +
      "3. Recommend fixes (shorter transactions, consistent access order, indexes to reduce lock footprint, RCSI) — do not kill sessions.",
  },
  {
    name: "table_deep_dive",
    description: "Document a table: structure, constraints, relationships, data profile.",
    arguments: [{ name: "table", description: "Table name, e.g. sales.Orders.", required: true }],
    build: (a) =>
      `Document the table ${a.table}:\n` +
      "1. mssql_get_schema and mssql_get_constraints for its structure and rules.\n" +
      "2. mssql_get_relationships for how it connects to other tables.\n" +
      "3. mssql_profile_table (use sampleRows if it is large) for nulls, cardinality and value ranges.\n" +
      "4. mssql_sample_data for a few representative rows.\n" +
      "5. mssql_analyze_indexes with tableName for index usage.\n" +
      "Write a concise data-dictionary entry: purpose, grain (one row per…), keys, important columns, data-quality observations.",
  },
];

// ---------------------------------------------------------------------------
// Server instructions (sent to the client at initialization)
// ---------------------------------------------------------------------------
function serverInstructions(identity: Identity): string {
  const conns = visibleConnections(identity).map((c) => resolveProfile(c, identity));
  const lines = [
    "This server exposes Microsoft SQL Server through guarded tools.",
    `Connections: ${conns.map((p) => `${p.name} (${p.readOnly ? "read-only" : "WRITE"}${p.conn.database ? `, db ${p.conn.database}` : ""})`).join("; ")}. Default: ${conns[0]?.name ?? "none"}.`,
    "Guidelines:",
    "- Explore before querying: mssql_search_objects / mssql_list_tables → mssql_get_schema → mssql_sample_data.",
    "- Pass literal values through the 'parameters' argument instead of embedding them in SQL.",
    "- Results are paged (maxRows/offset); aggregate in SQL rather than fetching many rows.",
    "- Use mssql_explain before running anything that may scan large tables; use mssql_job_start for long-running reads.",
    "- Server-level statements (xp_cmdshell, sp_configure, DROP/ALTER DATABASE, logins/permissions, dynamic SQL…) are always refused.",
  ];
  if (conns.some((p) => !p.readOnly)) {
    lines.push("- Writes on WRITE connections may return a preview and a confirmationToken: show the preview to the user and only re-run with the token after they approve.");
  }
  if (conns.some((p) => p.policy)) lines.push("- An access policy restricts some tables/columns; list columns explicitly instead of SELECT * if a query is refused.");
  if (settings().instructions) lines.push("", settings().instructions!);
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// MCP server factory (one per stdio process, one per HTTP session)
// ---------------------------------------------------------------------------
const LIVE_SERVERS = new Set<Server>();

function createMcpServer(identity: Identity): Server {
  const server = new Server(
    { name: "mssql-mcp-server", version: packageVersion() },
    {
      capabilities: {
        tools: { listChanged: true },
        resources: { listChanged: true },
        prompts: { listChanged: true },
      },
      instructions: serverInstructions(identity),
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: listToolsFor(identity) }));

  server.setRequestHandler(CallToolRequestSchema, async (request, extra) =>
    dispatchToolCall(request.params.name, request.params.arguments as Record<string, unknown> | undefined, identity, extra, server)
  );

  server.setRequestHandler(ListResourcesRequestSchema, async () => ({ resources: await listResourcesFor(identity) }));
  server.setRequestHandler(ListResourceTemplatesRequestSchema, async () => ({
    resourceTemplates: [
      {
        uriTemplate: "mssql://{connection}/{database}/tables",
        name: "Tables of a database",
        description: "Tables with row counts in the given database.",
        mimeType: "application/json",
      },
      {
        uriTemplate: "mssql://{connection}/{database}/table/{schema}/{table}",
        name: "Table definition",
        description: "Columns, keys and constraints of one table.",
        mimeType: "application/json",
      },
    ],
  }));
  server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const text = await readResourceFor(request.params.uri, identity);
    return { contents: [{ uri: request.params.uri, mimeType: "application/json", text }] };
  });

  server.setRequestHandler(ListPromptsRequestSchema, async () => ({
    prompts: PROMPTS.map(({ name, description, arguments: a }) => ({ name, description, arguments: a })),
  }));
  server.setRequestHandler(GetPromptRequestSchema, async (request) => {
    const p = PROMPTS.find((x) => x.name === request.params.name);
    if (!p) throw new Error(`Unknown prompt '${request.params.name}'.`);
    const a = (request.params.arguments ?? {}) as Record<string, string>;
    for (const arg of p.arguments) if (arg.required && !a[arg.name]) throw new Error(`Prompt '${p.name}' needs argument '${arg.name}'.`);
    return { description: p.description, messages: [{ role: "user", content: { type: "text", text: p.build(a) } }] };
  });

  LIVE_SERVERS.add(server);
  server.onclose = () => LIVE_SERVERS.delete(server);
  return server;
}

// ---------------------------------------------------------------------------
// Config hot reload
// ---------------------------------------------------------------------------
function applySettings(next: ServerSettings): void {
  const prev = SETTINGS;
  SETTINGS = next;
  PROFILE_CACHE.clear();
  CREDENTIAL_CACHE.clear();
  // Pools of connections whose definition changed (or that were removed) are
  // closed; untouched connections keep their pools.
  for (const key of [...POOLS.keys()]) {
    const name = key.split("|")[0].split("#")[0];
    const before = JSON.stringify(prev?.connections?.[name] ?? null);
    const after = JSON.stringify(next.connections?.[name] ?? null);
    if (before !== after) discardPool(key, "configuration changed", null);
  }
}

function reloadSettings(reason: string): boolean {
  try {
    const loaded = loadSettings(SETTINGS_SOURCE.cli, process.env);
    const previous = SETTINGS;
    SETTINGS = loaded.settings;
    const customErrors = validateCustomTools();
    if (customErrors.length > 0) {
      SETTINGS = previous;
      throw new Error(customErrors.join("; "));
    }
    SETTINGS = previous;
    applySettings(loaded.settings);
    for (const w of loaded.warnings) console.error(`[mssql-mcp] WARNING: ${w}`);
    console.error(`[mssql-mcp] configuration reloaded (${reason})`);
    auditLog({ event: "config-reload", reason });
    for (const s of LIVE_SERVERS) {
      s.sendToolListChanged().catch(() => {});
      s.sendResourceListChanged().catch(() => {});
      s.sendPromptListChanged().catch(() => {});
    }
    return true;
  } catch (err) {
    console.error(`[mssql-mcp] configuration reload FAILED, keeping the previous configuration: ${(err as Error).message}`);
    auditLog({ event: "config-reload-failed", reason, error: (err as Error).message });
    return false;
  }
}

function watchConfigFile(file: string): void {
  let timer: NodeJS.Timeout | null = null;
  fs.watchFile(file, { interval: 1000 }, (curr, prev) => {
    if (curr.mtimeMs === prev.mtimeMs) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => reloadSettings(`${path.basename(file)} changed`), 300);
  });
  console.error(`[mssql-mcp] watching ${file} for changes`);
}

// ---------------------------------------------------------------------------
// Status for the web UI and /healthz
// ---------------------------------------------------------------------------
function runtimeStatus(identity: Identity) {
  return {
    version: packageVersion(),
    transport: settings().transport,
    role: identity.role,
    user: identity.user,
    defaultConnection: settings().defaultConnection,
    connections: visibleConnections(identity).map((c) => describeProfile(resolveProfile(c, identity))),
    pools: [...POOLS.entries()].map(([key, e]) => ({
      key: key.replace(/#obo:[^|]+/, "#obo"),
      connected: Boolean(e.pool?.connected),
      size: (e.pool as unknown as { size?: number } | null)?.size ?? 0,
      available: (e.pool as unknown as { available?: number } | null)?.available ?? 0,
      lastUsed: new Date(e.lastUsed).toISOString(),
    })),
    tools: listToolsFor(identity).map((t) => t.name),
    jobs: [...JOBS.values()].filter((j) => j.status === "running").length,
    liveSessions: LIVE_SERVERS.size,
  };
}

function recentAudit(identity: Identity, limit = 100): Array<Record<string, unknown>> {
  // Non-admin callers only see their own entries.
  const all = RECENT_AUDIT.slice(-limit);
  return identity.role === "admin" || identity.transport === "stdio" ? all : all.filter((e) => e.principal === callerKeyOf(identity) || (!e.principal && !identity.principal && e.user === identity.user));
}

// Main server setup
async function checkConnections(): Promise<boolean> {
  let ok = true;
  for (const name of connectionNames()) {
    const identity: Identity = { ...STDIO_IDENTITY, role: settings().role ?? null };
    try {
      const profile = resolveProfile(name, identity);
      if (profile.conn.auth?.type === "entra-obo") {
        process.stdout.write(`- ${name}: skipped (entra-obo needs an HTTP caller's token)\n`);
        continue;
      }
      const row = await callContext.run({ profile, database: null, identity }, async () => {
        const r = await (await getPool()).request().query("SELECT @@SERVERNAME AS server, DB_NAME() AS db, SUSER_SNAME() AS login, CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(30)) AS version");
        return { ...r.recordset[0], warning: await privilegedLoginWarning().catch(() => null) };
      });
      process.stdout.write(`- ${name}: OK  server=${row.server} db=${row.db} login=${row.login} version=${row.version} mode=${profile.readOnly ? "read-only" : "write"}\n`);
      if (row.warning) process.stdout.write(`  WARNING: ${row.warning}\n`);
    } catch (err) {
      ok = false;
      process.stdout.write(`- ${name}: FAILED  ${describeError(err)}\n`);
    }
  }
  await closeAllPools();
  return ok;
}

async function main() {
  let cli: CliOptions;
  try {
    cli = parseCli(process.argv.slice(2));
  } catch (err) {
    console.error(`mssql-mcp-server: ${(err as Error).message}\n\n${HELP_TEXT}`);
    process.exit(2);
  }
  if (cli.help) {
    process.stdout.write(HELP_TEXT);
    process.exit(0);
  }
  if (cli.version) {
    process.stdout.write(`${packageVersion()}\n`);
    process.exit(0);
  }
  if (cli.envFile) loadEnvFile(cli.envFile);

  const loaded = loadSettings(cli, process.env);
  SETTINGS = loaded.settings;
  SETTINGS_SOURCE = { configPath: loaded.configPath, cli };
  for (const w of loaded.warnings) console.error(`[mssql-mcp] WARNING: ${w}`);
  const customErrors = validateCustomTools();
  if (customErrors.length > 0) throw new Error(`Invalid custom tools:\n  - ${customErrors.join("\n  - ")}`);
  if (loaded.configPath) console.error(`[mssql-mcp] Loaded configuration from ${loaded.configPath}`);

  if (cli.printConfig) {
    process.stdout.write(JSON.stringify(redactSettings(SETTINGS), null, 2) + "\n");
    process.exit(0);
  }
  if (cli.checkConfig) {
    const ok = await checkConnections();
    process.exit(ok ? 0 : 1);
  }
  if (cli.watchConfig) {
    if (loaded.configPath) watchConfigFile(loaded.configPath);
    else console.error("[mssql-mcp] WARNING: --watch-config given but no config file is in use; nothing to watch.");
  }

  if (SETTINGS.transport === "http") {
    const { startHttpServer } = await import("./http.js");
    await startHttpServer({
      settings,
      version: packageVersion(),
      createMcpServer,
      runtimeStatus,
      recentAudit,
      listTools: listToolsFor,
      callTool: (identity, name, args) => dispatchToolCall(name, args, identity, {}, undefined),
      gauges: () => [
        { name: "mssql_mcp_pools_open", help: "Open connection pools.", value: POOLS.size },
        { name: "mssql_mcp_sessions", help: "Live MCP sessions.", value: LIVE_SERVERS.size },
        { name: "mssql_mcp_jobs_running", help: "Running background jobs.", value: [...JOBS.values()].filter((j) => j.status === "running").length },
      ],
    });
    return;
  }

  const identity: Identity = { ...STDIO_IDENTITY, role: SETTINGS.role ?? null };
  const defaultProfile = resolveProfile(SETTINGS.defaultConnection ?? "default", identity);
  const server = createMcpServer(identity);
  await server.connect(new StdioServerTransport());

  const { host, instance } = splitServerAndInstance(defaultProfile.conn.server);
  console.error(
    `MS SQL Server MCP Server running on stdio (mode: ${defaultProfile.readOnly ? "READ-ONLY" : "WRITE"}, server: ${host ?? (defaultProfile.conn.connectionString ? "(connection string)" : "localhost")}${instance ? `\\${instance}` : ""}, database: ${defaultProfile.conn.database || "(default)"}${connectionNames().length > 1 ? `, connections: ${connectionNames().join(", ")}` : ""}${identity.role ? `, role: ${identity.role}` : ""})`
  );

  if (!defaultProfile.conn.database && !defaultProfile.conn.connectionString) {
    // Without an explicit database the login lands in its default one (usually
    // master). That still connects, so the mistake is otherwise silent — and
    // every schema/storage tool would then report on the wrong database.
    console.error(
      "[mssql-mcp] WARNING: MSSQL_DATABASE is not set. Connecting to the login's default database " +
        "(typically master). Set MSSQL_DATABASE to the database you meant to query."
    );
  }
}

// Cleanup on exit
async function shutdown(): Promise<void> {
  await closeAllPools().catch(() => {});
  process.exit(0);
}
process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());

main().catch((error) => {
  console.error("Fatal error:", error instanceof Error ? error.message : error);
  process.exit(1);
});
