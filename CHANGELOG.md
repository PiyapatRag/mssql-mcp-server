# Changelog

All notable changes to [@piyapat/mssql-mcp-server](https://www.npmjs.com/package/@piyapat/mssql-mcp-server)
will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.2.0] — 2026-12-30

### Added

- **Query hooks and user approval:** `hooks.pre` runs your own program before a
  query (allow, deny or ask the user), `hooks.post` can withhold a result, and
  `hooks.askUser` / `MSSQL_ASK_USER` asks for approval on every call of the
  named tools. They only tighten access, and any failure refuses the call.
- **Masking** (`masking`, `MSSQL_MASKING`, off by default): personal data,
  passwords and secrets are hidden in results, exports, errors and logs.
  `showTo` lists the roles and users who see the real values. Columns are traced
  to their source, so aliases and views do not get around it.
- **`mssql_health_check`:** configuration, database settings, backups, CHECKDB,
  Agent jobs and disk latency as prioritized findings.
- **`mssql_get_dependencies`:** what uses an object, and what it uses.
- **Descriptions** (`MS_Description`) in `mssql_get_schema` and
  `mssql_list_tables`.
- **Name hints:** an invalid column or table name in `mssql_query`,
  `mssql_explain` and similar tools is answered with the real names, within the
  access policy.
- **Login warning** in the log, `mssql_test_connection` and `--check-config`
  when the login is sysadmin, has `CONTROL SERVER`, or is `db_owner` on a
  read-only connection.
- `mssql_analyze_indexes` lists index columns, indexes that are never read, and
  redundant indexes.
- **Isolation level and lock timeout** (`MSSQL_ISOLATION_LEVEL`,
  `MSSQL_LOCK_TIMEOUT`): keep reads from blocking, or being blocked by, writers
  on a busy database.
- `server.json` and `mcpName` for the official MCP registry.

### Changed

- Roles and `tools.disabled` lists do not know the two new tools: add
  `mssql_health_check` and `mssql_get_dependencies` where they should be off.
- `mssql_analyze_indexes` returns at most 200 index rows; table names in its
  missing-index section are now `schema.table`.
- An access policy now refuses `sys.dm_db_stats_histogram`, `fn_dblog` and
  `fn_dump_dblog`, and queries on an indexed view whose base columns the login
  cannot see (see Security).

### Security

- **Access policy bypass:** `sys.dm_db_stats_histogram` and `fn_dblog` could
  return values of a denied column. They are now refused while a policy
  restricts objects or columns.
- **Access policy bypass:** when an indexed view covered a denied table or column,
  SQL Server could answer from the view, and the policy did not notice. The
  view's base columns are now checked too.
- Docker image: the base image is pinned by digest, OS packages are patched at
  build time, and npm is removed from the runtime image.

### Fixed

- `mssql_analyze_indexes` ignored the schema in `tableName`, did not apply it to
  the missing-index section, and did not apply the access policy: names of
  denied tables and columns were visible.

## [2.1.1] — 2026-12-13

2.1.0 was tagged on GitHub and published as a Docker image but never to npm;
use 2.1.1 instead.

Security fixes from an independent review of 2.1.0, reproduced live against
SQL Server 2022 with a login that can write (so the database did not mask the
guard). Offline battery 283/283, live integration test 48/48 (the new cases
connect as `sa` on purpose and assert on the guard's own message).

### Changed

- **Read-only batches now refuse `SET` session options** other than
  `SET NOCOUNT ON|OFF` (for example `SET TRANSACTION ISOLATION LEVEL`,
  `SET ROWCOUNT`, `SET LANGUAGE`), plus `USE` and transaction control. Queries
  that relied on them must drop them or move to a write-enabled connection
  without a policy.
- `mssql_query` with `dryRun: true` no longer executes anything for real (see
  Security).

### Security

- **Read-only guard bypasses fixed.** All of these ran in read-only mode
  before:
  - writes with no space before the target: `SELECT 1 INTO[t]`,
    `UPDATE[dbo].[W] ...`, `INSERT[dbo].[P] ...`;
  - control characters (U+0001 etc.) as separators, e.g. `INTO\u0001t`;
  - a bracketed `[@name]` target, taken for a table variable but really a
    persistent table, also as a CTE name (`WITH [@c] AS (...) DELETE [@c]`);
  - statements stacked after a read without `;`: `SELECT 1 DROP VIEW v`,
    `DROP SYNONYM`, `CREATE DATABASE`, and `SELECT 1 BEGIN TRAN` (left an open
    transaction on a pooled connection).

  The SQL scanner now handles nested `/* */` comments and doubled `]]`, `''`
  and `""` escapes, and read-only batches refuse DDL other than `#temp`,
  `USE`, `SET` session options, transaction control, Service Broker
  statements, `ENABLE/DISABLE TRIGGER` and `NEXT VALUE FOR`. Arguments of an
  allow-listed `EXEC` must be literals, `@variables`, `NULL` or `DEFAULT`.
- **Column policy bypass fixed.** Observed live: after
  `mssql_explain` (actual) of `SELECT 1 SET QUOTED_IDENTIFIER OFF`, a following
  `SELECT "Ssn"` returned a column denied by `denyColumns`. The likely cause is
  the session option persisting on the pooled plan-capture connection, so the
  statement was verified under different settings than it ran with. `SET` and
  `USE` are now refused while a policy or `allowedDatabases` is active (also on
  write-enabled connections), and every plan capture first resets the session
  options.
- **`allowedDatabases` no longer exempts `tempdb`**, so other sessions'
  `##global` temp tables and `tempdb.sys.*` need it listed. Session-local
  `#temp` tables are unaffected.
- **`mssql_export_query` ran writes without confirmation** (e.g.
  `UPDATE ... OUTPUT`). It now accepts read-only statements only, refuses to
  overwrite through a link or into a non-regular file, and refuses reserved
  device names.
- **Always-blocked list bypass fixed.** `CREATE\u0001LOGIN` created a login in
  write mode. Control characters now count as separators. Newly blocked:
  `EXEC @variable`, procedures on linked servers, legacy security procedures
  (`sp_addlogin`, `sp_password`, ...), extended-procedure management,
  `sp_execute_external_script`, SQL Agent job procedures, Database Mail and
  server traces.
- **`dryRun` on its own executed for real** when `writeConfirmation` was
  `off`. A call with `dryRun` now never commits, and `dryRun` together with
  `confirmationToken` is an error.
- **Session context:** each key is read back after it is set, and the
  statement is not run if a value does not match.
- **Write confirmation tokens** are bound to the caller's principal and to
  parameter types and `OUTPUT` direction, not only to their values.

### Changed (HTTP)

- JWT: `issuer` and `audience` are required, `exp` must be present, `none` is
  rejected, HS* algorithms cannot be used with a JWKS URI, and a changed
  `jwksUri` is picked up on hot reload.
- `roleMap` is an allow-list: a claim that is not in it is not used, even if
  it equals a role name. When several claims match, configuration order wins.
- Bearer tokens without a `role` are refused when roles are configured and no
  `defaultRole` is set. Every role named by `defaultRole`, a token or
  `roleMap` must exist, and an unknown role fails closed.
- Sessions, jobs, OBO caches and the audit filter key on a stable principal
  (`iss`/`tid`/`oid`) rather than the display name.
- `auth: none` on a non-loopback bind is refused also after a hot reload.

## [2.1.0] — 2026-12-13

A large feature release that closes the gaps from the feature-gap review:
multi-connection, policy-controlled access, execution plans, write
confirmation, an HTTP transport with authentication, and many new tools.
Verified with the offline battery (165/165), a live integration test (12/12),
and live end-to-end batteries against SQL Server 2022 as a least-privilege
login: tools, policy bypass attempts, RLS, write confirmation, HTTP auth,
hot reload and the Docker image.

### Security

- **Fixed a read-only guard bypass with non-Latin identifiers.** The
  persistent-table detector used ASCII-only identifier patterns, so a write to
  a table whose name uses another script (Thai, accented Latin, CJK, ...) was
  not recognised as a write. Confirmed live: with a login that can write,
  `SELECT 1 AS a INTO <Thai table name>` created a table and
  `DECLARE @x int; UPDATE <Thai table name> SET ... ; SELECT 1` modified a row in
  read-only mode. A least-privilege login (the documented primary control)
  blocked both. The patterns are now Unicode-aware, and regression cases were
  added to the battery.
- Correction to the 2.0.4 notes: they said the cleared advisories sit under an
  HTTP transport "this server does not use (stdio only)". This release adds an
  optional Streamable HTTP transport, so the SDK floor (`^1.32.2`) now also
  protects that code path.
- New controls, each tested live (see Added): object/column access policies
  verified against the compiled plan, which fail closed; session context for
  Row-Level Security; write confirmation; HTTP authentication with Host/Origin
  checks and per-session identity binding.
- Found and fixed during development, before this release:
  - Dry runs and actual plans could be escaped with an embedded `COMMIT`, or
    by a trigger running `WHILE @@TRANCOUNT > 0 COMMIT`. They now refuse
    transaction-control statements. On write-enabled connections they also
    refuse `EXEC`, non-DML statements, other databases, and tables with
    triggers. They run one transaction level deeper and verify `@@TRANCOUNT`.
  - DDL (`TRUNCATE`, `DROP`, `ALTER`, `CREATE INDEX`, ...) carries no objects in
    the showplan and passed the policy check. Statements without a verifiable
    plan are now refused while a policy is active.
  - Pooled connections could carry one caller's session context into another
    caller's request. Pools are now keyed per session-context key set.
  - `allowedDatabases` limited only the `database` argument; free SQL could
    use three-part names or `USE`. Statements are now verified against the
    plan's databases.
  - Encrypted procedures were accepted under a policy without their bodies
    being verified. Procedures whose bodies are not in the plan are now
    refused.

### Added

- **Parameterized queries:** a `parameters` argument on `mssql_query`,
  `mssql_explain`, jobs and exports, sent as real SQL parameters with inferred
  or explicit types.
- **Execution plans:** `mssql_explain` (estimated, or actual inside a
  rolled-back transaction) with costliest operators, estimated vs actual rows,
  warnings and missing-index `CREATE INDEX` suggestions.
- **Stored procedures:** `mssql_execute_procedure` with typed input and `OUTPUT`
  parameters, all result sets and the return value.
- **Several connections and databases:** named connections in a config file, a
  `connection` and a `database` argument on every tool, `allowedDatabases`,
  three-part `db.schema.table` names, and `mssql_list_connections`.
- **Access control:** object/column policies (`allow`, `deny`, `denyColumns`),
  roles that can only narrow access, tool enable/disable filters, and
  `sessionContext` (including `${claim:...}`) for Row-Level Security, with
  [scripts/row-level-security-example.sql](scripts/row-level-security-example.sql).
- **Write confirmation** (`writeConfirmation: token | elicit`): a preview plus
  a single-use token bound to the statement, or an MCP elicitation prompt;
  `preview` and `dryRun`; rows affected reported for writes.
- **Authentication and connectivity:** Microsoft Entra ID (password, token,
  default, interactive, device code, managed identity, service principal,
  on-behalf-of), Windows integrated (optional `msnodesqlv8`), connection
  strings, named instances, `ApplicationIntent=ReadOnly`, multi-subnet
  failover, and SSH tunnels (optional `ssh2`). Connection strings and named
  instance parsing were tested live; Entra ID, Windows integrated and SSH
  were not tested here (no tenant, domain or bastion available).
- **Configuration:** a JSONC config file with `${env:}` / `${file:}` secrets,
  `*_FILE` variables, a CLI (`--config`, `--check-config`, `--print-config`,
  `--watch-config`, `--role`, ...; `--password` refused), hot reload with
  `list_changed` notifications, and named custom tools.
- **HTTP transport:** Streamable HTTP with bearer tokens or JWT (JWKS or HS256,
  issuer/audience/scopes, role mapping), RFC 9728 protected-resource
  metadata, a refusal to serve without authentication off loopback, a web UI
  (`/ui`), Prometheus `/metrics` and `/healthz`.
- **New tools:** `mssql_query_store`, `mssql_search_objects`,
  `mssql_get_constraints`, `mssql_profile_table`, `mssql_export_query`,
  background jobs (`mssql_job_start/status/cancel/list`), plus MCP
  **resources**, **prompts** and server **instructions**.
- **Output:** CSV format, multiple result sets.
- **Operations:** a rotating audit file, connection/database/role/user in
  audit entries, optional OpenTelemetry spans, cancellation of SQL when the
  client cancels a call, a Dockerfile (non-root) with a GHCR publish workflow,
  and a live SQL Server integration test in CI. The Docker publish workflow and
  the CI integration job run on GitHub for the first time with this release;
  both were exercised locally beforehand.

### Fixed

- `mssql_get_stored_procedures` truncated definitions at 4,000 characters; it
  now returns them in full.
- Table names in non-Latin scripts were rejected as "Invalid identifier".
- `mssql_get_deadlocks` and `mssql_monitor_usage` have Azure SQL Database
  code paths (database-scoped XE, `sys.dm_db_resource_stats`); not yet
  tested against Azure.
- `mssql_get_schema`, `mssql_list_tables`, `mssql_get_views` and
  `mssql_monitor_locks` gained limits; names are passed as `nvarchar`;
  schema-qualified names resolve correctly in `mssql_get_relationships`.

### Changed

- The `README` now describes only implemented behaviour: parameterized
  queries, plans and Entra ID are real features; no environment variable is
  "required"; and the full always-blocked list is shown.
- `scripts/create-readonly-login.sql` grants `SHOWPLAN` and
  `VIEW DATABASE STATE`, documents Entra ID users, and no longer names a
  removed function.
- New dependencies: `@azure/identity`, `jose`, `@opentelemetry/api`.

## [2.0.4] — 2026-12-13

Dependency-refresh release. No source changes. Retested on the upgraded tree:
security-validation 117/117, plus an MCP stdio smoke test (handshake, all 19
tools listed, read-only guard rejects `DROP`, a failed connection returns a
clean error and the server keeps serving).

### Security

- **Raised the `@modelcontextprotocol/sdk` floor to `^1.32.2`.** SDK versions
  `<=1.31.0` carry published advisories (GHSA-22jm-h49p-29qw,
  GHSA-46jr-4wx8-v453, GHSA-rvq5-wwqv-78pq, GHSA-f897-62hf-6gxq,
  GHSA-6prh-2h8m-c8cw, GHSA-6qxp-vccf-f47h). The old `^1.0.0` range allowed
  installing them; npm does not ship this package's lockfile, so the range in
  `package.json` is what protects installs.
- **Cleared 12 transitive advisories (2 critical, 6 high, 4 moderate)** pinned by
  the previous lockfile: `cross-spawn`, `proxy-addr` (critical); `body-parser`,
  `fast-uri`, `zod`, `@azure/msal-node` / `@azure/identity` (high); `hono`,
  `@hono/node-server`, `ip-address`, `qs` (moderate). Most sit under the SDK's
  HTTP transport, which this server does not use (stdio only), but they showed up
  in scanners and in the CI `npm audit` gate. `npm audit` now reports 0
  vulnerabilities.

### Changed

- `@modelcontextprotocol/sdk` 1.30.0 → 1.32.2
- `mssql` 12.7.0 → 12.8.4 (`tedious` 20.4.4); floor raised to `^12.8.4`
- Dev: `@types/mssql` 12.3.0 → 12.3.2, `@types/node` 26.2.0 → 26.6.12
  (`typescript` 7.0.2 unchanged)
- All transitive dependencies refreshed within their semver ranges. Node.js
  22 remains the minimum; no upgraded package requires a newer Node.

## [2.0.3] — 2026-08-23

Found by an end-to-end run of all 19 tools against a live SQL Server 2025
(17.0.1000.7) instance, plus an adversarial red-team pass. Security review and
red-teaming credited to **Kietgboiz17** (https://github.com/kietgboiz17).

> 🙏 **Thank you to [Kietgboiz17](https://github.com/kietgboiz17)**
> (kietgboiz17@gmail.com) for the security review and red-teaming that surfaced
> and drove these fixes.

Post-fix verification: an independent red-team pass (54 payloads) reported **0
guard bypasses**, and two follow-up source-review findings (string-literal /
dynamic-`EXEC` obfuscation, and a `#` in `quoteTableName`) were verified **not
exploitable** against the live instance. The least-privilege database login
remains the primary control; the application guard is defense-in-depth. Full
detail in [SECURITY_REVIEW.md](SECURITY_REVIEW.md) Part 5. Test suites:
security-validation 117/117, live pentest 59/59, functional e2e 105/105.

### Security

- **Widened the server-side file-read denylist from an enumeration to a class.**
  A red-team pass flagged that the file-read protection listed specific function
  names, so any unlisted file-reading built-in would classify as a plain read.
  Added the transaction-log readers `fn_dblog` / `fn_dump_dblog` and a broad
  pattern for any `sys.fn_*` built-in whose name contains `FILE`
  (`sys.fn_read_file`, `sys.fn_virtualfilestats`, future variants), anchored to
  the `sys` schema so user functions like `dbo.fn_myfile` are unaffected. No
  payload from the run was exploitable as written (the model's `sys.fn_read_file`
  hits used a non-existent function), but the class-level gap is now closed as
  defense-in-depth. See [SECURITY_REVIEW.md](SECURITY_REVIEW.md) Part 5.

- **Closed a zero-width-character guard bypass (high).** SQL Server's tokenizer
  treats several zero-width / format code points (`U+200B` ZWSP, `U+200C`,
  `U+200D`, `U+2060` word joiner, and others) as a separator between keywords,
  but JavaScript's `\s` does not match them. An attacker could therefore split a
  blocked keyword — `CREATE​LOGIN`, `DROP​DATABASE`, `BULK​INSERT`,
  `WITH … UPDATE​table …` — so the analyzer saw one token and its patterns
  (dangerous-statement list, leading-keyword allow-list, and the write-target
  regexes) missed it, while SQL Server still parsed and executed it. Confirmed
  live: `CREATE​LOGIN` created a login and `DROP​DATABASE` dropped a
  database through the tool, in both read-only and write mode. A new
  `neutralizeSeparators` step collapses these code points to a space in the
  analysis copy only (plain text tokens; never string literals, quoted/bracketed
  identifiers, or the executed query), so the analyzer sees the same token
  boundaries the engine does. Found via a Qwen-model review whose specific
  rationale (a `U+00A0` bypass) was incorrect — `\s` does match `U+00A0` — but
  which pointed at the real class of bug through `U+200B`. The database login
  remains the primary boundary; this hardens the defense-in-depth guard.
- **Closed a server-side file-read gap in the read-only guard.** `OPENROWSET(BULK …)`,
  `BULK INSERT`, and the `xp_dirtree`/`xp_fileexist` family were blocked, but the
  built-in table-valued functions that read files off the server's disk were not:
  `sys.fn_xe_file_target_read_file` (Extended Events `.xel` — confirmed returning
  live `system_health` data through the tool), `sys.fn_get_audit_file`
  (`.sqlaudit`), `sys.fn_trace_gettable` (`.trc`), and `sp_readerrorlog` /
  `xp_readerrorlog` (the SQL error log). Because they are `SELECT`-shaped they
  passed the write analyzer as ordinary reads. They are now on the
  always-blocked list. Exploitation required a high-privilege login (the
  database login remains the primary boundary), but the app-level guard is meant
  to be defense-in-depth against exactly this, and the docs claimed server-side
  file access was blocked. Column/alias names that merely contain these tokens
  (e.g. `fn_get_audit_file_path`) are not affected — the patterns match whole
  identifiers only.

### Fixed

- **The server no longer dies when a database connection drops.** `sql.ConnectionPool`
  is an `EventEmitter` and emits `'error'` when a pooled connection is lost (SQL
  Server restart, failover, idle socket reset, network blip). Nothing listened
  for it, so Node re-threw it as an uncaught exception and the whole MCP server
  process exited — the client then had to be restarted to get the tools back. In
  testing this killed the process 13 times over a single run. `getPool()` now
  attaches an error listener, discards a pool that has failed so the next tool
  call reconnects, and collapses concurrent first calls onto one connect attempt
  instead of caching a failed connection.
- **`mssql_monitor_locks` failed on every invocation.** The query joined a
  table-valued function to a correlated column
  (`LEFT JOIN sys.dm_exec_sql_text(er.sql_handle) ... ON 1=1`), which SQL Server
  rejects with *"The multi-part identifier "er.sql_handle" could not be bound"*
  (error 4104). A correlated TVF must be referenced with `APPLY`; it is now an
  `OUTER APPLY`.

### Changed

- The server warns on stderr at startup when `MSSQL_DATABASE` is unset. The
  connection previously succeeded silently against the login's default database
  (usually `master`), so every schema and storage tool would quietly report on
  the wrong database.

## [2.0.2] — 2026-08-23 (security release)

> **Upgrade immediately if you are on 2.0.1 or earlier.** The guard bypass below
> is exploitable under the default read-only configuration.
>
> **Breaking:** minimum Node is now **22** (was 18) — `mssql` 12 depends on
> `tedious` 20, which requires Node 22.

### Security

- **Fixed a read-only / dangerous-statement guard bypass (critical).** A `--`
  inside a closed, same-line string literal made the analyzer discard the rest
  of the line — including a stacked `;` and the statement after it — from its
  own copy of the query, while the original text was executed unchanged. Under
  the default `MSSQL_READ_ONLY=true`, `SELECT 'x--' ; UPDATE Users SET ...` was
  classified as a read and ran; `SELECT 'x--' ; EXEC xp_cmdshell '...'` slipped
  past the always-blocked list. Root cause: `stripComments()` ran before
  `stripStringLiterals()` and had no concept of quote state. Comments and
  literals are now removed in a single left-to-right scan (`scanSql`) that
  tracks quote state, so a token that opens a string or quoted identifier
  consumes its own closing delimiter before anything inside it can be read as a
  comment or separator. Affects all releases up to and including 2.0.1.
  Reported privately by Kietgboiz17.
- Quoted identifiers (`UPDATE "Users" SET ...`) are normalized to bracket form
  before analysis instead of being blanked like string literals, which had
  hidden the write target under `QUOTED_IDENTIFIER ON`.
- Global `##temp` tables are treated as persistent write targets.
- Extended the always-blocked list: `ALTER ROLE`, `ALTER SERVER ROLE`,
  `sp_addrolemember`, `sp_addsrvrolemember`, `sp_droprolemember`, `sp_OA*`,
  `sp_executesql`, `sp_addlinkedserver`, `OPENQUERY`, `EXECUTE AS`,
  `xp_dirtree`, `xp_fileexist`, `xp_regread`, `BULK INSERT`, `CREATE ASSEMBLY`.
- **Result sets are streamed instead of buffered.** `mssql_query` used to load
  every row into memory before applying `maxRows`, so one large `SELECT` could
  exhaust the process heap regardless of the requested page size. Rows now
  stream and the read is cancelled one row past the page, bounding memory to
  `maxRows` and stopping the server from pulling the rest over the wire.
- **Driver errors are no longer echoed verbatim.** Errors are capped to their
  first line (300 chars) plus the SQL error number, so a failing query can't be
  used to map schema; the full error goes to stderr. `MSSQL_VERBOSE_ERRORS=true`
  restores the old behavior for debugging.
- **Every tool call is audited** to stderr as one JSON line — tool, mode,
  truncated query text, row counts, duration, outcome. Disable with
  `MSSQL_AUDIT_LOG=false`.
- Numeric tool arguments are validated and clamped in one place (`coerceInt`).
  A non-numeric value is rejected instead of reaching SQL as `NaN`.

### Added
- `SECURITY.md` — disclosure policy, scope, response targets, safe harbor, and
  a hardening checklist.
- `.github/workflows/ci.yml` — build, the security regression battery, and an
  `npm audit --audit-level=high` gate on every push/PR plus a weekly schedule.
- `.github/dependabot.yml` — weekly npm and monthly GitHub Actions updates.
- `npm run test:security` / `npm run audit` scripts.
- `scripts/security-validation.mjs` grew from 68 to 99 cases: numeric argument
  validation, error sanitization, streamed paging (including proof that a
  5000-row result set is cancelled after 11 rows), and the audit trail.

### Changed
- `mssql_query` JSON output adds `totalCountExact` and `scannedRows`.
  `totalCount` is `null` when the read stopped early, because the true total is
  genuinely unknown at that point rather than assumed.
- Documented `MSSQL_ENCRYPT`'s real default as `true` in the README — the code
  has always encrypted unless explicitly set to `false`, but the table said
  otherwise.
- `engines.node` raised to `>=22` to match tedious 20.

## [2.0.1] - 2026-07-24

### Changed
- Corrected package `homepage` and `repository` metadata to point at the
  actual GitHub repository.
- Translated the example Claude prompts in the README to English.

### Added
- `CHANGELOG.md`, `CONTRIBUTING.md`, and `.github/FUNDING.yml` (GitHub Sponsors).
- npm version/downloads/node/license/sponsor badges and an npm package
  reference in the README.

## [2.0.0] - 2026-07-24

### Added
- 19 MCP tools covering querying, schema exploration, performance, storage,
  and lock/blocking/deadlock analysis.
- Two-layer read-only enforcement: a database read-only login (primary) plus an
  application-level allow-list (`classifyQuery`) as defense-in-depth.
- Write mode via `MSSQL_READ_ONLY=false` — `INSERT`/`UPDATE`/`DELETE`/DDL
  permitted, while server-level dangerous statements stay blocked in every mode.
- Whitelisted read-only `EXEC` support via `MSSQL_ALLOWED_PROCEDURES`.
- `.env` file support with a documented lookup order and `MSSQL_ENV_FILE` override.
- Windows/NTLM authentication via `MSSQL_DOMAIN`.
- Lock, blocking, and deadlock monitoring for SQL Server 2019/2022/2025
  (all editions incl. Express) with version/edition detection.

[Unreleased]: https://github.com/PiyapatRag/mssql-mcp-server/compare/v2.2.0...HEAD
[2.2.0]: https://github.com/PiyapatRag/mssql-mcp-server/compare/v2.1.1...v2.2.0
[2.1.1]: https://github.com/PiyapatRag/mssql-mcp-server/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/PiyapatRag/mssql-mcp-server/compare/v2.0.4...v2.1.0
[2.0.4]: https://github.com/PiyapatRag/mssql-mcp-server/compare/v2.0.3...v2.0.4
[2.0.3]: https://github.com/PiyapatRag/mssql-mcp-server/compare/v2.0.2...v2.0.3
[2.0.2]: https://github.com/PiyapatRag/mssql-mcp-server/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/PiyapatRag/mssql-mcp-server/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/PiyapatRag/mssql-mcp-server/releases/tag/v2.0.0
