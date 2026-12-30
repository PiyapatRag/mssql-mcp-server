# MS SQL Server MCP Server

[![npm version](https://img.shields.io/npm/v/@piyapat/mssql-mcp-server.svg)](https://www.npmjs.com/package/@piyapat/mssql-mcp-server)
[![npm downloads](https://img.shields.io/npm/dm/@piyapat/mssql-mcp-server.svg)](https://www.npmjs.com/package/@piyapat/mssql-mcp-server)
[![node](https://img.shields.io/node/v/@piyapat/mssql-mcp-server.svg)](https://nodejs.org)
[![license](https://img.shields.io/npm/l/@piyapat/mssql-mcp-server.svg)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-ff69b4)](https://github.com/sponsors/PiyapatRag)

A security-first Model Context Protocol (MCP) server for Microsoft SQL Server.
It lets an AI assistant explore schemas, run guarded queries, read execution
plans and diagnose performance problems, while keeping writes, data exposure
and server-level operations under your control.

📦 **npm:** [@piyapat/mssql-mcp-server](https://www.npmjs.com/package/@piyapat/mssql-mcp-server)

- **Read-only by default**, enforced twice: a least-privilege login plus a statement guard.
- **Parameterized queries**, estimated and actual **execution plans**, typed **stored-procedure calls** with OUTPUT parameters.
- **Several connections and databases** in one server, with database allow-lists.
- **Access policies** on tables and columns, verified against SQL Server's own compiled plan, and **Row-Level Security** through session context.
- **Write confirmation** with a preview: a single-use token, or a prompt the user approves in the client (MCP elicitation).
- **Query hooks**: your own script can allow, deny or ask the user before a query runs, and withhold a result afterwards.
- **Masking**: personal data, passwords and secrets are hidden in results and logs, except for the roles and users you list.
- **33 tools**, including a server health check, dependency lookup, Query Store analysis, blocking and deadlock diagnosis, table profiling, background jobs and file export, plus MCP **resources** and **prompts**.
- **stdio or Streamable HTTP**, with bearer-token or JWT (OAuth / Entra ID) authentication, roles, a web UI and Prometheus metrics.
- **Entra ID, Windows, named instances, connection strings, SSH tunnels**, and Always On read-intent routing.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Client setup](#client-setup)
- [Configuration](#configuration)
- [Modes and access control](#modes-and-access-control)
- [Tools](#tools)
- [Resources and prompts](#resources-and-prompts)
- [HTTP transport](#http-transport)
- [Docker](#docker)
- [Observability](#observability)
- [Security setup](#security-setup)
- [Limitations](#limitations)
- [Development](#development)
- [Troubleshooting](#troubleshooting)

## Requirements

- **Node.js 22 or newer** (`mssql` 12 uses `tedious` 20, which requires Node 22).
- **SQL Server 2019 (15.x), 2022 (16.x) or 2025 (17.x)**, all editions including
  Express, and **Azure SQL Managed Instance**. SQL Server 2016/2017 mostly work
  but are best-effort. **Azure SQL Database** works for the query, schema, plan
  and Query Store tools; server-scoped monitoring has a narrower scope there
  (see the [compatibility table](#version-and-edition-compatibility)).

Optional packages, loaded only when the feature is used:

| Feature | Install |
| --- | --- |
| Windows integrated authentication (`auth: windows`) | `npm install msnodesqlv8` (Windows) |
| SSH tunnel (`ssh` / `MSSQL_SSH_*`) | `npm install ssh2` |
| OpenTelemetry tracing (`MSSQL_OTEL_TRACING=true`) | an OpenTelemetry SDK that registers a global tracer |

## Quick start

```bash
MSSQL_SERVER=localhost \
MSSQL_DATABASE=mydb \
MSSQL_USER=mcp_readonly \
MSSQL_PASSWORD='...' \
npx -y @piyapat/mssql-mcp-server
```

Other ways to run it:

```bash
npm install -g @piyapat/mssql-mcp-server && mssql-mcp-server     # global install
docker build -t mssql-mcp-server . && docker run -i --rm -e MSSQL_SERVER=... mssql-mcp-server   # see Docker
git clone https://github.com/PiyapatRag/mssql-mcp-server.git && cd mssql-mcp-server && npm install && npm start
```

Check a configuration without starting the server:

```bash
mssql-mcp-server --check-config     # connects to every configured connection and reports
mssql-mcp-server --print-config     # effective settings, secrets redacted
```

## Client setup

Every client starts the server as a local process (stdio). Put credentials in
the client's `env` block, in a `.env` file (see [Configuration](#configuration)),
or in a config file referenced by `MSSQL_CONFIG`. The examples use `npx`; with
a clone, use `"command": "node", "args": ["/path/to/build/index.js"]` instead.

**Claude Code**

```bash
claude mcp add mssql \
  -e MSSQL_SERVER=localhost -e MSSQL_DATABASE=mydb \
  -e MSSQL_USER=mcp_readonly -e MSSQL_PASSWORD_FILE=/secure/mssql.pw \
  -- npx -y @piyapat/mssql-mcp-server
```

**Claude Desktop**: `claude_desktop_config.json` (Windows `%APPDATA%\Claude\`, macOS `~/Library/Application Support/Claude/`)

```json
{
  "mcpServers": {
    "mssql": {
      "command": "npx",
      "args": ["-y", "@piyapat/mssql-mcp-server"],
      "env": { "MSSQL_ENV_FILE": "C:\\secure\\mssql.env" }
    }
  }
}
```

**Cursor** (`~/.cursor/mcp.json` or `.cursor/mcp.json`), **Windsurf**
(`~/.codeium/windsurf/mcp_config.json`) and **Gemini CLI**
(`~/.gemini/settings.json`) use the same `mcpServers` shape as Claude Desktop.

**VS Code** (`.vscode/mcp.json`)

```json
{
  "servers": {
    "mssql": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@piyapat/mssql-mcp-server"],
      "env": { "MSSQL_CONFIG": "${workspaceFolder}/mssql.config.jsonc" }
    }
  }
}
```

**Codex CLI** (`~/.codex/config.toml`)

```toml
[mcp_servers.mssql]
command = "npx"
args = ["-y", "@piyapat/mssql-mcp-server"]
env = { MSSQL_ENV_FILE = "/secure/mssql.env" }
```

**Continue** (`config.yaml`)

```yaml
mcpServers:
  - name: mssql
    command: npx
    args: ["-y", "@piyapat/mssql-mcp-server"]
    env:
      MSSQL_ENV_FILE: /secure/mssql.env
```

To share one server between several users or machines, run it over
[HTTP](#http-transport) and point the clients at its URL instead.

## Configuration

Settings come from three places, from simplest to most capable:

1. **Environment variables** (or a `.env` file) for a single connection.
2. **CLI flags** (`--help` lists them). Passwords are never accepted on the
   command line, because other users can read it in the process list.
3. **A config file** (`--config file.jsonc` or `MSSQL_CONFIG`) for several
   connections, roles, policies, custom tools and HTTP settings.

### `.env` file

```bash
cp .env.example .env    # then edit it
```

The server reads the first of: the path in `MSSQL_ENV_FILE` (or `--env-file`),
`.env` in the working directory, and `.env` next to `package.json`. Variables
already set in the environment win over the file. [.env.example](.env.example)
documents every variable.

### Environment variables

None of these is strictly required: the server starts without them and reports
connection problems on the first tool call. In practice you set the server,
database and credentials.

| Variable | Description | Default |
| --- | --- | --- |
| `MSSQL_SERVER` | Host or IP; `host\INSTANCE` for a named instance | `localhost` |
| `MSSQL_PORT` | TCP port (omit for a named instance) | `1433` |
| `MSSQL_INSTANCE` | Named instance (alternative to `host\INSTANCE`) | - |
| `MSSQL_DATABASE` | Default database | login's default |
| `MSSQL_USER` / `MSSQL_PASSWORD` | SQL login (or domain user with `MSSQL_DOMAIN`) | - |
| `MSSQL_CONNECTION_STRING` | Full connection string, e.g. `Server=tcp:host,1433;Database=db;User Id=u;Password=p;Encrypt=true`. `Authentication=Active Directory Default` etc. are understood | - |
| `MSSQL_AUTH` | `sql`, `ntlm`, `windows`, `entra-password`, `entra-token`, `entra-default`, `entra-interactive`, `entra-device-code`, `entra-managed-identity`, `entra-service-principal` | `sql` (`ntlm` with `MSSQL_DOMAIN`) |
| `MSSQL_DOMAIN` | Windows/NTLM domain | - |
| `MSSQL_TENANT_ID`, `MSSQL_CLIENT_ID`, `MSSQL_CLIENT_SECRET`, `MSSQL_CLIENT_CERTIFICATE_PATH`, `MSSQL_ACCESS_TOKEN` | Entra ID settings for the `entra-*` types | - |
| `MSSQL_ENCRYPT` | Encrypt the connection; only a literal `false` disables it | `true` |
| `MSSQL_TRUST_CERT` | Skip certificate validation; leave off in production | `false` |
| `MSSQL_APPLICATION_INTENT` | `ReadOnly` routes to an Always On readable secondary | `ReadWrite` |
| `MSSQL_MULTI_SUBNET_FAILOVER` | Faster failover for multi-subnet listeners | `false` |
| `MSSQL_READ_ONLY` | `false` enables write mode | `true` |
| `MSSQL_ALLOWED_PROCEDURES` | Procedures that may be executed, e.g. `dbo.GetReport,dbo.GetSummary`. Empty disables `EXEC` in read-only mode | - |
| `MSSQL_ALLOWED_DATABASES` | Databases the `database` argument may select | any |
| `MSSQL_ALLOW_OBJECTS` / `MSSQL_DENY_OBJECTS` / `MSSQL_DENY_COLUMNS` | [Access policy](#object-and-column-policies) patterns | - |
| `MSSQL_SESSION_CONTEXT` | JSON object set as session context on every batch ([RLS](#row-level-security)) | - |
| `MSSQL_WRITE_CONFIRMATION` | `off`, `token` or `elicit` ([write confirmation](#write-confirmation)) | `off` |
| `MSSQL_ASK_USER` | Tools that need the user's approval on every call, e.g. `mssql_query,mssql_export_query` ([hooks](#query-hooks-and-user-approval)) | - |
| `MSSQL_MASKING` | `true` hides personal data and secrets in results and logs ([masking](#masking-personal-data-and-secrets)) | `false` |
| `MSSQL_MASK_SHOW_PII` / `MSSQL_MASK_SHOW_SECRETS` | Who sees the real values, e.g. `role:hr,user:ann@corp.com` | nobody |
| `MSSQL_TOOLS_ENABLED` / `MSSQL_TOOLS_DISABLED` | Tool allow/deny lists (`*` wildcards) | all tools |
| `MSSQL_AUDIT_LOG` | Audit every call to stderr | `true` |
| `MSSQL_AUDIT_FILE`, `MSSQL_AUDIT_MAX_BYTES` | Also append the audit trail to a rotating file | - |
| `MSSQL_EXPORT_DIR`, `MSSQL_EXPORT_MAX_ROWS` | Enable `mssql_export_query` into this directory | disabled |
| `MSSQL_VERBOSE_ERRORS` | Return full driver errors (otherwise first line only) | `false` |
| `MSSQL_REQUEST_TIMEOUT`, `MSSQL_CONNECT_TIMEOUT`, `MSSQL_POOL_MAX`, `MSSQL_APP_NAME` | Driver tuning | `30000`, `15000`, `10`, `mssql-mcp-server` |
| `MSSQL_ISOLATION_LEVEL` | Isolation level applied to **every** query, to avoid impacting a busy database. `READ UNCOMMITTED` = never takes shared locks (but allows dirty reads); `SNAPSHOT` = consistent non-blocking reads without dirty reads (needs `ALLOW_SNAPSHOT_ISOLATION ON`). Also accepts `READ COMMITTED`, `REPEATABLE READ`, `SERIALIZABLE`. Not available with `windows` authentication. Config file: `isolationLevel` | `READ COMMITTED` |
| `MSSQL_LOCK_TIMEOUT` | Milliseconds a `mssql_query`, custom tool or `mssql_sample_data` statement waits for a lock before failing fast (`SET LOCK_TIMEOUT`) instead of hanging up to `MSSQL_REQUEST_TIMEOUT`. `0` = fail immediately, `-1` = wait forever. Config file: `lockTimeout` | wait forever |
| `MSSQL_SSH_HOST`, `_PORT`, `_USER`, `_KEY`, `_PASSPHRASE`, `_PASSWORD`, `_AGENT` | SSH tunnel to reach the server | - |
| `MSSQL_TRANSPORT`, `MSSQL_HTTP_*`, `MSSQL_OTEL_TRACING` | [HTTP transport](#http-transport) and [tracing](#observability) | `stdio` |
| `MSSQL_CONFIG`, `MSSQL_ENV_FILE`, `MSSQL_ROLE` | Config file, `.env` path, active role | - |

Secret variables (`MSSQL_PASSWORD`, `MSSQL_CONNECTION_STRING`,
`MSSQL_CLIENT_SECRET`, `MSSQL_ACCESS_TOKEN`, `MSSQL_SSH_PASSWORD`,
`MSSQL_SSH_PASSPHRASE`, `MSSQL_HTTP_TOKENS`, `MSSQL_HTTP_JWT_SECRET`) also
accept a `_FILE` variant that holds a path, for Docker and Kubernetes secrets.

### Config file

A JSON file that allows comments and trailing commas. A complete, annotated
example is in [examples/config.example.jsonc](examples/config.example.jsonc).
The essentials:

```jsonc
{
  "defaultConnection": "reporting",
  "connections": {
    "reporting": {
      "server": "sql01.example.com", "database": "Sales",
      "user": "mcp_readonly", "password": "${file:/run/secrets/mcp.pw}",
      "allowedDatabases": ["Sales", "Reference"],
      "policy": { "deny": ["hr.*"], "denyColumns": ["*.Ssn"] }
    },
    "ops": {
      "connectionString": "${env:OPS_CONNECTION_STRING}",
      "readOnly": false, "writeConfirmation": "elicit"
    }
  },
  "roles": { "analyst": { "connections": ["reporting"], "policy": { "allow": ["sales.*"] } } },
  "customTools": [
    { "name": "customer_orders", "description": "Orders of one customer",
      "sql": "SELECT TOP (50) * FROM sales.Orders WHERE CustomerId = @customerId",
      "parameters": [{ "name": "customerId", "type": "int", "required": true }] }
  ]
}
```

- **Secrets:** `${env:NAME}`, `${env:NAME:-default}` and `${file:path}` are
  resolved at load time. A missing variable or file is an error, never an empty
  string. `--print-config` shows the result with secrets redacted.
- **Several connections:** every tool gets a `connection` argument, and
  `mssql_list_connections` describes them. Each tool also takes a `database`
  argument, limited by `allowedDatabases`. A `db.schema.table` name routes to
  that database through the same check.
- **`allowedDatabases` also applies to free SQL.** Statements are verified
  against their compiled plan, like a [policy](#object-and-column-policies), so
  three-part names and `USE` cannot reach other databases. This needs
  `GRANT SHOWPLAN`, and statements without a verifiable plan, such as DDL, are
  refused. `tempdb` is not exempt: list it to allow `tempdb.sys.*` or other
  sessions' `##global` temp tables (your own `#temp` tables always work).
  `SET` session options and `USE` are refused while a policy or
  `allowedDatabases` is active.
- **Custom tools:** named, typed, parameterized SQL that appears in
  `tools/list` like a built-in tool. Custom tools pass the same guard and
  policy checks as `mssql_query`.
- **Hot reload:** with `--watch-config`, saving the file reloads connections,
  roles, policies and custom tools. Clients get `tools/list_changed`. A broken
  file is rejected and the previous configuration stays active.

## Modes and access control

### Read-only mode (default)

`mssql_query` accepts only:

- a single `SELECT` / `WITH ... SELECT`;
- a batch led by `DECLARE`, `INSERT` or `CREATE TABLE #...` that writes **only
  to session-local `#temp` tables and `@table` variables** (global `##temp`
  tables count as persistent and are refused);
- `EXEC` of an allow-listed procedure whose definition does not write to a
  persistent table.

Everything else is rejected: writes and DDL on persistent objects, dynamic SQL,
`EXEC` inside batches, `DBCC`, and statements stacked after a
`SELECT`/`WITH`/`EXEC`. Identifiers in any script (Thai, accented, CJK, and so
on) are recognised as write targets.

Read-only batches also refuse anything that changes the session or
transaction state rather than data: `SET` session options (only
`SET NOCOUNT ON|OFF` and `SET @variable = ...` are allowed), `USE`,
`BEGIN`/`COMMIT`/`ROLLBACK`/`SAVE TRAN`, any `DROP`/`ALTER`/`CREATE` other
than of a `#temp` table, `TRUNCATE`, Service Broker statements,
`ENABLE`/`DISABLE TRIGGER` and `NEXT VALUE FOR`. `EXEC` of an allow-listed
procedure takes only literal, `@variable`, `NULL` or `DEFAULT` arguments.

### Write mode (`MSSQL_READ_ONLY=false` / `"readOnly": false` / `--write`)

`INSERT`, `UPDATE`, `DELETE`, `MERGE` and DDL are permitted, and `mssql_query`
reports rows affected. These statements are **always blocked**, in every mode:

`xp_cmdshell`, `xp_reg*`, `xp_dirtree`, `xp_fileexist`, `sp_OA*`,
`sp_configure`, `RECONFIGURE`, `SHUTDOWN`, `KILL`, `DROP DATABASE`,
`ALTER DATABASE`, `RESTORE`, `BACKUP`, `BULK INSERT`, `CREATE ASSEMBLY`,
`CREATE/ALTER/DROP LOGIN/USER/CREDENTIAL/CERTIFICATE`, `ALTER SERVER`,
`ALTER SERVER ROLE`/`ALTER ROLE`, `sp_addrolemember`/`sp_addsrvrolemember`/
`sp_droprolemember`, `sp_addlinkedserver`, `EXECUTE AS`, dynamic SQL
(`sp_executesql`, `EXEC('...')`), `GRANT`/`DENY`/`REVOKE`,
`OPENROWSET`/`OPENDATASOURCE`/`OPENQUERY`, and the server-side file readers
`fn_get_audit_file`, `fn_xe_file_target_read_file`, `fn_trace_gettable`,
`sp_readerrorlog`/`xp_readerrorlog`.

> ⚠️ Use write mode only with a login whose own permissions are equally
> limited. The database login remains the primary security boundary.

### Write confirmation

On a write-enabled connection, `writeConfirmation` (or `MSSQL_WRITE_CONFIRMATION`)
puts a person in the loop:

- **`token`:** the first call returns a preview: the statement, its estimated
  plan (statement types, estimated rows) and the tables it modifies. It also
  returns a single-use `confirmationToken`, valid for 5 minutes and bound to
  the exact statement, parameters, connection and caller. The write runs only
  when the call is repeated with that token.
- **`elicit`:** the server asks the user directly through MCP elicitation and
  shows the same preview. A client without elicitation support falls back to
  `token`.
- **`preview: true`** returns the preview without executing anything.
  **`dryRun: true`** also executes the statement inside a transaction that is
  always rolled back, and reports the real rows affected. A call with `dryRun`
  **never** commits, also when `writeConfirmation` is `off`, and `dryRun`
  cannot be combined with `confirmationToken`: call again without it to
  execute.

  Dry runs and actual plans refuse statements containing `COMMIT`, `ROLLBACK`,
  `BEGIN`/`SAVE TRAN` or `SET IMPLICIT_TRANSACTIONS`. On write-enabled
  connections they also refuse statements that something else could commit
  from inside:
  - `EXEC`, since a procedure body could commit;
  - anything other than DML (DDL can fire DDL triggers);
  - statements that touch another database;
  - statements that touch a table or view with a trigger, since a trigger can
    commit every transaction level.

  They also run one transaction level deeper and verify `@@TRANCOUNT`
  afterwards.

### Query hooks and user approval

Three optional checks run around the tools that execute SQL or return table
data. They only tighten access: an "allow" or an approval never skips the
read-only guard, an access policy or write confirmation.

```jsonc
"hooks": {
  "askUser": ["mssql_export_query"],                                      // always ask the user (or MSSQL_ASK_USER)
  "pre":  { "command": ["node", "/secure/query-hook.mjs"], "timeoutMs": 5000 },   // before the call
  "post": { "command": ["node", "/secure/result-hook.mjs"], "tools": ["mssql_query"] }  // after it
}
```

A hook is a program that reads one JSON object from stdin: `event`, `tool`,
`connection`, `database`, `mode`, `user`, `role`, `query`, `arguments`, and for
`post` also `result` or `error`. It answers with:

| Answer | Effect |
| --- | --- |
| exit code 0, no output | Allow |
| exit code 0, `{"decision": "allow" \| "deny" \| "ask", "reason": "..."}` | That decision. `ask` shows the user the full statement and the reason |
| exit code 2 | Deny; stderr is the reason |
| anything else: crash, timeout (default 10 s), invalid output | Deny |

- **`ask`** uses MCP elicitation. If the client does not support it, the call is refused.
- **`post`** runs after the statement, so it can withhold a result but cannot undo a write. `ask` counts as deny here.
- Hooks start without a shell and do not receive the `MSSQL_*` variables. A `post` hook does receive the result data.
- By default hooks cover `mssql_query`, `mssql_explain`, `mssql_execute_procedure`, `mssql_job_start`,
  `mssql_job_status`, `mssql_export_query`, `mssql_sample_data`, `mssql_profile_table` and custom tools;
  `tools` replaces that list. An export writes its file before the `post` hook runs.
- Decisions are recorded in the audit trail.

[examples/query-hook.mjs](examples/query-hook.mjs) is a starting point.
Matching query text is a convenience, not a security boundary: use a policy for
tables and columns that must stay hidden.

### Masking personal data and secrets

With masking on, personal data and secrets appear as `[hidden: pii]` and
`[hidden: secret]`, unless the caller is listed under `showTo`:

```jsonc
"masking": {                                  // or MSSQL_MASKING=true
  "showTo": {
    "pii": ["role:hr", "user:ann@corp.com"],  // who sees personal data
    "secrets": ["role:dba"]                   // who sees passwords and secrets
  },
  "piiColumns": ["*Salary"],                  // extra columns to hide (names only, * wildcard)
  "secretColumns": ["LicenseCode"],
  "ignoreColumns": ["SupportEmail"]           // columns the built-in list gets wrong
}
```

Only this configuration decides who sees real values. A tool argument, a hook or
a user approval cannot change it. A misspelt setting or an unknown role stops
the server from starting.

**What is hidden**

- **By column name:** passwords, tokens, API keys, connection strings, card
  security codes; e-mail, phone, address, birth date, person names, national ID,
  passport, tax ID, card and bank account numbers, in English and Thai. The
  server asks SQL Server where every output column comes from, so aliases, views,
  procedures and `SELECT *` do not get around it.
- **By value, in any text:** e-mail addresses, card numbers and Thai national IDs
  (with a valid checksum), JWTs, cloud and GitHub keys, private keys, and
  `password = '...'`.
- **Everywhere:** query results, samples, profiles, procedure output, background
  jobs, export files, error messages, and what a `post` hook receives.
- **In logs, for every caller:** literals in logged SQL and values quoted in
  error messages. User names stay in the audit trail.

**Good to know**

- The login needs `GRANT SHOWPLAN`. Without it, queries are refused. `SET` options and `USE` are refused as well.
- Literals in other sessions' statements (top queries, Query Store, locks, blocking, deadlocks) are hidden too.
- When a statement uses a hidden column, computed columns are hidden too, because
  their origin cannot be proven: `SELECT City, COUNT(*) ... WHERE Email LIKE '%x'`
  shows `City` but hides the count. The same goes for `UNION`, variables, temp
  tables, several statements in one call, and user-defined functions.
- Masking hides values; it does not stop guessing. `WHERE Password LIKE 'a%'`
  still reveals whether rows match. Someone with write access can also copy a
  column under another name. Use `denyColumns` (below) or `DENY SELECT` for data
  that must never be reachable.
- A persisted computed column built from a hidden one needs its own entry in
  `piiColumns` or `secretColumns`.
- On stdio the user is unknown, so only `role:` entries match. Over HTTP, `user:`
  is the token's `name` or the JWT claim. Set `userClaim` to a claim users cannot
  edit themselves.

### Object and column policies

A policy limits which tables and columns a connection or role may touch:

```jsonc
"policy": {
  "allow": ["sales.*", "dbo.Products"],       // if set, ONLY these objects
  "deny": ["hr.*", "dbo.AuditLog"],           // never these
  "denyColumns": ["*.Ssn", "hr.Employees.Salary"],
  "allowSystemObjects": true                  // catalog views stay readable (default)
}
```

Patterns are `db.schema.table`, `schema.table`, `schema.*` or `*.table`; column
patterns add a column. Matching is case-insensitive.

**How it is enforced.** Before running a statement, the server asks SQL Server
to compile it (`SET SHOWPLAN_XML`, which executes nothing) and checks every
table and column in the **optimizer's plan** against the policy. The engine has
already resolved views to their base tables, expanded `SELECT *`, resolved
synonyms, and included columns used only in `WHERE`, `JOIN`, `ORDER BY` or
`GROUP BY`, inside subqueries, CTEs, `CROSS APPLY` and `IF`/`WHILE` branches.
Aliasing, bracket quoting, three-part names and casing therefore don't help to
get around it. A policy needs `GRANT SHOWPLAN` for the login.

It **fails closed**. While a policy is active, a statement is refused if any of
the following is true:

- it cannot be compiled;
- it contains a statement without a query plan that could touch a table
  (`TRUNCATE`, `DROP`, `ALTER`, `CREATE INDEX`, `CREATE VIEW`,
  `UPDATE STATISTICS`, and so on);
- it calls a user-defined or table-valued function whose body the plan does not
  show;
- it executes a procedure whose body is not in the plan (encrypted, CLR or
  extended procedures);
- it uses a linked server;
- it reads an indexed view whose base columns the login cannot see;
- it calls `sys.dm_db_stats_histogram`, `fn_dblog` or `fn_dump_dblog`, which
  return raw table values;
- it runs dynamic SQL inside a procedure.

Metadata tools (`mssql_get_schema`, `mssql_sample_data`, `mssql_list_tables`,
`mssql_profile_table`, resources) hide denied tables and columns.

A policy is a strong guard, but the database's own permissions are stronger. For
data that must never leave the server, also `DENY SELECT` it to the login.

### Row-Level Security

`sessionContext` sets `sp_set_session_context` values at the start of every
batch the server sends. A native SQL Server security policy can then filter
rows in the engine, so rows are limited no matter how the query is written:

```jsonc
"sessionContext": { "tenant_id": 42 }                 // fixed per connection or role
"sessionContext": { "tenant_id": "${claim:tid}" }     // per caller, from the verified JWT (HTTP)
```

- Callers cannot call `sp_set_session_context` themselves on a connection with
  a session context.
- A role whose required claim is missing from the token is refused.
- Connections are pooled separately per session-context key set, so a caller
  never inherits another caller's values.

[scripts/row-level-security-example.sql](scripts/row-level-security-example.sql)
creates a predicate function and a security policy.

### Roles

Roles narrow, and never widen, what a caller may do: which connections, tools,
databases and objects, read-only enforcement, and extra session context. On
stdio the role comes from `--role` / `MSSQL_ROLE`; on HTTP it comes from the
caller's token (see [HTTP transport](#http-transport)).

```jsonc
"roles": {
  "analyst": {
    "connections": ["reporting"],
    "readOnly": true,
    "tools": { "disabled": ["mssql_export_query", "mssql_job_*"] },
    "policy": { "allow": ["sales.*"] },
    "allowedDatabases": ["Sales"]
  }
}
```

A role's deny lists add to the connection's, its allow list must also match,
`readOnly: true` cannot be undone, and allowed databases are intersected.

### Tool filters

`tools.enabled` / `tools.disabled` (or `--enable-tools`, `--disable-tools`,
`MSSQL_TOOLS_*`) accept names and `*` patterns. Disabled tools disappear from
`tools/list` and are refused if called anyway.

The full tool list costs the model roughly 6,900 tokens. If you only need
queries and schema, this preset brings it down to about 1,500:

```bash
MSSQL_TOOLS_ENABLED=mssql_query,mssql_search_objects,mssql_get_schema,mssql_get_relationships,mssql_explain
```

## Tools

Every tool accepts `database` (and `connection` when several are configured).
Most accept `response_format`: `markdown` (default for exploration), `json`
(default for queries) or `csv`.

### Query and execution

| Tool | Description |
| --- | --- |
| `mssql_query` | Run SQL under the mode's guard. A wrong column or table name is answered with the real ones. `parameters` are sent as real SQL parameters (`{"id": 42, "since": {"value": "2026-01-01", "type": "date"}}`), never spliced into the text. Streams and pages results (`maxRows`, `offset`), returns further result sets, and reports rows affected. Supports `preview`, `dryRun` and `confirmationToken` in write mode. |
| `mssql_explain` | Execution plan. `estimated` compiles only; `actual` executes inside an always-rolled-back transaction and reports real row counts. Gives the statements, costliest operators, estimated vs actual rows, missing-index suggestions with `CREATE INDEX` text, and plan warnings; `includeXml` adds the raw showplan. |
| `mssql_execute_procedure` | Call a procedure with typed input and `OUTPUT` parameters (`{"Count": {"type": "int", "output": true}}`). Returns every result set, the return value and the output values. Subject to `allowedProcedures`. |
| `mssql_job_start` / `mssql_job_status` / `mssql_job_cancel` / `mssql_job_list` | Run a long read query in the background, poll it, page through its rows, or cancel it on the server. Jobs belong to the caller who started them and expire after an hour. |
| `mssql_export_query` | Stream a full result set to a CSV, JSON or JSON-lines file inside the export directory. Shown only when `MSSQL_EXPORT_DIR` / `export.dir` is set; plain file names only, no overwrite unless asked (and never through a link). Read-only statements only, also on a write-enabled connection. |
| `mssql_test_connection` | Server, version, edition and its limits, database, login and mode. Warns when the login has more rights than it should. |
| `mssql_list_connections` | Connections available to this caller, with mode, databases, policy and confirmation settings. |

### Schema exploration

| Tool | Description |
| --- | --- |
| `mssql_list_databases` | Databases with state, recovery model and compatibility level. |
| `mssql_list_tables` | Tables with row counts, size and description, optionally by schema. |
| `mssql_get_schema` | Columns, types (with length, precision and scale), defaults, primary and foreign keys, and the documented descriptions (`MS_Description`). |
| `mssql_get_constraints` | Primary key, unique, foreign key, CHECK and DEFAULT constraints; flags disabled or untrusted ones. |
| `mssql_get_relationships` | Foreign-key graph with referential actions. |
| `mssql_get_views` | Views and their definitions. |
| `mssql_get_stored_procedures` | Procedures, parameters and complete definitions (no 4,000-character cut-off). |
| `mssql_search_objects` | Find tables, views, procedures, functions, triggers, synonyms, sequences and columns by name. |
| `mssql_get_dependencies` | What uses an object (views, procedures, triggers, foreign keys, synonyms) and what it uses. Direct references in the same database; dynamic SQL is not tracked. |
| `mssql_search_definitions` | Search the source of procedures, views, functions and triggers. |
| `mssql_sample_data` | First rows of a table, without writing SQL. |
| `mssql_profile_table` | Per column: null %, distinct count, min/max, average and standard deviation, text lengths, most frequent values. |

### Performance and storage

| Tool | Description |
| --- | --- |
| `mssql_query_store` | Query Store: `status`, `top` queries by duration/CPU/reads/writes/memory/executions over the last N hours, `regressed` queries against the previous window, `plan_history` for a query, and `forced_plans`. Unlike the plan cache, Query Store survives restarts. |
| `mssql_top_queries` | Most expensive queries in the plan cache. |
| `mssql_health_check` | Prioritized findings on configuration, database settings, backups, CHECKDB and damaged pages, Agent jobs and disk latency. Sections the login may not read are listed as not checked. |
| `mssql_analyze_indexes` | Index columns and usage, indexes that are never read, redundant indexes, and missing-index suggestions. |
| `mssql_index_fragmentation` | Fragmentation with REBUILD/REORGANIZE statements (`ONLINE = ON` where the edition supports it). |
| `mssql_performance_health` | Waits, memory and workload counters with rule-based recommendations. |
| `mssql_analyze_storage` | Largest tables and database files. |
| `mssql_monitor_usage` | Sessions, CPU, buffer cache and top queries; resource statistics on Azure SQL Database. |

### Locks, blocking and deadlocks

| Tool | Description |
| --- | --- |
| `mssql_monitor_locks` | Current locks and waits per session. |
| `mssql_find_blocking` | Blocking chains and lead blockers, including idle sessions that hold open transactions. |
| `mssql_get_deadlocks` | Recent deadlocks with victims, processes and SQL. Uses `system_health` on SQL Server. On Azure SQL Database it reads a database-scoped Extended Events session and explains how to create one. |

### Version and edition compatibility

| | Express | Standard | Enterprise / Developer | Azure SQL MI | Azure SQL DB |
| --- | --- | --- | --- | --- | --- |
| Query, plan, schema, Query Store tools | ✅ | ✅ | ✅ | ✅ | ✅ |
| `mssql_monitor_locks` / `mssql_find_blocking` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `mssql_get_deadlocks` | ✅ | ✅ | ✅ | ✅ | ⚠️ needs a database-scoped XE session |
| `mssql_health_check` | ✅ no Agent section | ✅ | ✅ | ⚠️ no backup / CHECKDB sections | ⚠️ database settings only |
| `mssql_list_databases` / `mssql_monitor_usage` | ✅ | ✅ | ✅ | ✅ | ⚠️ database scope |

## Resources and prompts

**Resources** let a client attach schema context without a tool call:

- `mssql://{connection}/databases`
- `mssql://{connection}/{database}/tables`
- `mssql://{connection}/{database}/table/{schema}/{table}` (columns, keys,
  constraints; filtered by policy)

**Prompts** are reusable investigation playbooks: `answer_data_question`,
`optimize_query`, `diagnose_slow_server`, `investigate_blocking` and
`table_deep_dive`. The server also sends **instructions** at initialization:
the connections, the mode and the recommended workflow.

## HTTP transport

Run one shared server for several users:

```bash
MSSQL_TRANSPORT=http MSSQL_HTTP_HOST=0.0.0.0 MSSQL_HTTP_PORT=8080 \
MSSQL_HTTP_TOKENS_FILE=/run/secrets/mcp_tokens \
mssql-mcp-server --config config.jsonc
```

The MCP endpoint is `http://host:8080/mcp` (Streamable HTTP, one session per
client).

- **Authentication is required off loopback.** The server refuses to bind a
  non-loopback address without it, unless `http.allowInsecureNoAuth` is set
  because a trusted proxy authenticates.
- **Bearer tokens:** `MSSQL_HTTP_TOKENS` (comma-separated), or
  `http.auth.tokens` with a `role` and `name` per token. Store tokens as
  `sha256` hashes in shared files. When roles are configured, every token
  needs a `role` unless `defaultRole` is set; a token without one is refused.
- **JWT / OAuth 2.1:** `http.auth.type: "jwt"` validates tokens against a JWKS
  URI (Entra ID, Auth0, Keycloak, ...) or an HS256 secret. `issuer` and
  `audience` are **required**, `exp` must be present, and `algorithms` may not
  mix HS* with a JWKS URI. `requiredScopes` adds a scope check.
  `roleClaim` / `roleMap` map token roles to configured roles: with a
  `roleMap`, only the claims it lists are accepted (a claim that happens to
  equal a role name is not), and when several match, the first role in the
  configuration wins. `userClaim` names the user in the audit log.
  Every role named by `defaultRole`, a token or `roleMap` must exist.
  `/.well-known/oauth-protected-resource` (RFC 9728) and `WWW-Authenticate`
  headers let MCP clients discover the authorization server.
- **Per-user database identity:** a connection with `auth.type: "entra-obo"`
  exchanges the caller's Entra token on-behalf-of, so SQL Server sees the real
  user and applies their own permissions.
- **Session binding:** a session can only be used by the identity that created
  it.
- **DNS-rebinding protection:** the `Host` and `Origin` headers are checked
  (`http.allowedHosts`, `http.allowedOrigins`). On a loopback bind the `Host`
  allow-list defaults to `127.0.0.1`/`localhost`/`[::1]` on the port; on any
  other bind `Host` is checked only when you set `http.allowedHosts`.
- **`/healthz`** stays unauthenticated, for probes.

**Web UI** (`MSSQL_HTTP_UI=true` → `/ui`): connection status, a query console,
the tool list and the recent audit trail. The `/ui` page itself is a static
shell with no data; every `/ui/api/*` call uses the same authentication and
role checks as MCP.

## Docker

```bash
docker build -t mssql-mcp-server .

# stdio, started by an MCP client
docker run -i --rm \
  -e MSSQL_SERVER=db.example.com -e MSSQL_DATABASE=app \
  -e MSSQL_USER=mcp_readonly -e MSSQL_PASSWORD_FILE=/run/secrets/pw \
  -v /secure/pw:/run/secrets/pw:ro \
  mssql-mcp-server

# shared HTTP server
docker run -d -p 8080:8080 \
  -e MSSQL_TRANSPORT=http -e MSSQL_HTTP_HOST=0.0.0.0 \
  -e MSSQL_HTTP_TOKENS_FILE=/run/secrets/tokens -v /secure/tokens:/run/secrets/tokens:ro \
  -e MSSQL_SERVER=... mssql-mcp-server
```

The image runs as the unprivileged `node` user and has a health check in HTTP
mode. `/data/audit` and `/data/export` are writable for the audit file and
exports. [.github/workflows/docker.yml](.github/workflows/docker.yml) publishes
it to `ghcr.io/piyapatrag/mssql-mcp-server` when a `v*` tag is pushed, starting
with v2.1.0.

## Observability

- **Audit trail:** every tool call, rejected statement, write preview,
  confirmation and configuration reload is one JSON line on stderr. It records
  the tool, connection, database, role, user, outcome, duration and rows.
  `MSSQL_AUDIT_FILE` / `audit.file` also appends it to a rotating file (mode
  0600). Set `audit.logQueryText: false` to leave SQL text out.
- **Prometheus metrics** (`MSSQL_HTTP_METRICS=true` → `/metrics`, behind
  authentication unless `metrics: {"public": true}`): tool calls by tool,
  outcome and connection; a duration histogram; rejections by reason; queries
  by mode; open pools, sessions and running jobs.
- **OpenTelemetry:** with `MSSQL_OTEL_TRACING=true`, each tool call becomes a
  span through `@opentelemetry/api`. Register an SDK/exporter in the host
  process; without one this costs nothing.

## Security setup

> **Read-only is enforced in two layers.** The database login is the primary
> guard: even a write statement that reached the server could not run. The
> statement guard (`classifyQuery` in [src/index.ts](src/index.ts)) is
> defense-in-depth. It allow-lists the leading keyword instead of blocking
> words, so columns named `Create`, `Update` or `CreatedDate` are not blocked.

[scripts/create-readonly-login.sql](scripts/create-readonly-login.sql) creates
a least-privilege login. Edit the placeholders and run it as a `sysadmin`:

```sql
CREATE LOGIN mcp_readonly WITH PASSWORD = '<strong password>';
GRANT VIEW SERVER STATE TO mcp_readonly;          -- monitoring DMVs
USE YourDatabase;
CREATE USER mcp_readonly FOR LOGIN mcp_readonly;  -- or FROM EXTERNAL PROVIDER for Entra ID
ALTER ROLE db_datareader ADD MEMBER mcp_readonly;
ALTER ROLE db_denydatawriter ADD MEMBER mcp_readonly;
GRANT VIEW DEFINITION TO mcp_readonly;            -- schema and procedure source
GRANT VIEW DATABASE STATE TO mcp_readonly;        -- Query Store, fragmentation
GRANT SHOWPLAN TO mcp_readonly;                   -- execution plans, previews, access policies
-- GRANT EXECUTE ON OBJECT::dbo.GetReport TO mcp_readonly;  -- per allow-listed procedure
-- Agent jobs in mssql_health_check: see section 4 of the script (SELECT on two msdb tables)
```

Best practices:

1. Use a read-only login in production; keep write connections separate, with
   `writeConfirmation`.
2. Keep encryption on (`MSSQL_ENCRYPT=true`, `MSSQL_TRUST_CERT=false`, the defaults).
3. Keep secrets in `_FILE` variables or `${file:}` references, not in client JSON.
4. For sensitive tables and columns, combine a policy with database `DENY`
   permissions, and use RLS for per-tenant rows.
5. Keep the audit trail, and send it to a file or log pipeline.
6. On HTTP, use JWT with roles, keep `/metrics` and `/ui` behind authentication,
   and put the server behind TLS (a reverse proxy).

## Limitations

- The policy verifies the statements SQL Server compiles. CLR procedures, and
  dynamic SQL inside procedures, are not visible to it (dynamic SQL is refused
  while a policy is active). Allow-list procedures you have reviewed.
- Batches that create a `#temp` table and use it in a later statement compile
  under deferred name resolution. They are verified when SQL Server can compile
  them and refused otherwise.
- Some catalog views (for example `sys.databases`) use internal functions
  and are refused while a policy or `allowedDatabases` is active; the
  dedicated tools (`mssql_list_databases`, ...) still work.
- Dry runs check for triggers on the tables in the plan. A trigger on a table
  reached only through an `ON DELETE/UPDATE CASCADE` foreign key is covered
  only if SQL Server lists that table in the plan.
- Read-only mode refuses multi-statement batches that begin with `SELECT`. Use
  a `DECLARE` batch, or one statement per call.
- Four-part (linked-server) names are not parsed by the statement guard. Access
  depends on the login's linked-server mappings. A policy refuses any statement
  whose plan touches a linked server.
- Entra ID (all `entra-*` types and on-behalf-of), Windows integrated
  authentication and SSH tunnels are implemented on the documented driver and
  library APIs, but this release was not tested against a live Entra tenant,
  a Windows domain or an SSH bastion. Please report problems.

## Development

```bash
npm install
npm run build              # type-check and compile
npm run dev                # watch mode
npm run test:security      # guard, plan-parser and config battery (no database needed)
MSSQL_IT_SA_PASSWORD=... MSSQL_IT_PORT=1433 npm run test:integration   # live SQL Server
```

[scripts/security-validation.mjs](scripts/security-validation.mjs) runs the
real compiled guard against more than 160 attack and regression cases.
[scripts/integration-test.mjs](scripts/integration-test.mjs) seeds a scratch
database and drives the server over stdio as a least-privilege login. Both run
in CI, the second against a SQL Server 2022 service container.

## Troubleshooting

**`npx` "command not found":** check `node --version` (22+), run
`npm cache clean --force`, or use
`npx --package=@piyapat/mssql-mcp-server mssql-mcp-server`.

**Login failed:** SQL logins need Mixed Mode authentication (registry
`LoginMode` = 2). For Entra ID, check the `MSSQL_AUTH` type and that the
database user was created `FROM EXTERNAL PROVIDER`.

**Cannot connect:**
- For a named instance, the SQL Server Browser service must be running (UDP
  1434), or set the port explicitly.
- Check the firewall, and that TCP/IP is enabled in SQL Server Configuration
  Manager.
- Run `mssql-mcp-server --check-config`.

**Policy refuses everything:** the login lacks `SHOWPLAN`. Run
`GRANT SHOWPLAN TO mcp_readonly;` in the database.

**Wrong database:** without `MSSQL_DATABASE` the login's default database
(usually `master`) is used, and the server warns about it on startup.

## Reporting a vulnerability

Please don't open a public issue for a security bug. Use
[GitHub private vulnerability reporting](https://github.com/PiyapatRag/mssql-mcp-server/security/advisories/new),
or the maintainer address on the npm package page. Scope, response targets and
safe-harbor terms are in [SECURITY.md](SECURITY.md).

## Security acknowledgements

🙏 **Thank you to [Kietgboiz17](https://github.com/kietgboiz17)**
(kietgboiz17@gmail.com) for the security review, vulnerability report, and
red-teaming that hardened this project, including the read-only guard bypass
fixed in 2.0.2 and the additional guard hardening in 2.0.3. See
[CHANGELOG.md](CHANGELOG.md) and [SECURITY_REVIEW.md](SECURITY_REVIEW.md).

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the
development setup, pull-request guidelines and the release process. Version
history is in [CHANGELOG.md](CHANGELOG.md).

## License

MIT License: feel free to use and modify it.

## Built with

- [@modelcontextprotocol/sdk](https://github.com/modelcontextprotocol/sdk) (1.32+): MCP SDK
- [mssql](https://github.com/tediousjs/node-mssql) (12.8+, on `tedious` 20): SQL Server client
- [@azure/identity](https://github.com/Azure/azure-sdk-for-js/tree/main/sdk/identity/identity): Microsoft Entra ID credentials
- [jose](https://github.com/panva/jose): JWT validation for the HTTP transport
- [@opentelemetry/api](https://github.com/open-telemetry/opentelemetry-js): optional tracing
