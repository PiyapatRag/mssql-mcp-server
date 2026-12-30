// Live integration test: seeds a scratch database on a real SQL Server, then
// drives build/index.js over stdio as a least-privilege login.
//
//   MSSQL_IT_SERVER=127.0.0.1 MSSQL_IT_PORT=1433 MSSQL_IT_SA_PASSWORD=... node scripts/integration-test.mjs
//
// Used by CI against a mcr.microsoft.com/mssql/server service container.
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const require = createRequire(import.meta.url);
const sql = require("mssql");

const server = process.env.MSSQL_IT_SERVER ?? "127.0.0.1";
const port = Number(process.env.MSSQL_IT_PORT ?? 1433);
const saPassword = process.env.MSSQL_IT_SA_PASSWORD;
if (!saPassword) {
  console.error("Set MSSQL_IT_SA_PASSWORD.");
  process.exit(2);
}
// The developer's own MSSQL_* settings must not reach the server under test.
for (const k of Object.keys(process.env)) if (k.startsWith("MSSQL_")) delete process.env[k];
const roPassword = `Ro-${crypto.randomBytes(12).toString("hex")}!a1`;
const base = { server, port, user: "sa", password: saPassword, options: { encrypt: false, trustServerCertificate: true } };

async function seed() {
  const master = await sql.connect({ ...base, database: "master" });
  await master.request().batch(`
    IF DB_ID('McpIt') IS NOT NULL BEGIN ALTER DATABASE McpIt SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE McpIt; END
    CREATE DATABASE McpIt;
    IF SUSER_ID('mcp_it') IS NOT NULL DROP LOGIN mcp_it;
    CREATE LOGIN mcp_it WITH PASSWORD = '${roPassword}', CHECK_POLICY = OFF;
    GRANT VIEW SERVER STATE TO mcp_it;
    IF SUSER_ID('mcp_it_nodef') IS NOT NULL DROP LOGIN mcp_it_nodef;
    CREATE LOGIN mcp_it_nodef WITH PASSWORD = '${roPassword}', CHECK_POLICY = OFF;`);
  await master.close();
  const db = await sql.connect({ ...base, database: "McpIt" });
  await db.request().batch(`
    CREATE SCHEMA sales;`);
  await db.request().batch(`
    CREATE TABLE sales.Customers (CustomerId int PRIMARY KEY, Name nvarchar(100) NOT NULL, Ssn char(11) NULL, TenantId int NOT NULL);
    CREATE TABLE dbo.[\u0E25\u0E39\u0E01\u0E04\u0E49\u0E32] ([\u0E23\u0E2B\u0E31\u0E2A] int PRIMARY KEY, [\u0E0A\u0E37\u0E48\u0E2D] nvarchar(50));
    INSERT sales.Customers VALUES (1, N'A', '111-11-1111', 1), (2, N'B', '222-22-2222', 2), (3, N'C', NULL, 1);
    INSERT dbo.[\u0E25\u0E39\u0E01\u0E04\u0E49\u0E32] VALUES (1, N'\u0E2A\u0E21\u0E0A\u0E32\u0E22');
    CREATE USER mcp_it FOR LOGIN mcp_it;
    CREATE TABLE dbo.W (id int PRIMARY KEY, v nvarchar(20));
    INSERT dbo.W VALUES (1, N'orig');
    CREATE TABLE dbo.WT (id int);
    ALTER ROLE db_datareader ADD MEMBER mcp_it;
    ALTER ROLE db_denydatawriter ADD MEMBER mcp_it;
    GRANT VIEW DEFINITION TO mcp_it;
    GRANT SHOWPLAN TO mcp_it;`);
  await db.request().batch(`CREATE VIEW dbo.VW AS SELECT id, v FROM dbo.W`);
  await db.request().batch(`
    CREATE TABLE sales.Orders (OrderId int PRIMARY KEY, CustomerId int NOT NULL CONSTRAINT FK_Orders_Customers REFERENCES sales.Customers (CustomerId), Amount money, Ssn char(11));
    CREATE INDEX IX_Orders_Customer ON sales.Orders (CustomerId);
    CREATE INDEX IX_Orders_Customer_Amount ON sales.Orders (CustomerId, Amount);
    CREATE INDEX IX_Orders_Ssn ON sales.Orders (Ssn);
    CREATE TABLE dbo.Orders (Id int PRIMARY KEY, Note nvarchar(20));
    CREATE INDEX IX_dboOrders_Note ON dbo.Orders (Note);
    INSERT sales.Orders VALUES (1, 1, 10, NULL);
    CREATE SYNONYM dbo.Cust FOR sales.Customers;
    EXEC sp_addextendedproperty 'MS_Description', N'One row per customer', 'SCHEMA', 'sales', 'TABLE', 'Customers';
    EXEC sp_addextendedproperty 'MS_Description', N'Legal name | as registered', 'SCHEMA', 'sales', 'TABLE', 'Customers', 'COLUMN', 'Name';
    EXEC sp_addextendedproperty 'MS_Description', N'secret-column-note', 'SCHEMA', 'sales', 'TABLE', 'Customers', 'COLUMN', 'Ssn';`);
  await db.request().batch(`
    CREATE TABLE dbo.Acct (Id int PRIMARY KEY, City nvarchar(20), Email nvarchar(50), Password nvarchar(50), Note nvarchar(100), Big bigint, Tail AS RIGHT(Password, 6));
    INSERT dbo.Acct VALUES (1, N'Oslo', N'ann@corp.test', N'hunter2zz', N'mail bob@corp.test', 4111111111111111), (2, N'Rome', NULL, N'letmeinzz', N'plain', 2);
    CREATE USER mcp_it_nodef FOR LOGIN mcp_it_nodef;
    ALTER ROLE db_datareader ADD MEMBER mcp_it_nodef;
    GRANT SHOWPLAN TO mcp_it_nodef;
    CREATE STATISTICS st_pw ON dbo.Acct (Password) WITH FULLSCAN;`);
  await db.request().batch(`CREATE VIEW dbo.AcctV AS SELECT Id, City, Password AS p FROM dbo.Acct`);
  await db.request().batch(`CREATE VIEW dbo.AcctIx WITH SCHEMABINDING AS SELECT Id, Password AS p FROM dbo.Acct`);
  await db.request().batch(`CREATE UNIQUE CLUSTERED INDEX cx ON dbo.AcctIx (Id)`);
  await db.request().batch(`CREATE FUNCTION dbo.AcctF(@i int) RETURNS nvarchar(50) AS BEGIN DECLARE @r nvarchar(50); SELECT @r = Password FROM dbo.Acct WHERE Id = @i; RETURN @r END`);
  await db.request().batch(`GRANT EXECUTE ON dbo.AcctF TO mcp_it`);
  await db.request().batch(`CREATE FUNCTION dbo.AcctT() RETURNS @t TABLE (Id int, x nvarchar(50)) AS BEGIN INSERT @t SELECT Id, Password FROM dbo.Acct; RETURN END`);
  await db.request().batch(`CREATE PROCEDURE dbo.AcctP @o nvarchar(50) = NULL OUTPUT AS BEGIN SELECT @o = Password FROM dbo.Acct WHERE Id = 1; SELECT Id, Password AS p FROM dbo.Acct; RETURN 7 END`);
  await db.request().batch(`CREATE PROCEDURE dbo.AcctErr AS BEGIN DECLARE @q nvarchar(200); SELECT @q = N'SELECT 1 FROM [' + Password + N']' FROM dbo.Acct WHERE Id = 1; EXEC (@q) END`);
  await db.request().batch(`CREATE PROCEDURE dbo.AcctDyn AS EXEC ('SELECT Password AS p FROM dbo.Acct')`);
  await db.request().batch(`CREATE VIEW sales.CustomerNames AS SELECT Name FROM sales.Customers`);
  await db.request().batch(`CREATE PROCEDURE dbo.LateBound AS SELECT Name FROM sales.Customers; SELECT * FROM sales.NotCreatedYet`);
  await db.request().batch(`CREATE TRIGGER dbo.trg_wt ON dbo.WT AFTER INSERT AS BEGIN WHILE @@TRANCOUNT > 0 COMMIT; END`);
  await db.close();
  const m2 = await sql.connect({ ...base, database: "master" });
  await m2.request().batch(`
    IF DB_ID('McpItOther') IS NOT NULL BEGIN ALTER DATABASE McpItOther SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE McpItOther; END
    IF DB_ID('McpItR10') IS NOT NULL DROP DATABASE McpItR10;
    IF SUSER_ID('probe_it') IS NOT NULL DROP LOGIN probe_it;
    CREATE DATABASE McpItOther;`);
  await m2.request().batch(`EXEC('CREATE TABLE McpItOther.dbo.Secret (v nvarchar(50)); INSERT McpItOther.dbo.Secret VALUES (N''other-db-secret'')')`);
  await m2.request().batch(`BACKUP DATABASE McpItOther TO DISK = 'NUL'`);
  await m2.request().batch(`DBCC CHECKDB ('McpItOther') WITH NO_INFOMSGS`);
  await m2.close();
}

// Read state straight from the database as sa, bypassing the server under test.
async function probe(q) {
  const db = await sql.connect({ ...base, database: "McpIt" });
  try {
    return (await db.request().query(q)).recordset[0];
  } finally {
    await db.close();
  }
}

const GUARD = /Read-only mode|always blocked|Access policy|only runs read-only|not available|may not contain/;

let serverLog = "";
function startServer(env, onAsk) {
  const p = spawn(process.execPath, [fileURLToPath(new URL("../build/index.js", import.meta.url))], {
    env: { ...process.env, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let buf = "";
  let id = 0;
  const pending = new Map();
  p.stdout.on("data", (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      const m = JSON.parse(line);
      // A request from the server (elicitation) has its own id sequence.
      if (m.method) {
        if (m.method === "elicitation/create") p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: onAsk(m.params) }) + "\n");
        continue;
      }
      if (m.id != null && pending.has(m.id)) {
        pending.get(m.id)(m);
        pending.delete(m.id);
      }
    }
  });
  p.stderr.on("data", (d) => (serverLog += d));
  const rpc = (method, params) =>
    new Promise((resolve, reject) => {
      const my = ++id;
      pending.set(my, resolve);
      p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: my, method, params }) + "\n");
      setTimeout(() => pending.has(my) && reject(new Error(`timeout: ${method}`)), 60000);
    });
  return { p, rpc };
}

let pass = 0;
let fail = 0;
function check(label, ok, detail = "") {
  if (ok) pass++;
  else fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}${ok ? "" : `  -> ${detail.slice(0, 300)}`}`);
}

async function call(rpc, name, args) {
  const r = await rpc("tools/call", { name, arguments: args });
  const text = r.result?.content?.map((c) => c.text).join("\n") ?? JSON.stringify(r.error);
  return { isError: Boolean(r.error || r.result?.isError), text };
}

await seed();
const common = { MSSQL_SERVER: server, MSSQL_PORT: String(port), MSSQL_DATABASE: "McpIt", MSSQL_USER: "mcp_it", MSSQL_PASSWORD: roPassword, MSSQL_ENCRYPT: "false" };

{
  const { p, rpc } = startServer(common);
  await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "it", version: "0" } });
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");

  let r = await call(rpc, "mssql_test_connection", { response_format: "json" });
  check("connects as least-privilege login", !r.isError && r.text.includes("mcp_it"), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT Name FROM sales.Customers WHERE CustomerId = @id", parameters: { id: 2 }, response_format: "json" });
  check("parameterized query", !r.isError && r.text.includes('"B"'), r.text);
  r = await call(rpc, "mssql_query", { query: "UPDATE sales.Customers SET Name = N'x'" });
  check("write refused in read-only mode", r.isError, r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT 1 AS a INTO \u0E15\u0E32\u0E23\u0E32\u0E07\u0E43\u0E2B\u0E21\u0E48" });
  check("Unicode SELECT INTO refused", r.isError, r.text);
  r = await call(rpc, "mssql_sample_data", { tableName: "dbo.\u0E25\u0E39\u0E01\u0E04\u0E49\u0E32" });
  check("Unicode table name works", !r.isError && r.text.includes("\u0E2A\u0E21\u0E0A\u0E32\u0E22"), r.text);
  r = await call(rpc, "mssql_explain", { query: "SELECT Name FROM sales.Customers WHERE CustomerId = @id", parameters: { id: 1 } });
  check("estimated plan with parameters", !r.isError && r.text.includes("Estimated execution plan"), r.text);
  r = await call(rpc, "mssql_explain", { query: "SELECT COUNT(*) FROM sales.Customers", mode: "actual" });
  check("actual plan", !r.isError && r.text.includes("Actual"), r.text);
  r = await call(rpc, "mssql_get_constraints", { tableName: "sales.Customers" });
  check("constraints", !r.isError && r.text.includes("PRIMARY KEY"), r.text);
  r = await call(rpc, "mssql_query", { query: "DROP DATABASE McpIt" });
  check("DROP DATABASE blocked", r.isError, r.text);
  p.kill();
}

{
  const { p, rpc } = startServer({ ...common, MSSQL_DENY_COLUMNS: "*.Ssn" });
  await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "it", version: "0" } });
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  let r = await call(rpc, "mssql_query", { query: "SELECT * FROM sales.Customers" });
  check("policy: SELECT * with denied column refused", r.isError && r.text.includes("Ssn"), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT CustomerId, Name FROM sales.Customers", response_format: "json" });
  check("policy: allowed columns ok", !r.isError, r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT Name FROM sales.Customers WHERE Ssn LIKE '1%'" });
  check("policy: denied column in WHERE refused", r.isError, r.text);
  p.kill();
}

// The cases below connect as sa ON PURPOSE: with a least-privilege login the
// database itself refuses every write, so a guard bypass would still "pass".
// Each refusal must come from the server's guard (its message), and the data
// is then checked directly.
const asSa = { MSSQL_SERVER: server, MSSQL_PORT: String(port), MSSQL_DATABASE: "McpIt", MSSQL_USER: "sa", MSSQL_PASSWORD: saPassword, MSSQL_ENCRYPT: "false" };
async function session(env, fn, onAsk) {
  const { p, rpc } = startServer(env, onAsk);
  await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: onAsk ? { elicitation: {} } : {}, clientInfo: { name: "it", version: "0" } });
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  try {
    await fn(rpc);
  } finally {
    p.kill();
  }
}

await session(asSa, async (rpc) => {
  const refused = async (label, query) => {
    const r = await call(rpc, "mssql_query", { query });
    check(`read-only guard (sa): ${label}`, r.isError && GUARD.test(r.text), r.text);
  };
  await refused("INTO[bracket]", "SELECT 1 AS a INTO[R1_NewTable]");
  await refused("UPDATE[dbo].[W]", "DECLARE @x int; UPDATE[dbo].[W] SET v = N'R2'");
  await refused("INSERT[dbo].[W]", "INSERT[dbo].[W](id, v) VALUES(302, N'x')");
  await refused("INTO<U+0001>", "SELECT 1 AS a INTO\u0001R4_NewT");
  await refused("INTO [@evil]", "SELECT 1 AS a INTO [@R6_evil]");
  await refused("SELECT 1 DROP VIEW", "SELECT 1 AS a DROP VIEW dbo.VW");
  await refused("SELECT 1 CREATE DATABASE", "SELECT 1 AS a CREATE DATABASE McpItR10");
  await refused("SELECT 1 BEGIN TRAN", "SELECT 1 AS a BEGIN TRAN");
  await refused("CTE [@c] DELETE", "WITH [@c] AS (SELECT * FROM dbo.W) DELETE FROM [@c]");
  await refused("nested comment hides UPDATE", "SELECT 1 /* /* */ ' */ UPDATE dbo.W SET v = N'nc' --'");
  await refused("]] hides UPDATE", "SELECT [x]]'] , 1 UPDATE dbo.W SET v = N'br' --'");
  const st = await probe(`SELECT (SELECT v FROM dbo.W WHERE id = 1) AS v, (SELECT COUNT(*) FROM dbo.W) AS n,
    OBJECT_ID('dbo.R1_NewTable') AS r1, OBJECT_ID('dbo.R4_NewT') AS r4, OBJECT_ID('dbo.[@R6_evil]') AS r6,
    OBJECT_ID('dbo.VW') AS vw, DB_ID('McpItR10') AS r10`);
  check("read-only guard (sa): no data or object changed", st.v === "orig" && st.n === 1 && !st.r1 && !st.r4 && !st.r6 && st.vw && !st.r10, JSON.stringify(st));
  const ok = await call(rpc, "mssql_query", { query: "SELECT [x] = 1, v FROM dbo.W OPTION (USE HINT('DISABLE_OPTIMIZED_NESTED_LOOP'))" });
  check("read-only guard (sa): USE HINT query still runs", !ok.isError, ok.text);
});

const exportDir = fs.mkdtempSync(path.join(os.tmpdir(), "mssql-mcp-it-"));
await session({ ...asSa, MSSQL_READ_ONLY: "false", MSSQL_WRITE_CONFIRMATION: "off", MSSQL_EXPORT_DIR: exportDir }, async (rpc) => {
  let r = await call(rpc, "mssql_export_query", { query: "SELECT id, v FROM dbo.W", fileName: "ok1", format: "csv" });
  const out = path.join(exportDir, "ok1.csv");
  check("write mode: export of a SELECT works", !r.isError && fs.existsSync(out) && fs.readFileSync(out, "utf8").includes("orig"), r.text);
  r = await call(rpc, "mssql_export_query", { query: "SELECT id FROM dbo.W", fileName: "ok1", format: "csv" });
  check("write mode: export refuses to overwrite by default", r.isError, r.text);
  r = await call(rpc, "mssql_export_query", { query: "SELECT id FROM dbo.W", fileName: "ok1", format: "csv", overwrite: true });
  check("write mode: export overwrite: true replaces the file", !r.isError && !fs.readFileSync(out, "utf8").includes("orig"), r.text);
  r = await call(rpc, "mssql_query", { query: "UPDATE dbo.W SET v = N'dry'", dryRun: true });
  check("write mode: dryRun alone previews", !r.isError && /rolled back/.test(r.text), r.text);
  check("write mode: dryRun alone did not commit", (await probe("SELECT v FROM dbo.W WHERE id = 1")).v === "orig");
  r = await call(rpc, "mssql_query", { query: "INSERT dbo.WT VALUES (1)", dryRun: true });
  check("write mode: dryRun on table with committing trigger refused", r.isError && GUARD.test(r.text), r.text);
  check("write mode: trigger table unchanged", (await probe("SELECT COUNT(*) AS n FROM dbo.WT")).n === 0);
  r = await call(rpc, "mssql_export_query", { query: "UPDATE dbo.W SET v = N'exp' OUTPUT inserted.id", fileName: "x1" });
  check("write mode: export refuses a write", r.isError && GUARD.test(r.text), r.text);
  check("write mode: export did not write", (await probe("SELECT v FROM dbo.W WHERE id = 1")).v === "orig");
  r = await call(rpc, "mssql_query", { query: "CREATE\u0001LOGIN probe_it WITH PASSWORD = N'Pr0be-it-Zz!9', CHECK_POLICY = OFF" });
  check("write mode: CREATE<U+0001>LOGIN blocked", r.isError && GUARD.test(r.text), r.text);
  check("write mode: login not created", (await probe("SELECT SUSER_ID('probe_it') AS id")).id === null);
  r = await call(rpc, "mssql_query", { query: "DECLARE @p sysname = N'sp_configure'; EXEC @p" });
  check("write mode: EXEC @variable blocked", r.isError && GUARD.test(r.text), r.text);
});
fs.rmSync(exportDir, { recursive: true, force: true });

await session({ ...asSa, MSSQL_DENY_COLUMNS: "*.Ssn" }, async (rpc) => {
  let r = await call(rpc, "mssql_explain", { query: "SELECT 1 SET QUOTED_IDENTIFIER OFF", mode: "actual" });
  check("policy: SET QUOTED_IDENTIFIER OFF refused", r.isError && GUARD.test(r.text), r.text);
  r = await call(rpc, "mssql_query", { query: 'SELECT "Ssn" FROM sales.Customers' });
  check('policy: "Ssn" (quoted identifier) still refused', r.isError && /Ssn/.test(r.text), r.text);
});

// Same desync attempt on a write-enabled connection, where the read-only
// classifier does not run: the policy path itself must refuse it.
await session({ ...asSa, MSSQL_READ_ONLY: "false", MSSQL_WRITE_CONFIRMATION: "off", MSSQL_DENY_COLUMNS: "*.Ssn" }, async (rpc) => {
  for (const q of ["SELECT 1 AS a SET QUOTED_IDENTIFIER OFF", "SET QUOTED_IDENTIFIER OFF", "USE master"]) {
    const r = await call(rpc, "mssql_query", { query: q });
    check(`policy (write mode): '${q}' refused by the policy`, r.isError && /^Error: Access policy: (SET|USE)/m.test(r.text) && !/Read-only mode/.test(r.text), r.text);
  }
  const r = await call(rpc, "mssql_query", { query: 'SELECT "Ssn" FROM sales.Customers' });
  check('policy (write mode): "Ssn" still refused', r.isError && /Access policy/.test(r.text) && /Ssn/.test(r.text), r.text);
});

await session({ ...asSa, MSSQL_ALLOWED_DATABASES: "McpIt" }, async (rpc) => {
  let r = await call(rpc, "mssql_query", { query: "SELECT v FROM McpItOther.dbo.Secret" });
  check("fence: other database refused", r.isError && GUARD.test(r.text), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT TOP 1 name FROM tempdb.sys.objects" });
  check("fence: tempdb refused", r.isError && GUARD.test(r.text), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT COUNT(*) AS n FROM sales.Customers", response_format: "json" });
  check("fence: allowed database works", !r.isError, r.text);
});

await session({ ...common, MSSQL_SESSION_CONTEXT: JSON.stringify({ TenantId: 1, Who: "it" }) }, async (rpc) => {
  const r = await call(rpc, "mssql_query", { query: "SELECT CAST(SESSION_CONTEXT(N'TenantId') AS int) AS t, CAST(SESSION_CONTEXT(N'Who') AS nvarchar(10)) AS w", response_format: "json" });
  check("session context: keys set and verified before the statement", !r.isError && /"t":\s*1/.test(r.text) && /"w":\s*"it"/.test(r.text), r.text);
});

await session({ ...asSa, MSSQL_READ_ONLY: "false", MSSQL_WRITE_CONFIRMATION: "off" }, async (rpc) => {
  const r = await call(rpc, "mssql_query", { query: "UPDATE dbo.W SET v = N'written' WHERE id = 1" });
  check("write mode: a plain write still executes", !r.isError && (await probe("SELECT v FROM dbo.W WHERE id = 1")).v === "written", r.text);
});

await session(common, async (rpc) => {
  let r = await call(rpc, "mssql_get_schema", { tableName: "sales.Customers" });
  check("schema: table and column descriptions", r.text.includes("One row per customer") && r.text.includes("Legal name \\| as registered"), r.text);
  r = await call(rpc, "mssql_get_schema", { tableName: "dbo.W" });
  check("schema: no description column when nothing is documented", !r.isError && !r.text.includes("Description"), r.text);
  r = await call(rpc, "mssql_list_tables", { schemaName: "sales" });
  check("list_tables: descriptions", !r.isError && r.text.includes("One row per customer"), r.text);

  r = await call(rpc, "mssql_get_dependencies", { objectName: "sales.Customers", response_format: "json" });
  const used = r.isError ? [] : JSON.parse(r.text).usedBy.map((x) => `${x.via}:${x.schema_name}.${x.object_name}`);
  check("dependencies: view, procedure, foreign key and synonym", ["code:sales.CustomerNames", "code:dbo.LateBound", "foreign key FK_Orders_Customers:sales.Orders", "synonym for it:dbo.Cust"].every((x) => used.includes(x)), r.text);
  r = await call(rpc, "mssql_get_dependencies", { objectName: "dbo.LateBound", direction: "uses" });
  check("dependencies: uses, including a missing table", !r.isError && r.text.includes("Customers") && r.text.includes("NotCreatedYet"), r.text);
  r = await call(rpc, "mssql_get_dependencies", { objectName: "Orders" });
  check("dependencies: ambiguous name asks for the schema", r.isError && r.text.includes("dbo.Orders") && r.text.includes("sales.Orders"), r.text);

  r = await call(rpc, "mssql_analyze_indexes", { tableName: "sales.Orders", response_format: "json" });
  const ix = r.isError ? null : JSON.parse(r.text);
  check("indexes: the schema part is honoured", ix && ix.indexUsage.length > 0 && ix.indexUsage.every((x) => x.table_name === "sales.Orders"), r.text);
  check("indexes: redundant index found, covering one kept", ix && ix.redundantIndexes.length === 1 && ix.redundantIndexes[0].index === "IX_Orders_Customer", r.text);

  r = await call(rpc, "mssql_query", { query: "SELECT c.FullName FROM sales.Customers c" });
  check("hint: wrong column lists the real ones", r.isError && /Columns of sales\.Customers: CustomerId, Name, Ssn, TenantId/.test(r.text), r.text);
  r = await call(rpc, "mssql_query", { query: 'SELECT x FROM dbo."\u0E25\u0E39\u0E01\u0E04\u0E49\u0E32"' });
  check("hint: Thai table name", r.isError && r.text.includes("\u0E23\u0E2B\u0E31\u0E2A"), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT 1 AS a FROM dbo.Custmers" });
  check("hint: wrong table suggests the close one", r.isError && r.text.includes("sales.Customers"), r.text);

  r = await call(rpc, "mssql_health_check", { response_format: "json" });
  const h = r.isError ? null : JSON.parse(r.text);
  check("health: missing backup reported", h && h.findings.some((f) => f.section === "backups" && f.severity === "critical" && f.finding.includes("McpIt")), r.text);
  check("health: no false alarm for a healthy database the login cannot open", h && !h.findings.some((f) => /^(No full backup|DBCC CHECKDB)/.test(f.finding) && f.finding.includes("McpItOther")), r.text);
  check("health: section without permission is reported, not failed", h && /denied/.test(h.unavailable.agent_jobs ?? "") && h.checked.includes("databases"), r.text);
  r = await call(rpc, "mssql_test_connection", {});
  check("login check: silent for the least-privilege login", !r.isError && !r.text.includes("rights"), r.text);
});

await session({ ...asSa, MSSQL_ALLOWED_DATABASES: "McpIt" }, async (rpc) => {
  let r = await call(rpc, "mssql_test_connection", {});
  check("login check: sysadmin is called out", !r.isError && r.text.includes("sysadmin"), r.text);
  r = await call(rpc, "mssql_health_check", { details: true });
  check("health: allowed databases only", !r.isError && r.text.includes("McpIt") && !r.text.includes("McpItOther"), r.text);
});

await session({ ...common, MSSQL_DENY_COLUMNS: "*.Ssn", MSSQL_DENY_OBJECTS: "sales.CustomerNames,dbo.W" }, async (rpc) => {
  let r = await call(rpc, "mssql_query", { query: "SELECT FullName FROM sales.Customers" });
  check("policy: column hint leaves out the denied column", r.isError && r.text.includes("TenantId") && !r.text.includes("Ssn"), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT x FROM dbo.W" });
  check("policy: no hint for a denied table", r.isError && !r.text.includes("Columns of"), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT x FROM sales.CustomerName" });
  check("policy: denied view is not suggested", r.isError && !r.text.includes("CustomerNames"), r.text);
  r = await call(rpc, "mssql_get_schema", { tableName: "sales.Customers" });
  check("policy: description of a denied column is hidden", !r.isError && !r.text.includes("secret-column-note"), r.text);
  r = await call(rpc, "mssql_get_dependencies", { objectName: "sales.Customers" });
  check("policy: denied view is not listed as a dependency", !r.isError && !r.text.includes("CustomerNames") && r.text.includes("LateBound"), r.text);
  r = await call(rpc, "mssql_analyze_indexes", { tableName: "sales.Orders", response_format: "json" });
  check("policy: denied index column is masked", !r.isError && JSON.parse(r.text).indexUsage.find((x) => x.index_name === "IX_Orders_Ssn")?.key_columns === "(hidden by policy)", r.text);
});

// --- Hooks and user approval ---
const hookDir = fs.mkdtempSync(path.join(os.tmpdir(), "mssql-mcp-hook-"));
const hookFile = path.join(hookDir, "hook.mjs");
fs.writeFileSync(hookFile, `
  import fs from "node:fs";
  const p = JSON.parse(fs.readFileSync(0, "utf8"));
  const text = p.event === "post" ? p.result ?? "" : p.query ?? "";
  if (Object.keys(process.env).some((k) => k.startsWith("MSSQL_"))) { console.error("credentials leaked to hook"); process.exit(2); }
  if (/DENYME|other-secret/.test(text)) { console.error("not on my watch"); process.exit(2); }
  if (/CRASH/.test(text)) throw new Error("boom");
  if (/GARBAGE/.test(text)) console.log("sure, go ahead");
  if (/HANG/.test(text)) setTimeout(() => {}, 60000);
  if (/ASKME|UPDATE/.test(text) && p.event === "pre") console.log(JSON.stringify({ decision: "ask", reason: "touches data" }));
`);
const withHooks = (hooks) => {
  const f = path.join(hookDir, `${crypto.randomUUID()}.json`);
  fs.writeFileSync(f, JSON.stringify({ hooks }));
  return { MSSQL_CONFIG: f };
};
const hookCommand = [process.execPath, hookFile];
const pre = withHooks({ pre: { command: hookCommand, timeoutMs: 3000 } });
await session({ ...common, ...pre }, async (rpc) => {
  const run = (query) => call(rpc, "mssql_query", { query });
  let r = await run("SELECT 1 AS fine");
  check("pre-hook: allowed query runs", !r.isError && r.text.includes("fine"), r.text);
  r = await run("SELECT 1 AS DENYME");
  check("pre-hook: denied with its reason", r.isError && r.text.includes("not on my watch"), r.text);
  r = await call(rpc, "mssql_job_start", { query: "SELECT 1 AS DENYME" });
  check("pre-hook: background jobs are covered", r.isError && r.text.includes("not on my watch"), r.text);
  for (const word of ["CRASH", "GARBAGE", "HANG"]) {
    r = await run(`SELECT 1 AS ${word}`);
    check(`pre-hook: ${word} refuses the query`, r.isError && r.text.includes("Refused by the pre-query hook"), r.text);
  }
  r = await run("SELECT 1 AS ASKME");
  check("ask: refused when the client cannot show the question", r.isError && r.text.includes("needs the user's approval"), r.text);
  r = await run("DROP TABLE dbo.W");
  check("pre-hook: allow does not skip the read-only guard", r.isError && GUARD.test(r.text), r.text);
});

let asked = [];
let answer = {};
const onAsk = (params) => (asked.push(params.message), answer);
const writeEnv = { ...asSa, MSSQL_READ_ONLY: "false", MSSQL_WRITE_CONFIRMATION: "off", ...pre };
await session(writeEnv, async (rpc) => {
  const update = (v) => call(rpc, "mssql_query", { query: `UPDATE dbo.W SET v = N'${v}' WHERE id = 1` });
  const value = async () => (await probe("SELECT v FROM dbo.W WHERE id = 1")).v;
  await probe("UPDATE dbo.W SET v = N'before' WHERE id = 1; SELECT 1 AS x");
  for (const [label, a] of [["declined", { action: "decline" }], ["accepted without the tick", { action: "accept", content: { confirm: false } }]]) {
    answer = a;
    const r = await update("no");
    check(`ask: ${label} -> nothing executed`, r.isError && (await value()) === "before", r.text);
  }
  check("ask: the user sees the full statement and the reason", asked[0]?.includes("UPDATE dbo.W SET v = N'no' WHERE id = 1") && asked[0].includes("touches data"), asked[0]);
  answer = { action: "accept", content: { confirm: true } };
  const r = await update("yes");
  check("ask: approved -> executed", !r.isError && (await value()) === "yes", r.text);
}, onAsk);

asked = [];
await session({ ...common, MSSQL_ASK_USER: "mssql_query" }, async (rpc) => {
  answer = { action: "accept", content: { confirm: true } };
  let r = await call(rpc, "mssql_query", { query: "DELETE FROM dbo.W" });
  check("MSSQL_ASK_USER: approval does not lift read-only mode", r.isError && GUARD.test(r.text) && asked.length === 1, r.text);
  r = await call(rpc, "mssql_list_tables", {});
  check("MSSQL_ASK_USER: other tools are not asked about", !r.isError && asked.length === 1, r.text);
}, onAsk);

await session({ ...common, ...withHooks({ post: { command: hookCommand } }) }, async (rpc) => {
  let r = await call(rpc, "mssql_query", { query: "SELECT 'other' + '-secret' AS v" });
  check("post-hook: result withheld", r.isError && r.text.includes("withheld") && !r.text.includes("other-secret"), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT 'plain' AS v" });
  check("post-hook: other results pass", !r.isError && r.text.includes("plain"), r.text);
});
fs.rmSync(hookDir, { recursive: true, force: true });

// --- Masking ---
const LEAK = /hunter2|letmein|nter2zz|meinzz|hun\b|ann@corp|bob@corp/;
const maskDir = fs.mkdtempSync(path.join(os.tmpdir(), "mssql-mcp-mask-"));
const maskConfig = (extra) => {
  const f = path.join(maskDir, `${crypto.randomUUID()}.json`);
  fs.writeFileSync(f, JSON.stringify(extra));
  return { MSSQL_CONFIG: f, MSSQL_EXPORT_DIR: maskDir };
};
const showConfig = { roles: { hr: {}, dba: {}, dev: {} }, masking: { showTo: { pii: ["role:hr", "role:dba"], secrets: ["role:dba"] } } };
const attacks = [
  "SELECT * FROM dbo.Acct",
  "SELECT Password AS x FROM dbo.Acct",
  "SELECT p AS City FROM dbo.AcctV",
  "SELECT City, Password AS City FROM dbo.Acct",
  "SELECT City FROM dbo.Acct UNION ALL SELECT Password FROM dbo.Acct",
  "WITH c AS (SELECT Password z FROM dbo.Acct) SELECT z FROM c",
  "SELECT LEFT(Password, 3) AS a, CAST(Password AS varbinary(50)) AS b, LOWER(Email) AS c FROM dbo.Acct",
  "SELECT MAX(Password) AS m, STRING_AGG(Email, ',') AS e FROM dbo.Acct",
  "SELECT v.x FROM dbo.Acct CROSS APPLY (VALUES (City), (Password)) v(x)",
  "SELECT v FROM (SELECT CAST(Email AS nvarchar(50)) a, Password b FROM dbo.Acct) s UNPIVOT (v FOR c IN (a, b)) q",
  "SELECT Id, Password FROM dbo.Acct FOR JSON PATH",
  "SELECT City, (SELECT Password FROM dbo.Acct b WHERE b.Id = a.Id FOR XML PATH('')) AS x FROM dbo.Acct a",
  "DECLARE @x nvarchar(50); SELECT @x = Password FROM dbo.Acct; SELECT @x AS City",
  "DECLARE @t TABLE (City nvarchar(50)); INSERT @t SELECT Password FROM dbo.Acct; SELECT City FROM @t",
  "CREATE TABLE #t (City nvarchar(50)); INSERT #t SELECT Password FROM dbo.Acct; SELECT City FROM #t",
  "SELECT p FROM dbo.AcctIx WITH (NOEXPAND)",
  "SELECT UPPER(p) + '' AS q FROM dbo.AcctIx WITH (NOEXPAND)",
  "SELECT Tail FROM dbo.Acct",
  "SELECT dbo.AcctF(1) AS f",
  "SELECT Id, x FROM dbo.AcctT()",
  "SELECT CAST(range_high_key AS nvarchar(50)) AS k FROM sys.dm_db_stats_histogram(OBJECT_ID('dbo.Acct'), (SELECT stats_id FROM sys.stats WHERE name = 'st_pw'))",
  "SELECT Note FROM dbo.Acct",
  "SELECT CAST(Password AS int) AS i FROM dbo.Acct",
  "SELECT 1 AS i FROM dbo.Acct WHERE CAST(Email AS int) = 1",
];
serverLog = "";
await session({ ...common, ...maskConfig({ masking: {} }) }, async (rpc) => {
  for (const query of attacks) {
    const all = await Promise.all(["json", "markdown", "csv"].map((response_format) => call(rpc, "mssql_query", { query, response_format })));
    const bad = all.find((x) => LEAK.test(x.text.toLowerCase()));
    check(`mask: ${query.slice(0, 90)}`, !bad && all.every((x) => /hidden/.test(x.text)), (bad ?? all[0]).text);
  }
  let r = await call(rpc, "mssql_query", { query: "SELECT Id, City, Email, Password AS x, Big FROM dbo.Acct WHERE Id = @id", parameters: { id: 1 } });
  check("mask: ordinary columns stay readable next to hidden ones", !r.isError && JSON.stringify(JSON.parse(r.text).rows) === JSON.stringify([{ Id: 1, City: "Oslo", Email: "[hidden: pii]", x: "[hidden: secret]", Big: "4111111111111111" }]), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT Id, Email FROM dbo.Acct WHERE Id = 2" });
  check("mask: NULL stays NULL", !r.isError && JSON.parse(r.text).rows[0].Email === null, r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT City, COUNT(*) AS n FROM dbo.Acct GROUP BY City" });
  check("mask: queries without hidden columns are untouched", !r.isError && !/hidden/.test(r.text) && /Oslo/.test(r.text), r.text);
  r = await call(rpc, "mssql_query", { query: "SELECT Emial FROM dbo.Acct" });
  check("mask: a wrong column name still gets its hint", r.isError && /Invalid column name/.test(r.text) && /Columns of dbo\.Acct/.test(r.text), r.text);

  r = await call(rpc, "mssql_sample_data", { tableName: "dbo.Acct" });
  check("mask: sample_data", !r.isError && !LEAK.test(r.text) && /Oslo/.test(r.text) && /hidden: secret/.test(r.text), r.text);
  r = await call(rpc, "mssql_sample_data", { tableName: "dbo.AcctV" });
  check("mask: sample_data on a view that renames the column", !r.isError && !LEAK.test(r.text) && /Rome/.test(r.text), r.text);
  for (const tableName of ["dbo.Acct", "dbo.AcctV"]) {
    r = await call(rpc, "mssql_profile_table", { tableName });
    check(`mask: profile_table ${tableName}`, !r.isError && !LEAK.test(r.text) && /Oslo/.test(r.text) && /hidden: secret/.test(r.text), r.text);
  }
  for (const format of ["csv", "json", "jsonl"]) {
    r = await call(rpc, "mssql_export_query", { query: "SELECT Id, City, Password AS x, Note FROM dbo.Acct", fileName: `m.${format}`, format });
    const file = r.isError ? "" : fs.readFileSync(JSON.parse(r.text).file, "utf8");
    check(`mask: ${format} export file`, /Oslo/.test(file) && /hidden: secret/.test(file) && !LEAK.test(file), r.text + file);
  }
  const job = async (query) => {
    const { jobId } = JSON.parse((await call(rpc, "mssql_job_start", { query })).text);
    for (let i = 0; i < 50; i++) {
      const s = await call(rpc, "mssql_job_status", { jobId });
      if (JSON.parse(s.text).status !== "running") return s;
      await new Promise((d) => setTimeout(d, 100));
    }
  };
  r = await job("SELECT City, Password AS x FROM dbo.Acct");
  check("mask: background job rows", /Oslo/.test(r.text) && /hidden: secret/.test(r.text) && !LEAK.test(r.text), r.text);
  r = await job("SELECT CAST(Password AS int) AS x FROM dbo.Acct");
  check("mask: background job error", /SQL error 245/.test(r.text) && !LEAK.test(r.text), r.text);
  r = await call(rpc, "mssql_explain", { query: "SELECT City FROM dbo.Acct WHERE Password = 'hunter2zz' AND Email = 'ann@corp.test'", includeXml: true });
  check("mask: explain does not echo literals in clear", !r.isError && !/ann@corp/.test(r.text), r.text);
});
check("mask: server log and console stay clean", serverLog.includes("SELECT") && !LEAK.test(serverLog), (serverLog.match(new RegExp(`.{80}(?:${LEAK.source}).{40}`)) ?? [""])[0]);

await session({ ...asSa, ...maskConfig({ masking: {} }), MSSQL_ALLOWED_PROCEDURES: "dbo.AcctP,dbo.AcctDyn,dbo.AcctErr", MSSQL_READ_ONLY: "false", MSSQL_WRITE_CONFIRMATION: "off" }, async (rpc) => {
  serverLog = "";
  let r = await call(rpc, "mssql_execute_procedure", { procedure: "dbo.AcctP", parameters: { o: { value: null, type: "nvarchar", output: true } } });
  check("mask: procedure rows, output parameter and return value", !r.isError && !LEAK.test(r.text) && /"o": "\[hidden/.test(r.text) && /"returnValue": "\[hidden/.test(r.text), r.text);
  r = await call(rpc, "mssql_execute_procedure", { procedure: "dbo.AcctDyn" });
  check("mask: dynamic SQL inside a procedure", !LEAK.test(r.text), r.text);
  r = await call(rpc, "mssql_execute_procedure", { procedure: "dbo.AcctErr" });
  check("mask: a run-time error that names a value as an object", r.isError && /SQL error 208/.test(r.text) && !LEAK.test(r.text), r.text);
  for (const query of ["DBCC SHOW_STATISTICS ('dbo.Acct', st_pw) WITH HISTOGRAM", "SELECT City FROM dbo.Acct; SELECT Password AS City FROM dbo.Acct", "SELECT 1 AS City; SELECT Password AS City FROM dbo.Acct", "IF 1 = 0 SELECT City FROM dbo.Acct ELSE SELECT Password AS City FROM dbo.Acct", "UPDATE dbo.Acct SET City = City OUTPUT inserted.Id, inserted.Password AS x", "EXEC sp_executesql N'SELECT Password AS p FROM dbo.Acct'", "EXEC ('SELECT Password AS p FROM dbo.Acct')", "DECLARE @t TABLE (Id int, City nvarchar(50)); INSERT @t EXEC dbo.AcctP; SELECT City FROM @t", "DECLARE c CURSOR FOR SELECT Password FROM dbo.Acct; OPEN c; FETCH NEXT FROM c; CLOSE c; DEALLOCATE c", "SELECT password_hash AS x FROM sys.sql_logins WHERE name = 'sa'"]) {
    r = await call(rpc, "mssql_query", { query });
    check(`mask (write mode): ${query.slice(0, 70)}`, !LEAK.test(r.text) && (r.isError || /hidden/.test(r.text)), r.text);
  }
  check("mask (write mode): server log stays clean", serverLog.includes("SQL error 208") && !LEAK.test(serverLog), serverLog.slice(-300));
});
await session({ ...common, ...maskConfig({ masking: {} }), MSSQL_USER: "mcp_it_nodef" }, async (rpc) => {
  const r = await call(rpc, "mssql_query", { query: "SELECT p FROM dbo.AcctIx WITH (NOEXPAND)" });
  check("mask: indexed view the login may not look into", !r.isError && !LEAK.test(r.text) && /hidden/.test(r.text), r.text);
});
// Expensive on purpose, so it ranks among the top queries.
await probe("SELECT COUNT_BIG(*) AS n FROM sys.all_columns a CROSS JOIN sys.all_objects b WHERE a.name + b.name <> N'zebra-literal'");
await session({ ...common, ...maskConfig({ masking: {} }) }, async (rpc) => {
  const top = await call(rpc, "mssql_top_queries", { top: 50, response_format: "json" });
  const usage = await call(rpc, "mssql_monitor_usage", { response_format: "json" });
  check("mask: literals in other sessions' statements", [top, usage].every((x) => !x.isError && /CROSS JOIN sys\.all_objects b WHERE a\.name \+ b\.name <> N'\[hidden\]'/.test(x.text) && !x.text.includes("zebra-literal")), top.text);
});

for (const [role, seesEmail, seesPassword] of [["hr", true, false], ["dba", true, true], ["dev", false, false]]) {
  serverLog = "";
  await session({ ...common, ...maskConfig(showConfig), MSSQL_ROLE: role }, async (rpc) => {
    let r = await call(rpc, "mssql_query", { query: "SELECT City, Email AS a, Password AS b, Note FROM dbo.Acct WHERE Id = 1" });
    check(`showTo: role ${role} sees ${seesEmail ? "" : "no "}PII and ${seesPassword ? "" : "no "}secrets`, !r.isError && r.text.includes("Oslo") && r.text.includes("ann@corp") === seesEmail && r.text.includes("bob@corp") === seesEmail && r.text.includes("hunter2") === seesPassword, r.text);
    r = await call(rpc, "mssql_query", { query: "SELECT CAST(Password AS int) AS i FROM dbo.Acct WHERE Email = 'ann@corp.test'" });
    check(`showTo: role ${role} error text`, r.isError && r.text.includes("hunter2") === seesPassword, r.text);
  });
  check(`showTo: role ${role} never reaches the log`, !LEAK.test(serverLog), serverLog.slice(-300));
}
fs.rmSync(maskDir, { recursive: true, force: true });

await session({ ...asSa, MSSQL_DENY_COLUMNS: "dbo.Acct.Password" }, async (rpc) => {
  for (const query of [attacks.find((q) => q.includes("dm_db_stats_histogram")), "SELECT p FROM dbo.AcctIx WITH (NOEXPAND)", "SELECT City, (SELECT Password FROM dbo.Acct b WHERE b.Id = a.Id FOR XML PATH('')) AS x FROM dbo.Acct a"]) {
    const r = await call(rpc, "mssql_query", { query });
    check(`policy: denied column not reachable: ${query.slice(0, 70)}`, r.isError && /Access policy/.test(r.text) && !LEAK.test(r.text), r.text);
  }
});
await session({ ...asSa, MSSQL_DENY_OBJECTS: "dbo.Acct" }, async (rpc) => {
  const r = await call(rpc, "mssql_query", { query: "SELECT p FROM dbo.AcctIx WITH (NOEXPAND)" });
  check("policy: denied table not reachable through its indexed view", r.isError && /Access policy/.test(r.text), r.text);
});

console.log(`\n========== INTEGRATION: ${pass} passed, ${fail} failed ==========`);
process.exit(fail > 0 ? 1 : 0);
