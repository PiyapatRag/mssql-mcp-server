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
const roPassword = `Ro-${crypto.randomBytes(12).toString("hex")}!a1`;
const base = { server, port, user: "sa", password: saPassword, options: { encrypt: false, trustServerCertificate: true } };

async function seed() {
  const master = await sql.connect({ ...base, database: "master" });
  await master.request().batch(`
    IF DB_ID('McpIt') IS NOT NULL BEGIN ALTER DATABASE McpIt SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE McpIt; END
    CREATE DATABASE McpIt;
    IF SUSER_ID('mcp_it') IS NOT NULL DROP LOGIN mcp_it;
    CREATE LOGIN mcp_it WITH PASSWORD = '${roPassword}', CHECK_POLICY = OFF;
    GRANT VIEW SERVER STATE TO mcp_it;`);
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
  await db.request().batch(`CREATE TRIGGER dbo.trg_wt ON dbo.WT AFTER INSERT AS BEGIN WHILE @@TRANCOUNT > 0 COMMIT; END`);
  await db.close();
  const m2 = await sql.connect({ ...base, database: "master" });
  await m2.request().batch(`
    IF DB_ID('McpItOther') IS NOT NULL BEGIN ALTER DATABASE McpItOther SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE McpItOther; END
    IF DB_ID('McpItR10') IS NOT NULL DROP DATABASE McpItR10;
    IF SUSER_ID('probe_it') IS NOT NULL DROP LOGIN probe_it;
    CREATE DATABASE McpItOther;`);
  await m2.request().batch(`EXEC('CREATE TABLE McpItOther.dbo.Secret (v nvarchar(50)); INSERT McpItOther.dbo.Secret VALUES (N''other-db-secret'')')`);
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

function startServer(env) {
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
      if (m.id != null && pending.has(m.id)) {
        pending.get(m.id)(m);
        pending.delete(m.id);
      }
    }
  });
  p.stderr.on("data", () => {});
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
async function session(env, fn) {
  const { p, rpc } = startServer(env);
  await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "it", version: "0" } });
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

console.log(`\n========== INTEGRATION: ${pass} passed, ${fail} failed ==========`);
process.exit(fail > 0 ? 1 : 0);
