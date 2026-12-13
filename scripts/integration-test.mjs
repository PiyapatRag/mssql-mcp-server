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
    ALTER ROLE db_datareader ADD MEMBER mcp_it;
    ALTER ROLE db_denydatawriter ADD MEMBER mcp_it;
    GRANT VIEW DEFINITION TO mcp_it;
    GRANT SHOWPLAN TO mcp_it;`);
  await db.close();
}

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

console.log(`\n========== INTEGRATION: ${pass} passed, ${fail} failed ==========`);
process.exit(fail > 0 ? 1 : 0);
