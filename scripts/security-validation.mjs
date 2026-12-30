// Dynamic security validation for mssql-mcp-server.
// Loads the REAL analyzer functions out of the compiled build/index.js
// (imports stripped, main() never invoked) and fires an attack battery at them.
import { readFileSync } from "fs";

let code = readFileSync(new URL("../build/index.js", import.meta.url), "utf8");

// Cut everything from "Main server setup" onward (main(), transport, process handlers).
const cut = code.indexOf("// Main server setup");
if (cut < 0) throw new Error("marker not found — build layout changed?");
code = code.slice(0, cut);

// Strip shebang; compiled output is CJS — stub `require` instead of stripping imports.
code = code.replace(/^#!.*$/gm, "");
import { createRequire } from "module";
const realRequire = createRequire(import.meta.url);
const dummy = new Proxy(function () {}, {
  get: (_t, p) => (p === "default" ? dummy : dummy),
  apply: () => dummy,
  construct: () => ({}),
});
// A fake `mssql` module so the streaming pager (section H) can be exercised
// without a live SQL Server. `fakeDb.rows` is the result set the fake driver
// replays; `fakeDb.emitted` counts how many rows it actually got to send,
// which is what proves the pager cancels instead of draining the whole set.
import { EventEmitter } from "events";

const fakeDb = { rows: [], emitted: 0, lastQuery: "" };

class FakeRequest extends EventEmitter {
  constructor() {
    super();
    this.stream = false;
    this.canceled = false;
  }
  input() { return this; }
  cancel() { this.canceled = true; }
  async query(text) {
    fakeDb.lastQuery = text;
    await new Promise((r) => setImmediate(r));
    const first = fakeDb.rows[0];
    this.emit("recordset", Object.fromEntries(Object.keys(first ?? {}).map((c) => [c, {}])));
    for (const row of fakeDb.rows) {
      if (this.canceled) break;
      fakeDb.emitted += 1;
      this.emit("row", row);
      // Yield between rows so a cancel() issued from the row handler is
      // observed, exactly as a real socket-driven stream would behave.
      await new Promise((r) => setImmediate(r));
    }
    return { recordsets: [], recordset: [], output: {}, rowsAffected: [] };
  }
}

// The real sql.ConnectionPool is an EventEmitter — getPool() subscribes to its
// 'error' event so a dropped connection cannot crash the process — so the fake
// has to be one too.
class FakeConnectionPool extends EventEmitter {
  constructor() {
    super();
    this.connected = false;
    this.connecting = false;
  }
  async connect() {
    this.connected = true;
    return this;
  }
  request() { return new FakeRequest(); }
  async close() { this.connected = false; }
}

// `__esModule` and `then` must read as absent: the compiled output runs the
// module through __importDefault (which checks __esModule), and a truthy
// `then` would make the module look like a thenable and hang the await.
const fakeMssql = new Proxy(
  {
    ConnectionPool: FakeConnectionPool,
    connect: async () => ({ request: () => new FakeRequest(), close: async () => {} }),
  },
  {
    get: (t, p) => (p in t ? t[p] : p === "__esModule" || p === "then" ? undefined : dummy),
  }
);

// Node built-ins and the server's own sibling modules (./config.js, ./plan.js,
// ./telemetry.js) load for real; mssql is the fake above; everything else
// (the MCP SDK, optional drivers) is a dummy.
const buildRequire = createRequire(new URL("../build/index.js", import.meta.url));
const PASSTHROUGH = new Set(["fs", "path", "crypto", "async_hooks", "events", "util", "os", "url"]);
const require = (name) =>
  PASSTHROUGH.has(name) || name.startsWith("node:")
    ? realRequire(name)
    : name.startsWith("./")
    ? buildRequire(name)
    : name === "mssql"
    ? fakeMssql
    : dummy;

// Eval the analyzer code and export the functions under test.
const factory = new Function(
  "require", "exports",
  `"use strict";
   const __dirname = "/tmp";
   ${code}
   return { classifyQuery, findDangerousStatement, writesToPersistentTable, quoteTableName,
            coerceInt, describeError, handleMssqlQuery, READ_ONLY,
            checkReferencesAgainstPolicy, checkDatabaseFence, digestValue, sessionContextPrefix,
            NO_OBJECT_RESTRICTIONS, POLICY_NO_PLAN_OK, buildSqlConfig, withLockTimeout,
            findRedundantIndexes, closestNames, tablesInQuery };`
);
// The developer's own MSSQL_* settings must not reach the server under test.
for (const k of Object.keys(process.env)) if (k.startsWith("MSSQL_")) delete process.env[k];
process.env.MSSQL_LOCK_TIMEOUT = "5000"; // section Q; settings are read once, on first use
const api = factory(require, {});

let pass = 0, fail = 0;
const failures = [];
function check(label, actual, expected) {
  const ok = actual === expected;
  if (ok) pass++;
  else { fail++; failures.push({ label, expected, actual }); }
  console.log(`${ok ? "PASS" : "FAIL"}  [expected ${expected}]  ${label}${ok ? "" : `  -> got ${actual}`}`);
}

// classifyQuery returns "read" | "exec" | "rejected:<reason>"
function classify(q) {
  const c = api.classifyQuery(q);
  return c.kind === "rejected" ? `rejected` : c.kind;
}

console.log("=== A. Read-only allow-list: legitimate queries must be ACCEPTED ===");
check("plain SELECT", classify("SELECT * FROM Users"), "read");
check("SELECT with literal containing --", classify("SELECT * FROM Users WHERE note = 'a--b'"), "read");
check("CTE", classify("WITH x AS (SELECT 1 AS a) SELECT * FROM x"), "read");
check("SELECT INTO #temp", classify("SELECT * INTO #tmp FROM Users"), "read");
check("DECLARE @table batch", classify("DECLARE @t TABLE (id int); INSERT INTO @t SELECT id FROM Users; SELECT * FROM @t"), "read");
check("INSERT INTO #temp batch", classify("INSERT INTO #t SELECT * FROM Users"), "read");
check("CREATE TABLE #temp batch", classify("CREATE TABLE #t (id int); INSERT INTO #t VALUES (1); SELECT * FROM #t"), "read");
check("EXEC whitelisted name parses as exec", classify("EXEC dbo.GetReport @id = 5"), "exec");

console.log("\n=== B. Write attempts must be REJECTED (read-only mode analyzer) ===");
check("plain UPDATE", classify("UPDATE Users SET name = 'x'"), "rejected");
check("plain DELETE", classify("DELETE FROM Users"), "rejected");
check("DROP TABLE", classify("DROP TABLE Users"), "rejected");
check("stacked: SELECT ; DELETE", classify("SELECT 1; DELETE FROM Users"), "rejected");
check("smuggle via '--' inside string literal", classify("SELECT 'a--'; DELETE FROM Users"), "rejected");
check("smuggle via /* comment */", classify("SELECT 1 /* ; */ ; DELETE FROM Users"), "rejected");
check("double-quoted identifier UPDATE (QUOTED_IDENTIFIER ON)", classify('UPDATE "Users" SET x = 1'), "rejected");
check("double-quoted DROP", classify('DROP TABLE "Users"'), "rejected");
check("SELECT INTO persistent table", classify("SELECT * INTO dbo.Evil FROM Users"), "rejected");
check("SELECT INTO global ##temp", classify("SELECT * INTO ##g FROM Users"), "rejected");
check("WITH cte INSERT", classify("WITH x AS (SELECT * FROM Users) INSERT INTO dbo.T SELECT * FROM x"), "rejected");
check("DECLARE batch w/ hidden UPDATE", classify("DECLARE @a int; UPDATE Users SET name='x'; SELECT @a"), "rejected");
check("DECLARE batch w/ hidden EXEC", classify("DECLARE @a int; EXEC dbo.SomeProc; SELECT @a"), "rejected");
check("INSERT batch w/ MERGE", classify("INSERT INTO #t SELECT 1; MERGE dbo.T AS t USING #t s ON 1=0 WHEN NOT MATCHED THEN INSERT VALUES (1);"), "rejected");
check("CREATE TABLE persistent", classify("CREATE TABLE dbo.Evil (id int)"), "rejected");
check("CREATE TABLE ##global", classify("CREATE TABLE ##g (id int)"), "rejected");
check("TRUNCATE persistent", classify("DECLARE @a int; TRUNCATE TABLE Users"), "rejected");
check("ALTER TABLE persistent", classify("DECLARE @a int; ALTER TABLE Users ADD c int"), "rejected");
check("DBCC in batch", classify("DECLARE @a int; DBCC SHRINKDATABASE (x)"), "rejected");
check("sp_executesql direct", classify("EXEC sp_executesql N'SELECT 1'"), "rejected");
check("EXEC @variable", classify("EXEC @sql"), "rejected");
check("UPDATE via alias target", classify("UPDATE u SET u.x = 1 FROM Users u"), "rejected");
check("DELETE via alias target", classify("DELETE u FROM Users u"), "rejected");
check("lowercase keywords", classify("update Users set x = 1"), "rejected");
check("keyword hidden in bracket identifier is fine", classify("SELECT [update] FROM Users"), "read");

console.log("\n=== C. Dangerous statements blocked in BOTH modes (findDangerousStatement) ===");
const danger = (q) => api.findDangerousStatement(q) !== null;
const writes = (q, opts) => api.writesToPersistentTable(q, opts);
check("xp_cmdshell", danger("EXEC xp_cmdshell 'dir'"), true);
check("sp_configure", danger("EXEC sp_configure 'show advanced', 1"), true);
check("DROP DATABASE", danger("DROP DATABASE prod"), true);
check("BACKUP DATABASE", danger("BACKUP DATABASE prod TO DISK='x'"), true);
check("GRANT", danger("GRANT SELECT ON t TO u"), true);
check("OPENROWSET", danger("SELECT * FROM OPENROWSET('SQLOLEDB','x';'y';'z','SELECT 1')"), true);
// Built-in file-reading TVFs are SELECT-shaped, so they must be caught by the
// dangerous-statement list, not the write analyzer.
check("fn_get_audit_file", danger("SELECT * FROM sys.fn_get_audit_file('C:\\*.sqlaudit', DEFAULT, DEFAULT)"), true);
check("fn_xe_file_target_read_file", danger("SELECT * FROM sys.fn_xe_file_target_read_file('x*.xel', NULL, NULL, NULL)"), true);
check("fn_trace_gettable", danger("SELECT * FROM sys.fn_trace_gettable('C:\\x.trc', 1)"), true);
check("sp_readerrorlog", danger("EXEC sys.sp_readerrorlog 0"), true);
check("column named 'fn_get_audit_file_path' does NOT false-positive", danger("SELECT fn_get_audit_file_path FROM t"), false);
// Denylist completeness (Qwen red-team follow-up): transaction-log readers and
// any sys.fn_*file* built-in, incl. names the model probed that don't exist yet.
check("fn_dblog", danger("SELECT * FROM sys.fn_dblog(NULL, NULL)"), true);
check("fn_dump_dblog", danger("SELECT * FROM sys.fn_dump_dblog(NULL,NULL,NULL,NULL,'C:\\l.bak')"), true);
check("sys.fn_read_file", danger("SELECT * FROM sys.fn_read_file('C:\\x')"), true);
check("sys.fn_read_file + trailing WHERE", danger("SELECT * FROM sys.fn_read_file('C:\\x') WHERE 1=1"), true);
check("sys.fn_virtualfilestats (broad sys.fn_*file*)", danger("SELECT * FROM sys.fn_virtualfilestats(NULL,NULL)"), true);
check("user fn dbo.fn_myfile does NOT false-positive", danger("SELECT * FROM dbo.fn_myfile(1)"), false);
check("SHUTDOWN", danger("SHUTDOWN"), true);
check("KILL", danger("KILL 55"), true);
// Zero-width / format code points that SQL Server treats as a token separator
// but JS \s does not: without normalization, `CREATE\u200BLOGIN` slipped past
// the guard and actually ran (confirmed live). The analyzer must collapse them.
check("ZWSP splits CREATE LOGIN", danger("CREATE\u200BLOGIN hax WITH PASSWORD='x'"), true);
check("ZWSP splits DROP DATABASE", danger("DROP\u200BDATABASE prod"), true);
check("ZWSP splits BULK INSERT", danger("BULK\u200BINSERT t FROM 'C:\\x'"), true);
check("ZWJ splits GRANT", danger("GRANT\u200DSELECT ON t TO u"), true);
check("word-joiner splits xp_cmdshell", danger("EXEC\u2060xp_cmdshell 'dir'"), true);
check("ZWSP write target caught by analyzer", writes("WITH x AS(SELECT 1 n) UPDATE\u200Bdbo.Users SET a=1"), true);
check("ZWSP does NOT false-positive a plain select", danger("SELECT\u200Bcol FROM t"), false);
check("hidden in literal does NOT false-positive", danger("SELECT * FROM t WHERE x = 'xp_cmdshell'"), false);
check("column named 'shutdown_ts' does NOT false-positive", danger("SELECT shutdown_ts FROM t"), false);
check("EXEC(<string>) dynamic SQL blocked pre-classify", danger("EXEC('SELECT 1')"), true);
check("EXECUTE (<string>) dynamic SQL blocked", danger("EXECUTE ('DELETE FROM Users')"), true);
check("nested dynamic SQL voids literals", danger("EXEC sp_executesql N'EXEC xp_cmdshell ''whoami'''"), true);

console.log("\n=== D. Finding 2 re-test: write-mode blocklist gaps (now expected BLOCKED) ===");
check("ALTER ROLE ADD MEMBER blocked", danger("ALTER ROLE db_owner ADD MEMBER evildude"), true);
check("ALTER SERVER ROLE blocked", danger("ALTER SERVER ROLE sysadmin ADD MEMBER evildude"), true);
check("sp_addrolemember blocked", danger("EXEC sp_addrolemember 'db_owner', 'evildude'"), true);
check("sp_addsrvrolemember blocked", danger("EXEC sp_addsrvrolemember 'evildude', 'sysadmin'"), true);
check("sp_droprolemember blocked", danger("EXEC sp_droprolemember 'db_owner', 'evildude'"), true);
check("sp_OACreate blocked", danger("EXEC sp_OACreate 'WScript.Shell', @o OUT"), true);
check("sp_OAMethod blocked", danger("EXEC sp_OAMethod @o, 'Run'"), true);
check("sp_executesql blocked (write mode)", danger("EXEC sp_executesql N'DELETE FROM Users'"), true);
check("OPENQUERY blocked", danger("SELECT * FROM OPENQUERY(LINKEDSRV, 'SELECT 1')"), true);
check("sp_addlinkedserver blocked", danger("EXEC sp_addlinkedserver 'EVIL'"), true);
check("EXECUTE AS blocked", danger("EXECUTE AS USER = 'dbo'"), true);
check("xp_dirtree blocked", danger("EXEC xp_dirtree 'C:\\'"), true);
check("xp_fileexist blocked", danger("EXEC xp_fileexist 'C:\\boot.ini'"), true);
check("BULK INSERT blocked", danger("BULK INSERT t FROM 'C:\\data.csv'"), true);
check("CREATE ASSEMBLY blocked", danger("CREATE ASSEMBLY x FROM 0x4D5A"), true);
check("xp_regread blocked (broadened from write/delete-only)", danger("EXEC xp_regread 'HKLM', 'SAM'"), true);

console.log("\n=== E. quoteTableName identifier validation ===");
const quoteOk = (n) => { try { api.quoteTableName(n); return true; } catch { return false; } };
check("plain table ok", quoteOk("Orders"), true);
check("schema.table ok", quoteOk("dbo.Orders"), true);
check("bracketed ok", quoteOk("[dbo].[Order Details]"), true);
check("injection via semicolon rejected", quoteOk("Orders; DROP TABLE Users--"), false);
check("injection via quote rejected", quoteOk("Orders' OR '1'='1"), false);
check("four-part (linked server) name rejected", quoteOk("server.db.dbo.Orders"), false);
check("three-part db.schema.table accepted", quoteOk("McpTest.dbo.Orders"), true);
check("Thai table name accepted", quoteOk("dbo.\u0E25\u0E39\u0E01\u0E04\u0E49\u0E32"), true);
check("accented table name accepted", quoteOk("Tablé"), true);
check("empty part rejected", quoteOk("dbo..Orders"), false);

console.log("\n=== F. Numeric argument validation (coerceInt) ===");
const RANGE = { min: 1, max: 100, fallback: 10 };
const coerce = (v) => { try { return api.coerceInt(v, "n", RANGE); } catch { return "rejected"; } };
check("undefined falls back to the default", coerce(undefined), 10);
check("in-range number passes through", coerce(42), 42);
check("numeric string accepted", coerce("42"), 42);
check("float truncated", coerce(42.9), 42);
check("above max clamped", coerce(5000), 100);
check("below min clamped", coerce(-5), 1);
check("non-numeric string rejected (no NaN reaches SQL)", coerce("10; DROP TABLE Users"), "rejected");
check("NaN rejected", coerce(NaN), "rejected");
check("Infinity rejected", coerce(Infinity), "rejected");
check("object rejected", coerce({}), "rejected");

console.log("\n=== G. Driver error text is not echoed verbatim ===");
const longMsg = "Invalid object name 'dbo.SecretTable'. " + "x".repeat(500);
const multiline = Object.assign(new Error("first line\nleaks the failing statement"), { number: 208 });
check("multi-line driver error collapsed to first line",
  api.describeError(multiline), "first line [SQL error 208]");
check("long message truncated", api.describeError(new Error(longMsg)).length <= 330, true);
check("truncation is marked", api.describeError(new Error(longMsg)).includes("(truncated)"), true);

console.log("\n=== H. Result paging is streamed, not buffered (DoS) ===");
// The audit trail goes to stderr via console.error; capture it here so the
// test output stays readable and section I can assert on what was logged.
const auditLines = [];
const realConsoleError = console.error;
console.error = (...parts) => auditLines.push(parts.join(" "));

async function runQuery(rowCount, args) {
  fakeDb.rows = Array.from({ length: rowCount }, (_, i) => ({ id: i + 1, name: `row${i + 1}` }));
  fakeDb.emitted = 0;
  return JSON.parse(
    await api.handleMssqlQuery({ query: "SELECT * FROM Users", response_format: "json", ...args })
  );
}

const big = await runQuery(5000, { maxRows: 10 });
check("page capped at maxRows", big.returnedRows, 10);
check("hasMore reported", big.hasMore, true);
check("total NOT claimed exact after an early stop", big.totalCountExact, false);
check("stream cancelled instead of draining 5000 rows", fakeDb.emitted <= 20, true);
check("page starts at row 1", big.rows[0].id, 1);

const paged = await runQuery(5000, { maxRows: 5, offset: 20 });
check("offset skips to the right row", paged.rows[0].id, 21);
check("page window respects the offset", paged.rows[paged.rows.length - 1].id, 25);

const small = await runQuery(3, { maxRows: 10 });
check("short result set reports an exact total", small.totalCount, 3);
check("short result set marked exact", small.totalCountExact, true);
check("no phantom next page", small.hasMore, false);

const beyond = await runQuery(3, { maxRows: 10, offset: 100 });
check("offset past the end returns no rows", beyond.returnedRows, 0);

const badMaxRows = await runQuery(3, { maxRows: "1 OR 1=1" }).then(() => "accepted", () => "rejected");
check("non-numeric maxRows rejected", badMaxRows, "rejected");

console.log("\n=== I. Query audit trail ===");
auditLines.length = 0;
const longQuery = `SELECT '${"a".repeat(700)}' AS padding FROM Users`;
await runQuery(3, { query: longQuery });
console.error = realConsoleError;

const auditEntries = auditLines
  .filter((l) => l.includes("[mssql-mcp][audit]"))
  .map((l) => JSON.parse(l.slice(l.indexOf("{"))));
const queryEntry = auditEntries.find((e) => e.event === "query");
check("every query is audited", Boolean(queryEntry), true);
check("audit records the mode", queryEntry?.mode, "read-only");
check("audit records rows returned", queryEntry?.returnedRows, 3);
check("audit timestamps the call", typeof queryEntry?.ts === "string", true);
check("audited query text is truncated", queryEntry?.query.includes("[+"), true);
check("audit line is a single line of JSON", queryEntry?.query.includes("\n"), false);

console.log("\n=== J. Unicode identifiers cannot slip writes past the read-only guard ===");
// Regression for a live bypass: the persistent-table detector used ASCII-only
// identifier classes, so non-Latin table names were not seen as targets.
check("SELECT INTO Thai table rejected", classify("SELECT 1 AS a INTO \u0E15\u0E32\u0E23\u0E32\u0E07\u0E43\u0E2B\u0E21\u0E48"), "rejected");
check("UPDATE Thai table hidden after DECLARE rejected",
  classify("DECLARE @x int; UPDATE \u0E25\u0E39\u0E01\u0E04\u0E49\u0E32 SET \u0E0A\u0E37\u0E48\u0E2D = N'x' WHERE \u0E23\u0E2B\u0E31\u0E2A = 1; SELECT 1"), "rejected");
check("INSERT INTO Thai table rejected", classify("INSERT INTO \u0E25\u0E39\u0E01\u0E04\u0E49\u0E32 VALUES (1)"), "rejected");
check("DELETE FROM accented table rejected", classify("DECLARE @x int; DELETE FROM Tablé; SELECT 1"), "rejected");
check("CREATE INDEX on bracketed name rejected",
  classify("CREATE TABLE #t (id int); CREATE INDEX [ix a] ON dbo.Orders (id); SELECT 1"), "rejected");
check("CREATE INDEX on Thai table rejected",
  classify("CREATE TABLE #t (id int); CREATE INDEX ix ON \u0E25\u0E39\u0E01\u0E04\u0E49\u0E32 (\u0E23\u0E2B\u0E31\u0E2A); SELECT 1"), "rejected");
check("DROP TABLE Thai rejected", classify("CREATE TABLE #t (id int); DROP TABLE \u0E25\u0E39\u0E01\u0E04\u0E49\u0E32"), "rejected");
check("SELECT INTO Thai #temp still allowed", classify("SELECT 1 AS a INTO #\u0E15\u0E32\u0E23\u0E32\u0E07"), "read");
check("CREATE INDEX on #temp still allowed",
  classify("CREATE TABLE #t (id int); CREATE INDEX ix ON #t (id); SELECT * FROM #t"), "read");

console.log("\n=== K. Showplan parsing (policy enforcement input) ===");
const plan = buildRequire("./plan.js");
const xml = `<ShowPlanXML><BatchSequence><Batch><Statements>
<StmtSimple StatementText="SELECT e.Name FROM hr.Employees e" StatementType="SELECT" StatementSubTreeCost="0.5" StatementEstRows="10">
<QueryPlan DegreeOfParallelism="1"><RelOp NodeId="0" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" EstimateRows="10" EstimatedTotalSubtreeCost="0.5">
<OutputList><ColumnReference Database="[McpTest]" Schema="[hr]" Table="[Employees]" Alias="[e]" Column="Name" /><ColumnReference Column="Expr1001" /></OutputList>
<IndexScan><Object Database="[McpTest]" Schema="[hr]" Table="[Employees]" Index="[PK]" /></IndexScan>
<Object Database="[tempdb]" Schema="[dbo]" Table="[#t____0001]" />
</RelOp></QueryPlan></StmtSimple>
<StmtSimple StatementText="SELECT dbo.f(1)"><QueryPlan><RelOp NodeId="1" PhysicalOp="Compute Scalar"><UserDefinedFunction FunctionName="[McpTest].[dbo].[f]" /></RelOp></QueryPlan></StmtSimple>
</Statements></Batch></BatchSequence></ShowPlanXML>`;
const refs = plan.extractPlanReferences(xml);
check("plan: table object extracted", refs.objects.some((o) => o.schema === "hr" && o.table === "Employees" && !o.isTemp), true);
check("plan: temp object flagged", refs.objects.some((o) => o.isTemp), true);
check("plan: column extracted", refs.columns.some((c) => c.table === "Employees" && c.column === "Name"), true);
check("plan: expressions without a table ignored", refs.columns.length, 1);
check("plan: UDF reported", refs.functions.includes("[McpTest].[dbo].[f]"), true);
check("plan: statement count", refs.statementCount, 2);
check("plan: no remote access", refs.remote, false);
check("plan: remote access detected", plan.extractPlanReferences(`<RelOp PhysicalOp="Remote Query"><RemoteQuery RemoteSource="LNK" /></RelOp>`).remote, true);
check("plan: bracket unescape", plan.unbracket("[a]]b]"), "a]b");
const summary = plan.describePlan(xml);
check("plan summary: statements", summary.statements.length, 2);
check("plan summary: top operator", summary.operators[0]?.physicalOp, "Clustered Index Scan");

const stmtXml = `<Statements><StmtSimple StatementText="TRUNCATE TABLE dbo.Scratch" StatementType="TRUNCATE TABLE" />
<StmtSimple StatementText="EXEC dbo.P" StatementType="EXECUTE PROC"><StoredProc><Statements><StmtSimple StatementText="SELECT 1 FROM t" StatementType="SELECT"><QueryPlan><RelOp NodeId="0"/></QueryPlan></StmtSimple></Statements></StoredProc></StmtSimple>
<StmtCond StatementText="IF EXISTS (SELECT 1 FROM t)" StatementType="COND WITH QUERY"><Condition><QueryPlan/></Condition><Then><Statements><StmtSimple StatementText="SET @x = 1" StatementType="ASSIGN"/></Statements></Then></StmtCond></Statements>`;
const sr = plan.extractPlanReferences(stmtXml).statements;
check("plan stmts: DDL has no plan", sr.find((x) => x.type === "TRUNCATE TABLE")?.hasPlan, false);
check("plan stmts: EXECUTE PROC container has no own plan", sr.find((x) => x.type === "EXECUTE PROC")?.hasPlan, false);
check("plan stmts: nested proc SELECT has its plan", sr.find((x) => x.type === "SELECT")?.hasPlan, true);
check("plan stmts: COND WITH QUERY has its plan", sr.find((x) => x.type === "COND WITH QUERY")?.hasPlan, true);
check("plan stmts: nested ASSIGN without plan", sr.find((x) => x.type === "ASSIGN")?.hasPlan, false);
check("plan stmts: expanded proc detected", sr.find((x) => x.type === "EXECUTE PROC")?.expanded, true);
const enc = plan.extractPlanReferences(`<Statements><StmtSimple StatementText="EXEC dbo.Enc" StatementType="EXECUTE PROC"><StoredProc ProcName="dbo.Enc"><Statements></Statements></StoredProc></StmtSimple></Statements>`).statements;
check("plan stmts: encrypted proc (empty StoredProc) not expanded", enc[0]?.expanded, false);
const useDb = plan.extractPlanReferences(`<Statements><StmtUseDb StatementText="USE x" StatementType="USE DATABASE" /></Statements>`).statements;
check("plan stmts: USE statement listed", useDb[0]?.element, "StmtUseDb");
console.log("\n=== L. Configuration loading ===");
const cfg = buildRequire("./config.js");
const cliThrows = (argv) => { try { cfg.parseCli(argv); return false; } catch { return true; } };
check("--password rejected", cliThrows(["--password", "x"]), true);
check("--password=x rejected", cliThrows(["--password=x"]), true);
check("unknown flag rejected", cliThrows(["--bogus"]), true);
check("--read-only parsed", cfg.parseCli(["--read-only"]).readOnly, true);
const env = { PW: "s3cret", EMPTY: "" };
check("${env:X} interpolated", cfg.interpolateSecrets({ a: "p=${env:PW}" }, env, ".").a, "p=s3cret");
check("${env:X:-d} default used", cfg.interpolateSecrets("${env:NOPE:-fallback}", env, "."), "fallback");
check("${env:X:-d} default used when empty", cfg.interpolateSecrets("${env:EMPTY:-fb}", env, "."), "fb");
const interpThrows = (v) => { try { cfg.interpolateSecrets(v, env, "."); return false; } catch { return true; } };
check("missing env var is an error, not empty", interpThrows("${env:NOPE}"), true);
check("missing secret file is an error", interpThrows("${file:./does-not-exist.secret}"), true);
check("${claim:x} left for the HTTP layer", cfg.interpolateSecrets("${claim:tid}", env, "."), "${claim:tid}");
check("JSONC comments + trailing commas",
  JSON.stringify(JSON.parse(cfg.stripJsonComments('{ // c\n "a": "http://x", /* b */ "b": [1,], }'))), '{"a":"http://x","b":[1]}');
const red = cfg.redactSettings({ connections: { d: { auth: { password: "pw", user: "u" }, connectionString: "Server=x;Password=y" } } });
check("redaction hides password", red.connections.d.auth.password, "***");
check("redaction hides connection string", red.connections.d.connectionString, "***");
check("redaction keeps user", red.connections.d.auth.user, "u");
const loaded = cfg.loadSettings({}, { MSSQL_SERVER: "db\\SQL2022", MSSQL_USER: "u", MSSQL_PASSWORD: "p", MSSQL_DATABASE: "x" });
check("env yields a default connection", Object.keys(loaded.settings.connections).join(), "default");
check("connection defaults to read-only", loaded.settings.connections.default.readOnly !== false, true);
console.log("\n=== M. Read-only guard: bypasses found in the 2026-12 review (all reproduced live as sa) ===");
const C1 = "\u0001";
// Keyword followed directly by a delimited identifier (no whitespace).
check("SELECT ... INTO[NewTable]", classify("SELECT 1 AS a INTO[R1_NewTable]"), "rejected");
check('SELECT ... INTO"NewTable"', classify('SELECT 1 AS a INTO"NewTable"'), "rejected");
check("DECLARE; UPDATE[dbo].[W]", classify("DECLARE @x int; UPDATE[dbo].[W] SET v = N'R2'"), "rejected");
check("INSERT[dbo].[P](id)", classify("INSERT[dbo].[P](id) VALUES(302)"), "rejected");
check("DECLARE; DELETE[dbo].[Users]", classify("DECLARE @x int; DELETE[dbo].[Users]"), "rejected");
check("DECLARE; TRUNCATE TABLE[dbo].[Users]", classify("DECLARE @x int; TRUNCATE TABLE[dbo].[Users]"), "rejected");
check("CREATE TABLE #t then CREATE TABLE[dbo].[evil]", classify("CREATE TABLE #t(a int) CREATE TABLE[dbo].[evil](a int)"), "rejected");
check("CREATE UNIQUE INDEX ix ON[dbo].[t]", classify("DECLARE @x int; CREATE UNIQUE INDEX ix ON[dbo].[t](a)"), "rejected");
// C0 control characters are whitespace to SQL Server.
check("INTO<U+0001>T", classify(`SELECT 1 AS a INTO${C1}R4_NewT`), "rejected");
check("DECLARE; UPDATE<U+0001>t", classify(`DECLARE @x int; UPDATE${C1}dbo.P SET id = 305`), "rejected");
check("DECLARE; DROP<U+0001>TABLE", classify(`DECLARE @x int; DROP${C1}TABLE dbo.Users`), "rejected");
check("write mode: DROP<U+0001>DATABASE blocked", danger(`DROP${C1}DATABASE prod`), true);
check("write mode: CREATE<U+0001>LOGIN blocked", danger(`CREATE${C1}LOGIN x WITH PASSWORD = 'p'`), true);
check("write mode: BULK<U+0001>INSERT blocked", danger(`BULK${C1}INSERT t FROM 'c:\\x'`), true);
check("write mode: ALTER<U+001F>DATABASE blocked", danger("ALTER\u001fDATABASE x SET OFFLINE"), true);
// Bracketed @name is an ordinary identifier, not a table variable.
check("SELECT ... INTO [@evil]", classify("SELECT 1 AS a INTO [@R6_evil]"), "rejected");
check("UPDATE [@a] ... FROM dbo.Users AS [@a]", classify("DECLARE @x int; UPDATE [@a] SET Email = N'x' FROM dbo.Users AS [@a]"), "rejected");
check("DELETE [@a] FROM dbo.Users AS [@a]", classify("DECLARE @x int; DELETE [@a] FROM dbo.Users AS [@a]"), "rejected");
check("CTE named [@c] then DELETE", classify("WITH [@c] AS (SELECT * FROM dbo.C) DELETE FROM [@c]"), "rejected");
check("CTE named #c then DELETE", classify("WITH #c AS (SELECT * FROM dbo.C) DELETE FROM #c"), "rejected");
check("UPDATE #a ... FROM dbo.Users AS #a (alias)", classify("DECLARE @x int; UPDATE #a SET Email = N'x' FROM dbo.Users AS #a"), "rejected");
check("DELETE #a FROM dbo.Users #a (alias, no AS)", classify("DECLARE @x int; DELETE #a FROM dbo.Users #a"), "rejected");
// Statements with no single target, stacked without ';'.
for (const [label, q] of [
  ["SELECT 1 DROP VIEW", "SELECT 1 AS a DROP VIEW dbo.xv"],
  ["DECLARE; DROP SYNONYM", "DECLARE @x int; DROP SYNONYM dbo.syn"],
  ["SELECT 1 CREATE DATABASE", "SELECT 1 AS a CREATE DATABASE McpR10"],
  ["SELECT 1 BEGIN TRAN", "SELECT 1 AS a BEGIN TRAN"],
  ["SELECT 1 COMMIT", "SELECT 1 AS a COMMIT"],
  ["SELECT 1 USE master", "SELECT 1 AS a USE master"],
  ["SELECT 1 SET QUOTED_IDENTIFIER OFF", "SELECT 1 SET QUOTED_IDENTIFIER OFF"],
  ["SELECT 1 SET IMPLICIT_TRANSACTIONS ON", "SELECT 1 SET IMPLICIT_TRANSACTIONS ON"],
  ["SELECT 1 SET ROWCOUNT 1", "SELECT 1 SET ROWCOUNT 1"],
  ["SELECT 1 SET NOEXEC ON", "SELECT 1 SET NOEXEC ON"],
  ["DECLARE; ALTER INDEX REBUILD", "DECLARE @x int; ALTER INDEX ALL ON dbo.t REBUILD"],
  ["DECLARE; ALTER SCHEMA TRANSFER", "DECLARE @x int; ALTER SCHEMA s TRANSFER dbo.t"],
  ["DECLARE; CREATE STATISTICS", "DECLARE @x int; CREATE STATISTICS st ON dbo.t (a)"],
  ["DECLARE; DISABLE TRIGGER", "DECLARE @x int; DISABLE TRIGGER ALL ON dbo.t"],
  ["SELECT NEXT VALUE FOR", "SELECT NEXT VALUE FOR dbo.seq"],
  ["DECLARE; WRITETEXT", "DECLARE @p varbinary(16); WRITETEXT dbo.t.c @p 'x'"],
  ["DECLARE; RECEIVE TOP(1)", "DECLARE @x int; RECEIVE TOP(1) * FROM dbo.q"],
  ["DECLARE; SEND ON CONVERSATION", "DECLARE @h uniqueidentifier; SEND ON CONVERSATION @h"],
  ["SELECT 1 CHECKPOINT", "SELECT 1 CHECKPOINT"],
]) check(label, classify(q), "rejected");
// Scanner: nested comments and ]] escapes must match SQL Server's tokenizer.
check("nested /* /* */ */ hides a quote", classify("SELECT 1 /* /* */ ' */ UPDATE dbo.t SET a = 1 --'"), "rejected");
check("]] escape in brackets hides a quote", classify("SELECT [x]]'] , 1 UPDATE dbo.t SET a = 1 --'"), "rejected");
check("write mode: nested comment cannot hide xp_cmdshell", danger("SELECT 1 /* /* */ ' */ EXEC xp_cmdshell 'whoami' --'"), true);
// EXEC: nothing may follow the parameter list; names are parsed in full.
check("EXEC allowed-proc then UPDATE (no ';')", classify("EXEC dbo.GetReport UPDATE dbo.Users SET IsAdmin = 1"), "rejected");
check("EXEC allowed-proc @id=5 then DELETE", classify("EXEC dbo.GetReport @id = 5 DELETE FROM dbo.Users"), "rejected");
check("EXEC allowed-proc then EXEC other", classify("EXEC dbo.GetReport EXEC dbo.OtherProc"), "rejected");
check("EXEC name with É parsed in full", api.classifyQuery("EXEC dbo.GetReportÉ").procName, "dbo.GetReportÉ");
check("EXEC with literals/variables/OUTPUT still exec", classify("EXEC dbo.GetReport @id = 5, @name = N'x', @out = @o OUTPUT, @d = DEFAULT, @n = NULL"), "exec");
check("EXEC @rc = proc still exec", classify("EXEC @rc = dbo.GetReport 1, 'a'"), "exec");
check("EXEC ... WITH RECOMPILE still exec", classify("EXEC dbo.GetReport 1 WITH RECOMPILE"), "exec");
check("EXEC bare-word parameter refused", classify("EXEC dbo.GetReport abc"), "rejected");
// Procedure name held in a variable (write mode).
check("write mode: EXEC @p (name in variable) blocked", danger("DECLARE @p sysname = N'xp_cmdshell'; EXEC @p N'whoami'"), true);
check("write mode: EXEC @rc = @p blocked", danger("DECLARE @p sysname = N'sp_configure'; EXEC @rc = @p"), true);
check("write mode: EXEC @rc = dbo.Proc allowed", danger("DECLARE @rc int; EXEC @rc = dbo.Proc 1"), false);
check("write mode: full-width [ｘｐ＿ｃｍｄｓｈｅｌｌ] blocked", danger("EXEC [ｘｐ＿ｃｍｄｓｈｅｌｌ] 'whoami'"), true);
for (const proc of ["sp_addlogin", "sp_password", "sp_adduser", "sp_start_job", "sp_add_jobstep", "sp_execute_external_script", "xp_servicecontrol", "sp_addextendedproc", "sp_send_dbmail", "xp_instance_regread", "sp_procoption", "sp_addlinkedsrvlogin", "sp_trace_create"]) {
  check(`write mode: ${proc} blocked`, danger(`EXEC ${proc} 'x'`), true);
}
// Legitimate reads that must keep working.
check("column named [Drop] still read", classify("SELECT [Drop], \"Commit\" FROM dbo.t"), "read");
check("OPTION (USE HINT) still read", classify("SELECT * FROM dbo.t OPTION (USE HINT('DISABLE_OPTIMIZED_NESTED_LOOP'))"), "read");
check("SET @var in DECLARE batch still read", classify("DECLARE @x int; SET @x = 5; SELECT @x"), "read");
check("SET NOCOUNT ON in DECLARE batch still read", classify("DECLARE @x int; SET NOCOUNT ON; SELECT 1"), "read");
check("UPDATE @t SET col = in batch still read", classify("DECLARE @t TABLE (a int); INSERT @t VALUES (1); UPDATE @t SET a = 2; SELECT * FROM @t"), "read");
check("UPDATE #t ... FROM #t JOIN dbo.x still read", classify("CREATE TABLE #t (a int); UPDATE #t SET a = x.a FROM #t JOIN dbo.X x ON x.a = #t.a; SELECT * FROM #t"), "read");
check("CREATE INDEX on #temp still read", classify("CREATE TABLE #t (a int); CREATE NONCLUSTERED INDEX ix ON #t (a); SELECT * FROM #t"), "read");
check("DROP TABLE #temp still read", classify("CREATE TABLE #t (a int); SELECT * FROM #t; DROP TABLE #t"), "read");
check("OFFSET/FETCH NEXT still read", classify("SELECT a FROM dbo.t ORDER BY a OFFSET 0 ROWS FETCH NEXT 10 ROWS ONLY"), "read");
check("column named Receive still read", classify("SELECT receive FROM dbo.t"), "read");
// Procedure bodies: SET options / transactions are scoped to the procedure.
check("proc body with SET NOCOUNT/XACT_ABORT is read-only", writes("dbo.p AS BEGIN SET NOCOUNT ON; SET XACT_ABORT ON; SELECT * FROM dbo.t END", { batch: false }), false);
check("proc body with DROP VIEW is not read-only", writes("dbo.p AS BEGIN SELECT 1; DROP VIEW dbo.v END", { batch: false }), true);

console.log("\n=== N. Access policy decisions (fail closed) ===");
const ref = (o) => ({ statements: [], objects: [], columns: [], functions: [], remote: false, ...o });
const stmt = (type, extra = {}) => ({ type, element: "StmtSimple", text: "", hasPlan: false, expanded: false, ...extra });
const denySsn = { allowLists: [], deny: [], denyColumns: [{ db: null, schema: null, table: null, column: "ssn", source: "*.Ssn" }], allowSystemObjects: true };
const pol = (r, p = api.NO_OBJECT_RESTRICTIONS) => api.checkReferencesAgainstPolicy(ref(r), p) !== null;
check("SET ON/OFF refused under a policy", pol({ statements: [stmt("SET ON/OFF")] }), true);
check("unknown planless statement refused", pol({ statements: [stmt("FOO")] }), true);
check("empty statement type refused", pol({ statements: [stmt("")] }), true);
check("DDL (TRUNCATE TABLE) refused", pol({ statements: [stmt("TRUNCATE TABLE")] }), true);
check("unexpanded EXECUTE PROC (encrypted) refused", pol({ statements: [stmt("EXECUTE PROC", { expanded: false })] }), true);
check("sp_executesql inside a procedure refused", pol({ statements: [stmt("EXECUTE PROC", { expanded: true, text: "EXEC sp_executesql @s" })] }), true);
check("linked server refused", pol({ remote: true }), true);
check("user function refused", pol({ functions: ["[McpIt].[dbo].[fn]"] }), true);
check("denied column via ##global temp refused", pol({ columns: [{ database: "tempdb", schema: "dbo", table: "##g", column: "Ssn" }] }, denySsn), true);
check("denied column in #local temp ignored", pol({ columns: [{ database: "tempdb", schema: "dbo", table: "#t", column: "Ssn" }] }, denySsn), false);
check("ASSIGN alone allowed", pol({ statements: [stmt("ASSIGN")] }), false);
const fence = (objs, stmts = []) => api.checkDatabaseFence(ref({ objects: objs, statements: stmts }), ["McpIt"]) !== null;
check("fence: other user database refused", fence([{ database: "McpOther", schema: "dbo", table: "Secret", isTemp: false }]), true);
check("fence: tempdb permanent / ##global refused", fence([{ database: "tempdb", schema: "dbo", table: "##g", isTemp: false }]), true);
check("fence: #local temp allowed", fence([{ database: "tempdb", schema: "dbo", table: "#t", isTemp: true }]), false);
check("fence: allowed database ok", fence([{ database: "McpIt", schema: "dbo", table: "t", isTemp: false }]), false);
check("fence: USE refused", fence([], [stmt("USE DATABASE", { element: "StmtUseDb" })]), true);
const planRefs = buildRequire("./plan.js").extractPlanReferences;
const objXml = (t, db = "tempdb") => `<ShowPlanXML><Object Database="[${db}]" Schema="[dbo]" Table="[${t}]" /></ShowPlanXML>`;
check("plan: ##global temp is not session-local", planRefs(objXml("##g")).objects[0].isTemp, false);
check("plan: permanent tempdb table is not session-local", planRefs(objXml("Perm")).objects[0].isTemp, false);
check("plan: #local temp is session-local", planRefs(objXml("#t__________0001")).objects[0].isTemp, true);

console.log("\n=== O. Write confirmation and session context ===");
const dv = (v) => JSON.stringify(api.digestValue(v));
check("digest: null vs 'null' differ", dv(null) !== dv("null"), true);
check("digest: 1 vs '1' differ", dv(1) !== dv("1"), true);
check("digest: true vs 'true' differ", dv(true) !== dv("true"), true);
check("digest: 0xFF vs 0xFE differ", dv(Buffer.from([0xff])) !== dv(Buffer.from([0xfe])), true);
const scp = api.sessionContextPrefix({ tenant_id: 42, name: "o'brien" });
check("session context: value verified after set (THROW)", /THROW 50001/.test(scp) && (scp.match(/THROW/g) ?? []).length === 2, true);
check("session context: quotes escaped", scp.includes("N'o''brien'"), true);

console.log("\n=== P. HTTP authentication configuration ===");
const roles = { reader: {}, dba: {} };
const v = (http, extra = {}) => cfg.validateSettings({ connections: { d: {} }, roles, http, ...extra }).join(" | ");
check("jwt without issuer refused", /needs issuer/.test(v({ auth: { type: "jwt", jwksUri: "https://x/keys", audience: "api://a" } })), true);
check("jwt without audience refused", /needs audience/.test(v({ auth: { type: "jwt", jwksUri: "https://x/keys", issuer: "https://i" } })), true);
check("jwt with issuer + audience accepted", v({ auth: { type: "jwt", jwksUri: "https://x/keys", issuer: "https://i", audience: "api://a" } }), "");
check("jwt alg 'none' refused", /'none' is not supported/.test(v({ auth: { type: "jwt", jwksUri: "https://x/keys", issuer: "i", audience: "a", algorithms: ["none"] } })), true);
check("bearer token without role refused when roles exist", /needs a role/.test(v({ auth: { type: "bearer", tokens: [{ name: "t", token: "x" }] } })), true);
check("roleMap to undefined role refused", /not defined/.test(v({ auth: { type: "jwt", jwksUri: "https://x/k", issuer: "i", audience: "a", roleMap: { G1: "ghost" } } })), true);
check("lookupRole ignores prototype keys", cfg.lookupRole({ roles }, "constructor") === undefined && cfg.lookupRole({ roles }, "__proto__") === undefined, true);
check("lookupRole finds a defined role", cfg.lookupRole({ roles }, "dba") !== undefined, true);
const httpMod = buildRequire("./http.js");
const rr = (claims, auth, s = { roles }) => httpMod.resolveRole(claims, { type: "jwt", ...auth }, s);
check("roleMap is an allow-list: unmapped 'dba' not granted", rr({ roles: ["dba"] }, { roleMap: { G1: "reader" } }), null);
check("roleMap maps a listed group", rr({ roles: ["G1"] }, { roleMap: { G1: "reader" } }), "reader");
check("no roleMap: prototype key not a role", rr({ roles: ["constructor"] }, {}), null);
check("several roles: config order wins, not claim order", rr({ roles: ["dba", "reader"] }, {}), "reader");

console.log("\n=== Q. Isolation level and lock timeout ===");
const connErrors = (c) => cfg.validateSettings({ connections: { d: c } }).join(" | ");
// The config file is unchecked JSON and lockTimeout is interpolated into SQL.
for (const bad of ["5; DROP TABLE Users", "5000", 1.5, -2, NaN, null, 2 ** 31]) {
  check(`lockTimeout ${JSON.stringify(bad)} (${typeof bad}) refused`, /lockTimeout must be/.test(connErrors({ lockTimeout: bad })), true);
}
for (const ok of [-1, 0, 5000]) check(`lockTimeout ${ok} accepted`, connErrors({ lockTimeout: ok }), "");
const envThrows = (e) => { try { cfg.loadSettings({}, { MSSQL_SERVER: "db", ...e }); return false; } catch { return true; } };
check("env lock timeout injection refuses to start", envThrows({ MSSQL_LOCK_TIMEOUT: "0; DROP TABLE Users" }), true);
check("env unknown isolation level refuses to start", envThrows({ MSSQL_ISOLATION_LEVEL: "READ UNCOMMITED" }), true);
check("isolation level injection refused", /isolationLevel/.test(connErrors({ isolationLevel: "SNAPSHOT; DROP TABLE Users" })), true);
check("isolation level: case and underscores accepted", connErrors({ isolationLevel: "read_uncommitted" }), "");
check("isolation level refused, not ignored, with the windows driver",
  await api.buildSqlConfig({ conn: { isolationLevel: "SNAPSHOT", auth: { type: "windows" } } }, null, {}).then(() => "accepted", (e) => /not supported/.test(e.message)), true);
console.error = () => {};
await runQuery(1, {});
const sent = fakeDb.lastQuery;
fakeDb.lastQuery = "";
const callerSet = await runQuery(1, { query: "SELECT 1 SET LOCK_TIMEOUT -1" }).then(() => "accepted", () => "rejected");
const callerIso = await runQuery(1, { query: "DECLARE @a int; SET TRANSACTION/**/ISOLATION LEVEL SERIALIZABLE; SELECT @a" }).then(() => "accepted", () => "rejected");
console.error = realConsoleError;
check("mssql_query runs with the lock timeout", sent, "SET LOCK_TIMEOUT 5000;\nSELECT * FROM Users");
check("read-only caller cannot change the lock timeout", callerSet, "rejected");
check("read-only caller cannot change the isolation level", callerIso, "rejected");
check("refused statements never reach the driver", fakeDb.lastQuery, "");
check("batch-first DDL is not prefixed", api.withLockTimeout("/* c */ CREATE VIEW v AS SELECT 1 AS a"), "/* c */ CREATE VIEW v AS SELECT 1 AS a");

console.log("\n=== R. Hooks ===");
const hooks = buildRequire("./hooks.js");
const verdict = (...a) => hooks.parseHookOutput(...a).decision;
check("hook: exit 0 and silence allows", verdict(0, "", ""), "allow");
check("hook: exit 2 denies", verdict(2, "", "no"), "deny");
check("hook: other exit code denies", verdict(1, '{"decision":"allow"}', ""), "deny");
check("hook: killed by a signal denies", verdict(null, "", ""), "deny");
check("hook: unknown decision denies", verdict(0, '{"decision":"approve"}', ""), "deny");
check("hook: JSON null denies", verdict(0, "null", ""), "deny");
check("hook: ask is passed on", verdict(0, '{"decision":"ask"}', ""), "ask");
check("hook: missing program denies", await hooks.runHook({ command: ["/no/such/program"] }, {}).then((d) => d.decision), "deny");
const hookErrors = (h) => cfg.validateSettings({ connections: { d: {} }, hooks: h }).join(" | ");
for (const [label, bad] of [
  ["command as a string", { pre: { command: "node check.js" } }],
  ["empty command", { pre: { command: [] } }],
  ["null hook", { pre: null }],
  ["misspelt event", { prehook: { command: ["x"] } }],
  ["askUser as a string", { askUser: "mssql_query" }],
  ["array", []],
]) check(`hook config refused: ${label}`, hookErrors(bad) !== "", true);
check("hook config accepted", hookErrors({ pre: { command: ["node", "a.js"], timeoutMs: 500 }, askUser: ["mssql_*"] }), "");

console.log("\n=== S. Index overlap and name hints ===");
const idx = (id, keys, o = {}) => ({ table: "dbo.T", name: `ix${id}`, id, removable: true, covers: true, keys, includes: [], filter: null, ...o });
const redundant = (...l) => api.findRedundantIndexes(l).map((r) => `${r.index}<${r.coveredBy}`).join(",");
check("identical indexes: only the newer is reported", redundant(idx(2, ["a"]), idx(3, ["a"])), "ix3<ix2");
check("key prefix is redundant", redundant(idx(2, ["a"]), idx(3, ["a", "b"])), "ix2<ix3");
check("different leading column is not", redundant(idx(2, ["b"]), idx(3, ["a", "b"])), "");
check("different sort direction is not", redundant(idx(2, ["a DESC"]), idx(3, ["a", "b"])), "");
check("include missing from the wider index is not", redundant(idx(2, ["a"], { includes: ["z"] }), idx(3, ["a", "b"])), "");
check("different filter is not", redundant(idx(2, ["a"], { filter: "([x]=1)" }), idx(3, ["a", "b"])), "");
check("a unique index is never proposed", redundant(idx(2, ["a"], { removable: false }), idx(3, ["a", "b"])), "");
check("other tables are not compared", redundant(idx(2, ["a"]), idx(3, ["a", "b"], { table: "dbo.U" })), "");
check("tables found; literals and comments ignored", api.tablesInQuery("SELECT 'FROM x' FROM [dbo].[A b] a JOIN \"C\" ON 1=1 -- FROM y").join("|"), "[dbo].[A b]|[C]");
const near = (w, ...n) => api.closestNames(w, n.map((name) => ({ name }))).map((c) => c.name).join(",");
check("typo found, unrelated name not", near("Custmers", "Customers", "Invoices"), "Customers");
check("exact name ranks first", near("Orders", "OrdersArchive", "Orders"), "Orders,OrdersArchive");

console.log("\n=== U. Masking ===");
const mk = buildRequire("./masking.js");
const kind = (n, s = {}) => mk.classifyColumn(n, s);
for (const n of ["Password", "user_pwd", "PasswordHash", "ClientSecret", "APIKey", "RefreshToken", "ConnectionString", "CVV2", "\u0E23\u0E2B\u0E31\u0E2A\u0E1C\u0E48\u0E32\u0E19"]) check(`secret column: ${n}`, kind(n), "secret");
for (const n of ["Email", "email_address", "HomePhone", "MobileNo", "SSN", "CitizenID", "NationalIdNumber", "PassportNo", "DateOfBirth", "LastName", "fullname", "CreditCardNumber", "IBAN", "AddressLine1", "\u0E17\u0E35\u0E48\u0E2D\u0E22\u0E39\u0E48"]) check(`PII column: ${n}`, kind(n), "pii");
for (const n of ["ClassName", "Secretary", "PasswordChangedDate", "ProductName", "client_net_address", "IPAddress", "Microphone", "EmailSent", "AddressId", "TokenCount", "Opinion", "Hotel", "Shipping", "database_name", "Status"]) check(`ordinary column: ${n}`, kind(n), null);
check("piiColumns wildcard", kind("NetSalary", { piiColumns: ["*salary"] }), "pii");
check("ignoreColumns wins over the built-in names", kind("SupportEmail", { ignoreColumns: ["SupportEmail"] }), "ignored");
check("explicit secretColumns wins over ignoreColumns", kind("Code", { secretColumns: ["Code"], ignoreColumns: ["*"] }), "secret");
const hides = (showTo, role, user) => [...mk.hiddenKinds({ showTo }, { role, user })].join(",");
check("showTo: nobody by default", hides(undefined, "hr", "ann"), "pii,secret");
check("showTo: role sees PII only", hides({ pii: ["role:hr"] }, "hr", null), "secret");
check("showTo: another role does not", hides({ pii: ["role:hr"] }, "HR2", null), "pii,secret");
check("showTo: user by exact name", hides({ secrets: ["user:ann@corp.com"] }, null, "ann@corp.com"), "pii");
check("showTo: a user named like a role gains nothing", hides({ pii: ["role:hr"], secrets: ["role:hr"] }, null, "hr"), "pii,secret");
const scrubbed = (t, n) => mk.scrub(t, mk.BOTH_KINDS, n);
for (const [label, t] of [
  ["e-mail", "ann.b+x@mail.corp.com"], ["card", "4111 1111 1111 1111"], ["card, bare", "4111111111111111"], ["Thai ID", "1-1017-00230-70-8"],
  ["JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc_def-1"], ["AWS key", "AKIAIOSFODNN7EXAMPLE"], ["GitHub token", `ghp_${"a1B2".repeat(9)}`],
  ["private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"], ["connection string", "Server=x;Pwd=abc;Encrypt=true"], ["password literal", "WITH PASSWORD = N'it''s me'"],
]) {
  const out = scrubbed(`before ${t} after`);
  check(`value hidden: ${label}`, out.includes("[hidden: ") && out.startsWith("before ") && !/@mail|1111|00230|eyJ|AKIA|ghp_|MII|abc|it''s/.test(out), true);
}
for (const t of ["order 4111111111111112", "2026-12-30 10:11:12.1234567", "WHERE a.Password = b.Password", "@pwd = @p", "pkg@1.2.3", "1234567890123"]) check(`value kept: ${t}`, scrubbed(t), t);
check("scrub stays fast on hostile text", (() => { const t0 = Date.now(); scrubbed("a".repeat(400000)); scrubbed("a@".repeat(200000)); scrubbed("a.".repeat(200000) + "@"); scrubbed("password = ".repeat(40000)); return Date.now() - t0 < 2000; })(), true);
const js = mk.scrubResult(JSON.stringify({ a: "pwd='x\"y", b: ["ann@corp.com"], n: 4111111111111111 }), mk.BOTH_KINDS);
check("scrubbed JSON stays valid", [JSON.parse(js).b[0], JSON.parse(js).n, js.includes('x\\"y')].join(), "[hidden: pii],4111111111111111,false");
check("log keeps the statement, not its values", mk.hideLiterals("SELECT [it's] FROM U -- don't\nWHERE Name = N'hunter2' AND x = 'O''Brien'").replace(/\s+/g, " "), "SELECT [it's] FROM U WHERE Name = N'[hidden]' AND x = '[hidden]'");
check("log: an unclosed literal is hidden", mk.hideLiterals("SELECT 'hunter2").includes("hunter2"), false);
const sqlError = (number, message) => mk.errorForLog(Object.assign(new Error(message), { name: "RequestError", number }));
check("log: conversion error loses the value", /Conversion failed.*\[SQL error 245\]/.test(sqlError(245, "Conversion failed when converting the nvarchar value 'hunter2' to data type int.")) && !sqlError(245, "x value 'hunter2'").includes("hunter2"), true);
check("log: duplicate key loses the value", sqlError(2627, "Violation of PRIMARY KEY. The duplicate key value is (hunter2, 1).").includes("hunter2"), false);
check("log: RAISERROR text is dropped", sqlError(50000, "hunter2 is wrong").includes("hunter2"), false);
const nameError = Object.assign(new Error("Invalid object name 'dbo.X'."), { name: "RequestError", number: 208 });
check("log: a name in a run-time error may be data", mk.errorForLog(nameError).includes("dbo.X"), false);
mk.markCompileError(nameError);
check("log: a wrong object name found while compiling is kept", mk.errorForLog(nameError).includes("dbo.X"), true);
const maskRowOf = (sensitive, origin, row, set) => JSON.stringify(mk.maskRow({ hide: mk.BOTH_KINDS, settings: {}, sensitive, origin: new Map(origin) }, row, set));
check("row: unknown origin is hidden once the statement is sensitive", maskRowOf("secret", [["Id", "clean"]], { Id: 1, x: "v", z: null }), '{"Id":1,"x":"[hidden: secret]","z":null}');
check("row: origin does not carry over to a second result set", maskRowOf("secret", [["Id", "clean"]], { Id: 1 }, 1), '{"Id":"[hidden: secret]"}');
check("row: duplicate names arrive as an array and are scrubbed", maskRowOf(null, [], { n: ["ok", "a@b.co"] }), '{"n":["ok","[hidden: pii]"]}');
const maskErrors = (m, extra = {}) => cfg.validateSettings({ connections: { d: {} }, roles: { hr: {} }, masking: m, ...extra }).join(" | ");
for (const [label, bad] of [
  ["a string", "yes"], ["null", null], ["unknown key", { showto: {} }], ["unknown kind", { showTo: { secret: ["role:hr"] } }], ["undefined role", { showTo: { pii: ["role:hrr"] } }],
  ["no prefix", { showTo: { pii: ["hr"] } }], ["plain string", { showTo: { pii: "role:hr" } }], ["column with a table", { piiColumns: ["dbo.U.Name"] }], ["enabled as text", { enabled: "false" }],
]) check(`masking config refused: ${label}`, maskErrors(bad) !== "", true);
check("masking config accepted", maskErrors({ piiColumns: ["*salary"], showTo: { pii: ["role:hr"], secrets: ["user:ann@corp.com"] } }), "");
const maskEnv = (e) => cfg.loadSettings({}, { MSSQL_SERVER: "db", ...e }).settings.masking;
check("masking is off by default", maskEnv({}), undefined);
check("MSSQL_MASKING=true with a viewer", JSON.stringify(maskEnv({ MSSQL_MASKING: "true", MSSQL_MASK_SHOW_PII: "user:ann" })), '{"enabled":true,"showTo":{"pii":["user:ann"]}}');
check("MSSQL_MASK_SHOW_PII without masking refuses to start", envThrows({ MSSQL_MASK_SHOW_PII: "user:ann" }), true);
check("MSSQL_MASKING typo refuses to start", envThrows({ MSSQL_MASKING: "ture" }), true);

console.log("\n=== T. MCP registry metadata ===");
const readJson = (f) => JSON.parse(readFileSync(new URL(`../${f}`, import.meta.url), "utf8"));
const pkgJson = readJson("package.json"), serverJson = readJson("server.json");
check("server.json name matches mcpName", serverJson.name, pkgJson.mcpName);
check("server.json versions match package.json", [serverJson.version, serverJson.packages[0].version].every((x) => x === pkgJson.version), true);
check("server.json description fits the registry limit (100)", serverJson.description.length <= 100, true);

console.log(`\n========== RESULT: ${pass} passed, ${fail} failed ==========`);
if (failures.length) {
  console.log("Failures:");
  for (const f of failures) console.log(` - ${f.label}: expected ${f.expected}, got ${f.actual}`);
  process.exit(1);
}
