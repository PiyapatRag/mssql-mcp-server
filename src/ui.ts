// Built-in web UI (served at /ui on the HTTP transport, behind the same auth).
// Self-contained: no external scripts, fonts or styles, so it works offline and
// under a strict Content-Security-Policy. All data comes from /ui/api/*, and
// the console runs tools through the same guarded dispatcher MCP clients use.
export const UI_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mssql-mcp-server</title>
<style>
  :root { --bg:#f6f7f9; --card:#fff; --ink:#1d2330; --muted:#5b6475; --line:#dfe3ea; --accent:#2457c5; --bad:#b42318; --ok:#067647; --warn:#b54708; }
  @media (prefers-color-scheme: dark) { :root { --bg:#14171c; --card:#1c2027; --ink:#e7eaf0; --muted:#9aa3b2; --line:#2c323c; --accent:#7aa2ff; --bad:#ff7a6e; --ok:#5fd39a; --warn:#f5b45f; } }
  * { box-sizing: border-box; }
  body { margin:0; font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; background:var(--bg); color:var(--ink); }
  header { display:flex; align-items:center; gap:16px; padding:12px 20px; border-bottom:1px solid var(--line); background:var(--card); position:sticky; top:0; }
  header h1 { font-size:16px; margin:0; }
  header .who { margin-left:auto; color:var(--muted); font-size:13px; }
  nav button { background:none; border:0; padding:6px 10px; color:var(--muted); cursor:pointer; border-radius:6px; font:inherit; }
  nav button[aria-selected="true"] { color:var(--ink); background:var(--bg); font-weight:600; }
  main { padding:20px; max-width:1200px; margin:0 auto; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px; margin-bottom:16px; }
  .card h2 { font-size:14px; margin:0 0 10px; }
  table { border-collapse:collapse; width:100%; font-size:13px; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { color:var(--muted); font-weight:600; }
  td.num { text-align:right; font-variant-numeric:tabular-nums; }
  code, pre, textarea { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12.5px; }
  pre { white-space:pre-wrap; word-break:break-word; margin:0; max-height:480px; overflow:auto; }
  textarea { width:100%; min-height:120px; padding:8px; border:1px solid var(--line); border-radius:6px; background:var(--bg); color:var(--ink); }
  input, select { font:inherit; padding:6px 8px; border:1px solid var(--line); border-radius:6px; background:var(--bg); color:var(--ink); }
  button.primary { background:var(--accent); color:#fff; border:0; border-radius:6px; padding:7px 14px; cursor:pointer; font:inherit; }
  .row { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-bottom:10px; }
  .pill { display:inline-block; padding:1px 8px; border-radius:99px; font-size:12px; border:1px solid var(--line); }
  .ok { color:var(--ok); } .bad { color:var(--bad); } .warn { color:var(--warn); } .muted { color:var(--muted); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }
  .stat { background:var(--bg); border-radius:8px; padding:10px 12px; }
  .stat b { display:block; font-size:20px; }
  #login { max-width:420px; margin:80px auto; }
  [hidden] { display:none !important; }
</style>
</head>
<body>
<div id="login" class="card" hidden>
  <h2>Sign in</h2>
  <p class="muted">Paste the bearer token (or JWT) configured for this server. It is kept only in this tab's session storage.</p>
  <div class="row"><input id="token" type="password" style="flex:1" placeholder="Bearer token" autocomplete="off"><button class="primary" id="signin">Continue</button></div>
  <p id="loginErr" class="bad"></p>
</div>
<div id="app" hidden>
<header>
  <h1>mssql-mcp-server <span id="ver" class="muted"></span></h1>
  <nav role="tablist">
    <button data-tab="status" aria-selected="true">Status</button>
    <button data-tab="console">Console</button>
    <button data-tab="tools">Tools</button>
    <button data-tab="audit">Audit</button>
  </nav>
  <span class="who" id="who"></span>
</header>
<main>
  <section data-panel="status">
    <div class="card"><div class="grid" id="stats"></div></div>
    <div class="card"><h2>Connections</h2><div id="conns"></div></div>
    <div class="card"><h2>Connection pools</h2><div id="pools"></div></div>
    <div class="card"><h2>Tool calls</h2><div id="calls"></div></div>
  </section>
  <section data-panel="console" hidden>
    <div class="card">
      <h2>Run a tool</h2>
      <div class="row">
        <label>Tool <select id="ctool"></select></label>
        <label>Connection <select id="cconn"></select></label>
        <label>Database <input id="cdb" placeholder="(default)"></label>
      </div>
      <textarea id="cargs" spellcheck="false"></textarea>
      <div class="row" style="margin-top:10px"><button class="primary" id="crun">Run</button><span id="cstate" class="muted"></span></div>
      <p class="muted">Arguments are JSON. Calls go through the same guard, access policy, role and audit trail as MCP clients.</p>
    </div>
    <div class="card"><h2>Result</h2><pre id="cout" class="muted">—</pre></div>
  </section>
  <section data-panel="tools" hidden><div class="card"><div id="tools"></div></div></section>
  <section data-panel="audit" hidden><div class="card"><div class="row"><button class="primary" id="arefresh">Refresh</button><span class="muted">Most recent 200 entries (yours only unless you are an admin).</span></div><div id="audit"></div></div></section>
</main>
</div>
<script>
(function () {
  "use strict";
  var token = sessionStorage.getItem("mssqlMcpToken") || "";
  var $ = function (id) { return document.getElementById(id); };
  function esc(v) { return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) { return ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]; }); }
  function table(rows, cols) {
    if (!rows || !rows.length) return '<p class="muted">None.</p>';
    cols = cols || Object.keys(rows[0]);
    return "<table><thead><tr>" + cols.map(function (c) { return "<th>" + esc(c) + "</th>"; }).join("") + "</tr></thead><tbody>" +
      rows.map(function (r) { return "<tr>" + cols.map(function (c) { var v = r[c]; var n = typeof v === "number"; return "<td" + (n ? ' class="num"' : "") + ">" + esc(typeof v === "object" && v !== null ? JSON.stringify(v) : v) + "</td>"; }).join("") + "</tr>"; }).join("") + "</tbody></table>";
  }
  async function api(path, opts) {
    opts = opts || {};
    opts.headers = Object.assign({ "Content-Type": "application/json" }, token ? { Authorization: "Bearer " + token } : {});
    var res = await fetch("/ui/api/" + path, opts);
    if (res.status === 401) { showLogin("Authentication required."); throw new Error("unauthorized"); }
    var body = await res.json();
    if (!res.ok) throw new Error(body.error || res.statusText);
    return body;
  }
  function showLogin(msg) { $("app").hidden = true; $("login").hidden = false; $("loginErr").textContent = msg || ""; }
  $("signin").onclick = function () { token = $("token").value.trim(); sessionStorage.setItem("mssqlMcpToken", token); boot(); };
  $("token").addEventListener("keydown", function (e) { if (e.key === "Enter") $("signin").click(); });
  document.querySelectorAll("nav button").forEach(function (b) {
    b.onclick = function () {
      document.querySelectorAll("nav button").forEach(function (x) { x.setAttribute("aria-selected", String(x === b)); });
      document.querySelectorAll("[data-panel]").forEach(function (p) { p.hidden = p.getAttribute("data-panel") !== b.getAttribute("data-tab"); });
      if (b.getAttribute("data-tab") === "audit") loadAudit();
    };
  });
  var EXAMPLES = {
    mssql_query: { query: "SELECT TOP (10) name, create_date FROM sys.tables ORDER BY create_date DESC", response_format: "markdown" },
    mssql_explain: { query: "SELECT COUNT(*) FROM sys.objects" },
    mssql_list_tables: {},
    mssql_test_connection: {}
  };
  async function loadStatus() {
    var s = await api("status");
    var m = await api("metrics");
    $("ver").textContent = "v" + s.version;
    $("who").textContent = (s.user || "anonymous") + (s.role ? " · role " + s.role : "");
    var calls = m.toolCalls || [];
    var ok = calls.filter(function (c) { return c.outcome === "ok"; }).reduce(function (a, c) { return a + c.count; }, 0);
    var err = calls.filter(function (c) { return c.outcome === "error"; }).reduce(function (a, c) { return a + c.count; }, 0);
    $("stats").innerHTML = [["Uptime", Math.round(m.uptimeSeconds / 60) + " min"], ["Live sessions", s.liveSessions], ["Open pools", s.pools.length], ["Running jobs", s.jobs], ["Tool calls OK", ok], ["Tool calls failed", err]]
      .map(function (x) { return '<div class="stat"><span class="muted">' + esc(x[0]) + "</span><b>" + esc(x[1]) + "</b></div>"; }).join("");
    $("conns").innerHTML = table(s.connections.map(function (c) { return { name: c.name, mode: c.mode, server: c.server + (c.instance ? "\\\\" + c.instance : ""), database: c.defaultDatabase || "(login default)", allowed: c.allowedDatabases ? c.allowedDatabases.join(", ") : "any", auth: c.auth, policy: c.accessPolicy ? "yes" : "no", confirmWrites: c.writeConfirmation || "-" }; }));
    $("pools").innerHTML = table(s.pools);
    $("calls").innerHTML = table(calls.sort(function (a, b) { return b.count - a.count; }));
    $("tools").innerHTML = "";
    var conns = s.connections.map(function (c) { return c.name; });
    $("cconn").innerHTML = conns.map(function (c) { return "<option>" + esc(c) + "</option>"; }).join("");
    var t = await api("tools");
    $("tools").innerHTML = table(t.tools);
    $("ctool").innerHTML = t.tools.map(function (x) { return "<option>" + esc(x.name) + "</option>"; }).join("");
    $("ctool").onchange = function () { $("cargs").value = JSON.stringify(EXAMPLES[$("ctool").value] || {}, null, 2); };
    $("ctool").onchange();
  }
  async function loadAudit() {
    var a = await api("audit");
    var rows = a.entries.slice().reverse().map(function (e) { return { time: e.ts, event: e.event, tool: e.tool || "", outcome: e.outcome || e.category || "", user: e.user || "", connection: e.connection || "", detail: e.error || e.reason || e.query || "" }; });
    $("audit").innerHTML = table(rows);
  }
  $("arefresh").onclick = loadAudit;
  $("crun").onclick = async function () {
    var args;
    try { args = JSON.parse($("cargs").value || "{}"); } catch (e) { $("cout").textContent = "Arguments are not valid JSON: " + e.message; return; }
    if ($("cconn").value) args.connection = $("cconn").value;
    if ($("cdb").value.trim()) args.database = $("cdb").value.trim();
    $("cstate").textContent = "Running…"; $("cout").className = "muted";
    try {
      var r = await api("tool", { method: "POST", body: JSON.stringify({ name: $("ctool").value, arguments: args }) });
      $("cout").textContent = r.text; $("cout").className = r.isError ? "bad" : "";
    } catch (e) { $("cout").textContent = e.message; $("cout").className = "bad"; }
    $("cstate").textContent = "";
  };
  async function boot() {
    try { await loadStatus(); $("login").hidden = true; $("app").hidden = false; }
    catch (e) { if (e.message !== "unauthorized") showLogin(e.message); }
  }
  boot();
  setInterval(function () { if (!$("app").hidden && !document.querySelector('[data-panel="status"]').hidden) loadStatus().catch(function () {}); }, 15000);
})();
</script>
</body>
</html>
`;
