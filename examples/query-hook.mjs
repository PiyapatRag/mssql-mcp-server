// Example pre-query hook. Point hooks.pre.command at it:
//   "hooks": { "pre": { "command": ["node", "/secure/query-hook.mjs"] } }
//
// Input:  one JSON object on stdin (tool, connection, database, query, arguments, user, role).
// Output: nothing = allow; {"decision":"allow|deny|ask","reason":"..."} = that decision.
//
// Matching text is a convenience, not a security boundary: a name can be
// written in many ways. For data that must stay hidden use an access policy.
import fs from "node:fs";

const { query } = JSON.parse(fs.readFileSync(0, "utf8"));
const decide = (decision, reason) => {
  console.log(JSON.stringify({ decision, reason }));
  process.exit(0);
};

if (query && /\bSELECT\s+(TOP\s*\(?\s*\d+\s*\)?\s+)?\*/i.test(query)) decide("deny", "list the columns you need instead of SELECT *");
if (query && /\b(payroll|salary)\b/i.test(query)) decide("ask", "the query mentions payroll data");
if (query && /\b(INSERT|UPDATE|DELETE|MERGE|TRUNCATE|DROP|ALTER)\b/i.test(query)) decide("ask", "the statement may change data");
