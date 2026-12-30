// ---------------------------------------------------------------------------
// Showplan XML parsing (no XML dependency; pure functions, unit-testable).
//
// Two consumers:
//   1. The execution-plan tool (estimated / actual) — describePlan() turns the
//      XML into a readable summary: statements, costliest operators, row
//      estimate vs actual, missing-index suggestions, warnings.
//   2. The object/column access policy — extractPlanReferences() lists every
//      table and column the optimizer bound the statement to. This is the
//      ENGINE's own name resolution (views expanded to base tables, synonyms
//      resolved, SELECT * expanded to columns, predicates included), which is
//      far more reliable than any regex over the SQL text.
// ---------------------------------------------------------------------------

export interface PlanObjectRef {
  database: string | null;
  schema: string | null;
  table: string;
  isTemp: boolean;
}

export interface PlanColumnRef {
  database: string | null;
  schema: string | null;
  table: string;
  column: string;
}

export interface PlanReferences {
  objects: PlanObjectRef[];
  columns: PlanColumnRef[];
  /** Scalar UDFs and table-valued functions whose bodies are NOT expanded in the plan. */
  functions: string[];
  /**
   * Indexed views the plan reads directly. The optimizer may substitute one for
   * its base tables, which then do not appear in `columns` at all.
   */
  indexedViews: PlanObjectRef[];
  /** Set when the base columns behind an indexed view could not be listed. */
  unverified?: boolean;
  /** Remote (linked-server) access in the plan. */
  remote: boolean;
  /** Number of statements the plan covers. */
  statementCount: number;
  /** Every statement element, with whether it carries its own compiled query plan. */
  statements: PlanStatementRef[];
}

export interface PlanStatementRef {
  /** Element name: StmtSimple, StmtCond, StmtCursor, ... */
  element: string;
  /** Showplan StatementType, e.g. SELECT, ASSIGN, TRUNCATE TABLE. */
  type: string;
  text: string;
  hasPlan: boolean;
  /** For EXECUTE PROC: the plan includes the procedure's body (absent for encrypted, CLR and extended procedures). */
  expanded: boolean;
}

export interface PlanOperator {
  nodeId: number;
  physicalOp: string;
  logicalOp: string;
  estimateRows: number | null;
  actualRows: number | null;
  subtreeCost: number | null;
  object: string | null;
}

export interface PlanStatement {
  text: string;
  type: string;
  estimatedRows: number | null;
  subtreeCost: number | null;
  degreeOfParallelism: number | null;
  memoryGrantKb: number | null;
}

export interface MissingIndexSuggestion {
  impact: number | null;
  table: string;
  equality: string[];
  inequality: string[];
  include: string[];
  createStatement: string;
}

export interface PlanSummary {
  statements: PlanStatement[];
  operators: PlanOperator[];
  missingIndexes: MissingIndexSuggestion[];
  warnings: string[];
  hasActuals: boolean;
}

function decodeXml(s: string): string {
  return s
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, h: string) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_m, d: string) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&amp;/g, "&");
}

function attr(tag: string, name: string): string | null {
  const m = new RegExp(`\\s${name}="([^"]*)"`).exec(tag);
  return m ? decodeXml(m[1]) : null;
}

function num(v: string | null): number | null {
  if (v === null) return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/** Strip [brackets] (and un-double ]]) from a showplan identifier. */
export function unbracket(v: string | null): string | null {
  if (v === null) return null;
  const t = v.trim();
  if (t.startsWith("[") && t.endsWith("]")) return t.slice(1, -1).replace(/\]\]/g, "]");
  return t;
}

export function extractPlanReferences(xml: string): PlanReferences {
  const objects: PlanObjectRef[] = [];
  const columns: PlanColumnRef[] = [];
  const functions = new Set<string>();
  const indexedViews = new Map<string, PlanObjectRef>();
  const seenObj = new Set<string>();
  const seenCol = new Set<string>();

  for (const m of xml.matchAll(/<Object\s[^>]*?\/?>/g)) {
    const tag = m[0];
    const table = unbracket(attr(tag, "Table"));
    if (!table) continue;
    const database = unbracket(attr(tag, "Database"));
    const schema = unbracket(attr(tag, "Schema"));
    // Only SESSION-LOCAL objects are exempt from the access policy: #local temp
    // tables and @table variables. A ##global temp table (visible to every
    // session) or a permanent table created in tempdb is shared data and is
    // checked like any other object.
    const isTemp = (table.startsWith("#") && !table.startsWith("##")) || table.startsWith("@");
    const key = `${database}|${schema}|${table}`.toLowerCase();
    if (/^View/.test(attr(tag, "IndexKind") ?? "")) indexedViews.set(key, { database, schema, table, isTemp });
    if (!seenObj.has(key)) {
      seenObj.add(key);
      objects.push({ database, schema, table, isTemp });
    }
  }

  for (const m of xml.matchAll(/<ColumnReference\s[^>]*?\/?>/g)) {
    const tag = m[0];
    const table = unbracket(attr(tag, "Table"));
    const column = unbracket(attr(tag, "Column"));
    if (!table || !column) continue; // computed expressions (Expr1001) carry no table
    const database = unbracket(attr(tag, "Database"));
    const schema = unbracket(attr(tag, "Schema"));
    const key = `${database}|${schema}|${table}|${column}`.toLowerCase();
    if (!seenCol.has(key)) {
      seenCol.add(key);
      columns.push({ database, schema, table, column });
    }
  }

  for (const m of xml.matchAll(/<UserDefinedFunction\s[^>]*FunctionName="([^"]*)"/g)) {
    functions.add(decodeXml(m[1]));
  }
  // Table-valued functions: the plan shows the function as an operator but not
  // the tables inside a multi-statement TVF's body.
  for (const m of xml.matchAll(/<TableValuedFunction[\s>][\s\S]*?<Object\s[^>]*?\/?>/g)) {
    const obj = /<Object\s[^>]*?\/?>/.exec(m[0]);
    if (obj) {
      const name = [attr(obj[0], "Database"), attr(obj[0], "Schema"), attr(obj[0], "Table")].filter(Boolean).join(".");
      if (name) functions.add(name);
    }
  }

  const remote = /<(?:RemoteQuery|RemoteScan|RemoteRange|RemoteFetch|RemoteModify)\b/.test(xml) || /PhysicalOp="Remote/.test(xml);
  const statementCount = (xml.match(/<Stmt(?:Simple|Cond|Cursor|Receive|UseDb)\b/g) ?? []).length;

  // A statement's own plan sits between its opening tag and the next
  // statement element (nested statements of a procedure or IF branch belong
  // to those statements, not to the container).
  const statements: PlanStatementRef[] = [];
  const stmtRe = /<(Stmt[A-Za-z]+)\b([^>]*?)(\/?)>/g;
  for (const m of xml.matchAll(stmtRe)) {
    const tag = m[0];
    let hasPlan = false;
    let expanded = false;
    if (m[3] !== "/") {
      const start = (m.index ?? 0) + tag.length;
      const rest = xml.slice(start);
      const next = rest.search(/<\/?Stmt[A-Za-z]+\b/);
      const own = next >= 0 ? rest.slice(0, next) : rest;
      hasPlan = /<QueryPlan\b/.test(own);
      // An encrypted procedure still gets an (empty) <StoredProc>; require that a
      // nested statement element follows it.
      expanded = /<StoredProc\b/.test(own) && next >= 0 && rest[next + 1] !== "/";
    }
    statements.push({ element: m[1], type: attr(tag, "StatementType") ?? "", text: attr(tag, "StatementText") ?? "", hasPlan, expanded });
  }
  return { objects, columns, functions: [...functions], indexedViews: [...indexedViews.values()], remote, statementCount, statements };
}

export function describePlan(xml: string, maxOperators = 15): PlanSummary {
  const statements: PlanStatement[] = [];
  for (const m of xml.matchAll(/<StmtSimple\s[^>]*>/g)) {
    const tag = m[0];
    const after = xml.slice(m.index ?? 0, (m.index ?? 0) + 4000);
    const qp = /<QueryPlan\s[^>]*>/.exec(after)?.[0] ?? "";
    const grant = /<MemoryGrantInfo\s[^>]*>/.exec(after)?.[0] ?? "";
    statements.push({
      text: (attr(tag, "StatementText") ?? "").replace(/\s+/g, " ").trim(),
      type: attr(tag, "StatementType") ?? "",
      estimatedRows: num(attr(tag, "StatementEstRows")),
      subtreeCost: num(attr(tag, "StatementSubTreeCost")),
      degreeOfParallelism: num(attr(qp, "DegreeOfParallelism")),
      memoryGrantKb: num(attr(grant, "GrantedMemory") ?? attr(grant, "SerialDesiredMemory")),
    });
  }

  // Operators: walk RelOp start tags; each segment up to the next RelOp holds
  // that operator's own Object and runtime counters.
  const relOps = [...xml.matchAll(/<RelOp\s[^>]*>/g)];
  const operators: PlanOperator[] = relOps.map((m, i) => {
    const tag = m[0];
    const start = m.index ?? 0;
    const end = i + 1 < relOps.length ? relOps[i + 1].index ?? xml.length : xml.length;
    const segment = xml.slice(start, end);
    let actual: number | null = null;
    for (const c of segment.matchAll(/<RunTimeCountersPerThread\s[^>]*ActualRows="(\d+)"/g)) {
      actual = (actual ?? 0) + Number(c[1]);
    }
    const obj = /<Object\s[^>]*?\/?>/.exec(segment)?.[0];
    const object = obj
      ? [unbracket(attr(obj, "Schema")), unbracket(attr(obj, "Table")), unbracket(attr(obj, "Index"))]
          .filter((x): x is string => !!x)
          .join(".")
      : null;
    return {
      nodeId: num(attr(tag, "NodeId")) ?? i,
      physicalOp: attr(tag, "PhysicalOp") ?? "",
      logicalOp: attr(tag, "LogicalOp") ?? "",
      estimateRows: num(attr(tag, "EstimateRows")),
      actualRows: actual,
      subtreeCost: num(attr(tag, "EstimatedTotalSubtreeCost")),
      object,
    };
  });
  // Rank by the operator's OWN cost (subtree cost minus its children's) is not
  // derivable without a tree walk; subtree cost ordering with node order as a
  // tiebreaker is the conventional "where does the cost accumulate" view.
  const ranked = [...operators].sort((a, b) => (b.subtreeCost ?? 0) - (a.subtreeCost ?? 0) || a.nodeId - b.nodeId);

  const missingIndexes: MissingIndexSuggestion[] = [];
  for (const g of xml.matchAll(/<MissingIndexGroup\s[^>]*Impact="([^"]*)"[^>]*>([\s\S]*?)<\/MissingIndexGroup>/g)) {
    const impact = num(g[1]);
    for (const mi of g[2].matchAll(/<MissingIndex\s([^>]*)>([\s\S]*?)<\/MissingIndex>/g)) {
      const head = `<x ${mi[1]}>`;
      const table = [attr(head, "Database"), attr(head, "Schema"), attr(head, "Table")].filter(Boolean).join(".");
      const cols = (usage: string) => {
        const grp = new RegExp(`<ColumnGroup\\s+Usage="${usage}"[^>]*>([\\s\\S]*?)<\\/ColumnGroup>`).exec(mi[2]);
        return grp ? [...grp[1].matchAll(/<Column\s[^>]*Name="([^"]*)"/g)].map((c) => decodeXml(c[1])) : [];
      };
      const equality = cols("EQUALITY");
      const inequality = cols("INEQUALITY");
      const include = cols("INCLUDE");
      const keyCols = [...equality, ...inequality];
      const createStatement =
        `CREATE NONCLUSTERED INDEX [IX_suggested] ON ${table} (${keyCols.join(", ")})` +
        (include.length > 0 ? ` INCLUDE (${include.join(", ")})` : "") +
        ";";
      missingIndexes.push({ impact, table, equality, inequality, include, createStatement });
    }
  }

  const warnings = new Set<string>();
  for (const w of xml.matchAll(/<Warnings\b[^>]*?(?:\/>|>([\s\S]*?)<\/Warnings>)/g)) {
    const whole = w[0];
    for (const a of whole.matchAll(/\s(NoJoinPredicate|SpatialGuess|UnmatchedIndexes|FullUpdateForOnlineIndexBuild)="(?:true|1)"/g)) {
      warnings.add(a[1]);
    }
    for (const t of (w[1] ?? "").matchAll(/<([A-Za-z]+)\b/g)) {
      if (!["Wait", "Parameterization", "Object", "ColumnReference"].includes(t[1])) warnings.add(t[1]);
    }
  }

  return {
    statements,
    operators: ranked.slice(0, maxOperators),
    missingIndexes,
    warnings: [...warnings],
    hasActuals: /<RunTimeCountersPerThread\b/.test(xml),
  };
}
