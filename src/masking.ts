// Masking of personal data and secrets (pure functions, unit-testable).
//
// Two independent layers:
//   1. Column origin. index.ts asks SQL Server which table column every output
//      column really comes from, so `SELECT Password AS x` is still a password.
//      A value whose origin is unknown is hidden whenever the statement touches
//      a hidden column (UNION, expressions, variables, dynamic SQL, ...).
//   2. Value shape. Text that is an e-mail address, a payment card, a Thai
//      national ID, a token or a private key is replaced wherever it appears.
//
// Who may see the real values is decided by `showTo` in the server
// configuration only: no tool argument, hook or approval changes it.

export type MaskKind = "pii" | "secret";

export interface MaskingSettings {
  /** Default true once a masking block exists. */
  enabled?: boolean;
  /** Extra column names to hide; `*` is a wildcard. */
  piiColumns?: string[];
  secretColumns?: string[];
  /** Column names the built-in list gets wrong. */
  ignoreColumns?: string[];
  /** Who sees the real values: "role:<name>" or "user:<name>". Everyone else gets the mask. */
  showTo?: { pii?: string[]; secrets?: string[] };
}

const SECRET_NAME =
  /passw|pwd|passphrase|passcode|secret(?!ar)|credential|conn(?:ection)?_?str|_(?:api|private|access|encryption|signing|shared|master)_?key|(?:access|refresh|auth|bearer|session|reset|api)_?token|tokens?_$|_(?:cvv|cvc|csc|otp|totp|pin|salt)_|รหัสผ่าน|รหัสลับ/;
// PasswordChangedDate, PwdExpires, SecretCount: about a secret, not the secret.
const SECRET_META = /_(?:date|at|on|time|days|expires|expired|expiry|expiration|policy|count|attempts|length|required|enabled)_$/;
const PII_NAME = new RegExp(
  [
    "e_?mail(?!_?(?:template|subject|body|sent|count|enabled|status|type|id)_)",
    "(?<!micro|head|ear)phone(?!_?(?:type|model|id)_)",
    "_(?:mobile|tel|fax|cell)(?:_?(?:no|num|number|nr))?_",
    "_ssn_|social_?sec",
    "(?:national|citizen|thai|personal|government)_?(?:id|no|num|number|identity)_",
    "_id_?card|identity_?card|passport|tax_?(?:id|payer|no|num|number)",
    "birth_?(?:day|date|place)|date_?of_?birth|_dob_",
    "(?:credit|debit|payment|bank)_?card|card_?(?:no|num|number|holder)",
    "_iban_|bank_?acc",
    "_(?:first|last|middle|full|maiden|given|family|sur|nick)_?name_",
    "(?:customer|patient|employee|contact|person|member)_?name_",
    "(?<!_(?:ip|net|mac|memory|web|site|server|network|host|url)_?)addr(?:ess(?:es)?)?(?!ess|_?(?:id|type)_)",
    "อีเมล|โทรศัพท์|เบอร์โทร|มือถือ|บัตรประชาชน|เลขประจำตัว|หนังสือเดินทาง|วันเกิด|นามสกุล|ชื่อจริง|ที่อยู่|บัตรเครดิต|เลขบัญชี",
  ].join("|")
);

/** "ClientAPIKey2" -> "_client_api_key_2_", so "ClassName" never looks like "ssn". */
function words(name: string): string {
  return `_${name
    .replace(/([\p{Ll}\p{N}])(\p{Lu})/gu, "$1_$2")
    .replace(/(\p{Lu})(\p{Lu}\p{Ll})/gu, "$1_$2")
    .replace(/(\p{L})(\p{N})/gu, "$1_$2")
    .replace(/[^\p{L}\p{M}\p{N}]+/gu, "_")
    .toLowerCase()}_`.replace(/_+/g, "_");
}

function listed(name: string, patterns: string[] | undefined): boolean {
  return (patterns ?? []).some((p) =>
    new RegExp(`^${p.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`, "iu").test(name)
  );
}

/** What a column of this name holds. Explicit lists win over the built-in names. */
export function classifyColumn(name: string, s: MaskingSettings): MaskKind | "ignored" | null {
  if (listed(name, s.secretColumns)) return "secret";
  if (listed(name, s.piiColumns)) return "pii";
  if (listed(name, s.ignoreColumns)) return "ignored";
  const w = words(name);
  if (SECRET_NAME.test(w) && !SECRET_META.test(w)) return "secret";
  return PII_NAME.test(w) ? "pii" : null;
}

/** The kinds this caller may NOT see. */
export function hiddenKinds(s: MaskingSettings, who: { role: string | null; user: string | null }): Set<MaskKind> {
  const sees = (list: string[] | undefined) =>
    (list ?? []).some((e) => (who.role !== null && e === `role:${who.role}`) || (who.user !== null && e === `user:${who.user}`));
  const hide = new Set<MaskKind>();
  if (!sees(s.showTo?.pii)) hide.add("pii");
  if (!sees(s.showTo?.secrets)) hide.add("secret");
  return hide;
}

export const BOTH_KINDS: ReadonlySet<MaskKind> = new Set<MaskKind>(["pii", "secret"]);
export const maskText = (kind: MaskKind): string => `[hidden: ${kind}]`;

// ---------------------------------------------------------------------------
// Value shapes. Only formats with a checksum or an unmistakable structure:
// a loose phone-number pattern would eat order numbers.
// ---------------------------------------------------------------------------
function luhn(d: string): boolean {
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i]);
    if (i % 2 === 1 && (n *= 2) > 9) n -= 9;
    sum += n;
  }
  return sum % 10 === 0;
}

function thaiId(d: string): boolean {
  if (!/^[1-8]\d{12}$/.test(d)) return false;
  let sum = 0;
  for (let i = 0; i < 12; i++) sum += Number(d[i]) * (13 - i);
  return (11 - (sum % 11)) % 10 === Number(d[12]);
}

const EMAIL = /(?<![\w.+%-])[\w.+%-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,8}\.[a-z]{2,24}(?![\w-])/gi;
const LONG_NUMBER =
  /(?<![\d.])(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{1,7}|\d{4}([ -])\d{6}\2\d{5}|\d-\d{4}-\d{5}-\d{2}-\d|\d \d{4} \d{5} \d{2} \d)(?!\d|\.\d)/g;
const TOKENS = [
  /-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|$)/g,
  /\beyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /\b(?:gh[pousr]_\w{30,}|github_pat_\w{20,}|glpat-[\w-]{20,}|sk-[\w-]{20,}|xox[abeoprs]-[\w-]{10,})/g,
];
// password = 'x', PWD=x; and CREATE LOGIN ... PASSWORD = 0x... HASHED
const ASSIGNED = /((?:password|passwd|pwd|secret|accountkey|sharedaccesskey)\s{0,5}=\s{0,5})(?:N?'(?:[^'\r\n]|'')*'?|0x[0-9a-f]+|[^\s;'"@[(]+(?=;))/gi;

/** Replace e-mail addresses, card numbers, tokens, ... inside text. `numbers: false` leaves bare digits alone. */
export function scrub(text: string, hide: ReadonlySet<MaskKind>, numbers = true): string {
  let out = text;
  if (hide.has("secret")) {
    for (const re of TOKENS) out = out.replace(re, maskText("secret"));
    out = out.replace(ASSIGNED, (_m, head: string) => `${head}'${maskText("secret")}'`);
  }
  if (hide.has("pii")) {
    out = out.replace(EMAIL, maskText("pii"));
    if (numbers) {
      out = out.replace(LONG_NUMBER, (m) => {
        const d = m.replace(/[ -]/g, "");
        return thaiId(d) || (/^(?:4|5[1-5]|2[2-7]|3[47]|6)/.test(d) && luhn(d)) ? maskText("pii") : m;
      });
    }
  }
  return out;
}

/** Scrub a finished tool result. JSON is walked value by value so it stays valid. */
export function scrubResult(text: string, hide: ReadonlySet<MaskKind>): string {
  if (scrub(text, hide, false) === text) return text;
  try {
    return JSON.stringify(JSON.parse(text, (_k, v) => (typeof v === "string" ? scrub(v, hide, false) : v)), null, 2);
  } catch {
    return scrub(text, hide, false);
  }
}

/** Drop every literal and comment of a statement: logs keep its shape, not its values. */
export function hideLiterals(sqlText: string): string {
  return scrub(
    sqlText.replace(/--[^\r\n]*|\/\*[\s\S]*?(?:\*\/|$)|\[(?:[^\]]|\]\])*\]|'(?:[^']|'')*(?:'|$)|"[^"]*(?:"|$)/g, (m) =>
      m[0] === "[" ? m : m[0] === "'" || m[0] === '"' ? `${m[0]}[hidden]${m[0]}` : " "
    ),
    BOTH_KINDS
  );
}

// Messages that only name objects. That holds while the statement is merely
// compiled; at run time, dynamic SQL can put data where a name belongs.
const NAME_ONLY_ERRORS = new Set([207, 208, 229, 262, 2812]);
const compileErrors = new WeakSet<object>();

/** Remember that this error was raised before anything ran. */
export function markCompileError(error: unknown): void {
  if (typeof error === "object" && error !== null) compileErrors.add(error);
}

/** True when a SQL Server error message may contain data (`Conversion failed ... value 'hunter2'`). */
export function errorMayQuoteData(error: unknown): boolean {
  const e = error as { number?: unknown; name?: unknown; code?: unknown } | null;
  if (typeof e?.number === "number") return !(NAME_ONLY_ERRORS.has(e.number) && compileErrors.has(e));
  return e?.name === "RequestError" && e.code !== "ETIMEOUT" && e.code !== "ECANCEL";
}

/** Error text for logs while masking is on, whoever the caller is. */
export function errorForLog(error: unknown): string {
  const text = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
  if (!errorMayQuoteData(error)) return scrub(text, BOTH_KINDS);
  const number = (error as { number?: number }).number;
  // RAISERROR/THROW text is free-form, so there is nothing to keep.
  if (number === undefined || number >= 50000) return `SQL error ${number ?? "unknown"} [message hidden]`;
  // Everything from the first quote, bracket or "value" on may be data.
  return `${text.replace(/(?:['"(]|\bvalue\b)[\s\S]*$/i, "[hidden]")} [SQL error ${number}]`;
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------
export interface Masker {
  hide: ReadonlySet<MaskKind>;
  settings: MaskingSettings;
  /** Set when the statement touches a hidden column (or cannot be fully verified). */
  sensitive: MaskKind | null;
  /** Output columns of the first result set whose origin is known. */
  origin: Map<string, MaskKind | "clean" | "ignored">;
}

export function hiddenAs(m: Masker, column: string, resultSet = 0): MaskKind | null {
  const byName = classifyColumn(column, m.settings);
  const origin = resultSet === 0 ? m.origin.get(column) : undefined;
  if (origin === "pii" || origin === "secret") return origin;
  if ((byName === "pii" || byName === "secret") && m.hide.has(byName)) return byName;
  return origin ? null : m.sensitive;
}

export function maskValue(m: Masker, value: unknown, kind: MaskKind | null, numbers = true): unknown {
  if (value === null || value === undefined) return value;
  if (kind) return maskText(kind);
  if (typeof value === "string") return scrub(value, m.hide, numbers);
  // Two output columns with the same name arrive as one array.
  return Array.isArray(value) ? value.map((v) => maskValue(m, v, null, numbers)) : value;
}

/** `bigint` names the columns whose digits are a number, not text (the driver returns both as strings). */
export function maskRow(m: Masker, row: Record<string, unknown>, resultSet = 0, bigint?: ReadonlySet<string>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(row)) {
    const kind = hiddenAs(m, name, resultSet);
    out[name] = kind === null && resultSet === 0 && m.origin.get(name) === "ignored" ? value : maskValue(m, value, kind, !bigint?.has(name));
  }
  return out;
}
