// Query hooks: an operator-supplied command that is asked before (pre) and
// after (post) a tool touches data.
//
// The command gets one JSON object on stdin and answers like a Claude Code hook:
//   exit 0, no output                              -> allow
//   exit 0, {"decision":"allow|deny|ask","reason"} -> that decision
//   exit 2                                         -> deny, stderr is the reason
//   anything else (crash, timeout, bad output)     -> deny
//
// Hooks can only tighten: "allow" never skips the server's own guard.
import { spawn } from "child_process";

export interface HookSettings {
  /** Program and arguments, started without a shell. Use absolute paths. */
  command: string[];
  /** Tool-name patterns (`*` wildcards). Default: every tool that runs SQL or returns table data. */
  tools?: string[];
  /** Default 10000. A hook that takes longer counts as a denial. */
  timeoutMs?: number;
}

export type HookDecision = { decision: "allow" | "deny" | "ask"; reason: string };

const MAX_OUTPUT_CHARS = 65_536;

export function parseHookOutput(code: number | null, stdout: string, stderr: string): HookDecision {
  const deny = (reason: string): HookDecision => ({ decision: "deny", reason });
  if (code === 2) return deny(stderr.trim() || "refused by the hook");
  if (code !== 0) return deny(`the hook failed (exit code ${code})`);
  if (!stdout.trim()) return { decision: "allow", reason: "" };
  try {
    const out = JSON.parse(stdout) as { decision?: unknown; reason?: unknown } | null;
    if (out?.decision === "allow" || out?.decision === "deny" || out?.decision === "ask") {
      return { decision: out.decision, reason: typeof out.reason === "string" ? out.reason : "" };
    }
  } catch {
    // Not JSON: refused below.
  }
  return deny("the hook returned output that is not a valid decision");
}

export function runHook(hook: HookSettings, payload: unknown, signal?: AbortSignal): Promise<HookDecision> {
  return new Promise((resolve) => {
    // The hook has no need for the database credentials in MSSQL_*.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.toUpperCase().startsWith("MSSQL_")));
    let stdout = "";
    let stderr = "";
    let settled = false;
    const done = (d: HookDecision) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      resolve(d);
    };
    const stop = (reason: string) => {
      done({ decision: "deny", reason });
      child.kill();
    };
    const onAbort = () => stop("the call was cancelled");
    const child = spawn(hook.command[0], hook.command.slice(1), { env, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
    const timeoutMs = hook.timeoutMs ?? 10_000;
    const timer = setTimeout(() => stop(`the hook did not answer within ${timeoutMs} ms`), timeoutMs);
    if (signal?.aborted) onAbort();
    signal?.addEventListener("abort", onAbort, { once: true });

    child.on("error", (err) => {
      console.error(`[mssql-mcp] hook '${hook.command[0]}' could not run: ${err.message}`);
      done({ decision: "deny", reason: "the hook could not be started" });
    });
    child.stdout.setEncoding("utf8").on("data", (d: string) => {
      stdout += d;
      if (stdout.length > MAX_OUTPUT_CHARS) stop("the hook returned too much output");
    });
    child.stderr.setEncoding("utf8").on("data", (d: string) => {
      if (stderr.length < 2000) stderr += d.slice(0, 2000);
    });
    child.on("close", (code) => done(parseHookOutput(code, stdout, stderr)));
    // A hook may exit without reading its input; that is not an error.
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(payload));
  });
}
