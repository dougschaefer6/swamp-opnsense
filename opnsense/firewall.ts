import { z } from "npm:zod@4.3.6";
import {
  displayBaseUrl,
  isPlainHttp,
  opnsenseApi,
  type OPNsenseGlobalArgs,
  OPNsenseGlobalArgsSchema,
  OPNsenseHttpError,
  opnsenseJson,
  opnsenseRequest,
  sanitizeId,
} from "./_client.ts";
import {
  htmlToText,
  isTestedSeries,
  parseAuditLog,
  redactConfigXml,
  redactSecretsDeep,
  sha256Hex,
  TESTED_SERIES,
} from "./_helpers.ts";

/** Minimal shape of the swamp method context this model uses. */
interface MethodContext {
  globalArgs: OPNsenseGlobalArgs;
  logger: { info: (msg: string, props?: Record<string, unknown>) => void };
  writeResource: (
    spec: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<unknown>;
  createFileWriter: (
    spec: string,
    name: string,
  ) => { writeText: (text: string) => Promise<unknown> };
  readResource?: (name: string) => Promise<Record<string, unknown> | null>;
}

/** Structural type the model object is checked against (gives parameters types). */
interface ModelShape {
  [key: string]: unknown;
  checks: Record<string, {
    [key: string]: unknown;
    execute: (
      context: MethodContext,
    ) => Promise<{ pass: boolean; errors?: string[] }>;
  }>;
  methods: Record<string, {
    [key: string]: unknown;
    execute: (
      // Each method's zod `arguments` schema validates args before execute.
      // deno-lint-ignore no-explicit-any
      args: any,
      context: MethodContext,
    ) => Promise<{ dataHandles: unknown[] }>;
  }>;
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Read-only endpoint used to confirm the API still answers after an apply. */
const PROBE_PATH = "/core/firmware/running";

/** One API step recorded in a firewall-change resource. */
interface ChangeStep {
  step: string;
  path: string;
  ok: boolean;
  detail?: unknown;
}

/**
 * Seconds OPNsense's rollback timer waits after `filter/apply/<revision>`
 * before restoring the savepoint.
 */
export const ROLLBACK_WINDOW_SECONDS = 60;

/**
 * Latest point, in seconds after the apply call started, at which the method
 * still starts a cancelRollback. Past it the cancel could land after the
 * timer has already fired, so the method reports the change as reverting.
 */
export const CANCEL_DEADLINE_SECONDS = 50;

/** curl --max-time for the apply call, seconds. */
const APPLY_TIMEOUT_SECONDS = 25;

/** Upper bound on the curl --max-time for cancelRollback, seconds. */
const CANCEL_TIMEOUT_SECONDS = 8;

/** Instance name of the single rollback-window record. */
const ROLLBACK_WINDOW_NAME = "rollback-window-filter";

/**
 * How long after an unconfirmed apply a new live rule change is refused:
 * up to 25 s for the apply call itself, the 60 s timer, and 30 s for the
 * restore and filter reload it runs while still holding the global flock.
 */
export const ROLLBACK_GUARD_SECONDS = 25 + ROLLBACK_WINDOW_SECONDS + 30;

/**
 * Cooldown after ANY live rule run ends, applied included: a cancelled
 * timer still holds the global flock for a moment before it exits.
 */
export const ROLLBACK_COOLDOWN_SECONDS = 5;

/** curl --max-time for add/set/del item and rule calls, seconds. */
const WRITE_TIMEOUT_SECONDS = 30;

/** Service and package names interpolated into API paths. */
const NAME_RE = /^[\w.-]+$/;

/**
 * Instance name for an interface; shared by interfaces and sync.
 *
 * @param name Interface description or identifier.
 * @param device Device name.
 * @returns The instance name.
 */
export function interfaceName(name: string, device: string): string {
  return sanitizeId(`interface-${name}-${device}`);
}

/**
 * Instance name for an ARP entry; shared by arp-table and sync so both
 * write one history per entry.
 *
 * @param ip Entry IP.
 * @param mac Entry MAC.
 * @returns The instance name.
 */
export function arpName(ip: string, mac: string): string {
  return sanitizeId(`arp-${ip}-${mac}`);
}

/**
 * Instance name for a DHCP lease; shared by dhcp-leases and sync.
 *
 * @param address Lease address (falls back to MAC when empty).
 * @param mac Lease MAC.
 * @returns The instance name.
 */
export function dhcpName(address: string, mac: string): string {
  return sanitizeId(`dhcp-${address || mac}`);
}

/**
 * True when an OPNsense action response reports `status: ok`. configd-backed
 * actions return the backend's text (often `"OK\n\n"`), so the value is
 * trimmed and compared case-insensitively.
 *
 * @param r Parsed response from an apply/reconfigure/cancelRollback call.
 * @returns Whether `status` is `ok`.
 */
function isStatusOk(r: unknown): boolean {
  const st = (r as Record<string, unknown> | null)?.status;
  return String(st ?? "").trim().toLowerCase() === "ok";
}

/**
 * Await an optional plugin endpoint: an HTTP 404 (plugin not installed)
 * yields the fallback; every other failure (401/403, 5xx, transport) is
 * rethrown so it is never stored as empty success data.
 *
 * @param p The API call.
 * @param fallback Value to use when the endpoint does not exist.
 * @returns The response or the fallback.
 */
async function optionalEndpoint<T>(
  p: Promise<unknown>,
  fallback: T,
): Promise<T> {
  try {
    return await p as T;
  } catch (err) {
    if (err instanceof OPNsenseHttpError && err.status === 404) return fallback;
    throw err;
  }
}

/**
 * POST a service reconfigure and require `status: ok`, so a saved setting
 * that failed to apply is reported instead of returned as success.
 *
 * @param g Resolved global arguments.
 * @param path Reconfigure endpoint.
 * @param what What was saved, for the error message.
 * @throws When the reconfigure answer is not ok.
 */
async function reconfigureOrThrow(
  g: OPNsenseGlobalArgs,
  path: string,
  what: string,
): Promise<void> {
  const r = await opnsenseApi(path, g, { method: "POST", body: {} });
  if (!isStatusOk(r)) {
    throw new Error(
      `${what}, but ${path} did not report ok (${
        JSON.stringify(r)
      }); the running configuration may not reflect the change.`,
    );
  }
}

/**
 * True when an OPNsense add/set response reports success.
 *
 * @param r Parsed response from an addItem/setItem/addRule/setRule call.
 * @returns Whether `result` is `saved`.
 */
function isSaved(r: Record<string, unknown>): boolean {
  return String(r?.result ?? "") === "saved";
}

/**
 * Confirm the API still answers with a short timeout. Used after an apply,
 * before cancelling the rollback timer.
 *
 * @param g Resolved global arguments.
 * @returns True when the probe returned HTTP 200.
 */
async function probeApi(g: OPNsenseGlobalArgs): Promise<boolean> {
  try {
    const r = await opnsenseRequest(PROBE_PATH, g, { timeoutSeconds: 15 });
    return r.status === 200;
  } catch {
    return false;
  }
}

/**
 * Take a filter savepoint (26.1 and earlier). Returns the revision, or
 * undefined when the release no longer offers the savepoint API (HTTP 404,
 * 26.7+). Any other failure (401/403 missing privilege, 5xx, an answer
 * without a revision) throws, so a release that does support rollback is
 * never misreported as lacking it. Must run before any change, so the
 * rollback restores the pre-change state.
 *
 * @param g Resolved global arguments.
 * @returns The savepoint revision string, or undefined when unavailable.
 */
async function takeSavepoint(
  g: OPNsenseGlobalArgs,
): Promise<string | undefined> {
  const r = await opnsenseRequest("/firewall/filter/savepoint", g, {
    method: "POST",
    body: {},
    timeoutSeconds: 30,
  });
  if (r.status === 404) return undefined;
  if (r.status !== 200) {
    throw new Error(
      `filter savepoint failed with HTTP ${r.status}; nothing was changed. ${
        r.status === 401 || r.status === 403
          ? "Check that the API user holds the firewall filter privileges."
          : "The appliance did not take a savepoint."
      }`,
    );
  }
  let j: Record<string, unknown>;
  try {
    j = JSON.parse(r.body) as Record<string, unknown>;
  } catch {
    throw new Error(
      "filter savepoint returned a non-JSON body; nothing was changed.",
    );
  }
  const rev = isStatusOk(j) ? String(j.revision ?? "") : "";
  if (rev === "") {
    throw new Error(
      `filter savepoint did not return a revision (${
        JSON.stringify(j)
      }); nothing was changed.`,
    );
  }
  return rev;
}

/** Final state of a firewall change, as recorded in firewall-change. */
type ChangeOutcome =
  | "planned"
  | "applied"
  | "reverting"
  | "unknown"
  | "failed"
  | "absent";

/**
 * Write a firewall-change record on a failure path. If the datastore write
 * itself fails, throw an error that carries both the original change error
 * and the write error, so the cause of the failed change is never lost.
 *
 * @param write The record writer.
 * @param msg The change error being reported.
 */
async function recordOrExplain(
  write: () => Promise<unknown>,
  msg: string,
): Promise<void> {
  try {
    await write();
  } catch (err) {
    throw new Error(
      `${msg} (Recording this outcome in firewall-change also failed: ${err})`,
    );
  }
}

/**
 * Write the firewall-change record for an applied change. If the datastore
 * write fails, say plainly that the change IS applied on the appliance, so
 * the error is not mistaken for a failed change.
 *
 * @param write The record writer.
 * @param what What was applied, e.g. "filter rule add".
 * @returns The data handle.
 */
async function recordApplied(
  write: () => Promise<unknown>,
  what: string,
): Promise<unknown> {
  try {
    return await write();
  } catch (err) {
    throw new Error(
      `The ${what} was applied on the appliance (and its rollback cancelled where one existed); recording it in firewall-change failed: ${err}`,
    );
  }
}

/** Note appended wherever a revert is expected but cannot be confirmed. */
const VERIFY_NOTE =
  `Verify after ${ROLLBACK_WINDOW_SECONDS} s with filter-rules-list: OPNsense runs the rollback timer under flock -n, so an apply within about a second of a previous timer's exit arms no timer at all.`;

/**
 * The one naming helper for firewall-change records. Keyed by uuid when the
 * caller names an existing object, else by the alias name / rule
 * description, else by a hash of the requested fields, so two different
 * description-less adds never share a record and the record never shares a
 * name with a firewall-alias or filter-rule resource.
 *
 * @param target "alias" or "rule".
 * @param uuid Existing object's uuid, if any.
 * @param label Alias name or rule description, if any.
 * @param requested The requested fields (hashed when there is no label).
 * @returns The instance name.
 */
export async function changeName(
  target: "alias" | "rule",
  uuid: string | undefined,
  label: string | undefined,
  requested: Record<string, unknown>,
): Promise<string> {
  const key = uuid ??
    (label && label.trim() !== ""
      ? label.trim()
      : `add-${(await sha256Hex(JSON.stringify(requested))).slice(0, 12)}`);
  return sanitizeId(`change-${target}-${key}`);
}

/** Inputs to {@link runFilterChange}. */
interface FilterChangeInput {
  g: OPNsenseGlobalArgs;
  context: MethodContext;
  operation: "add" | "set" | "delete";
  uuid?: string;
  dryRun: boolean;
  allowWithoutRollback: boolean;
  /** addRule / setRule/<uuid> / delRule/<uuid>. */
  writePath: string;
  writeBody: Record<string, unknown>;
  /** Success test for the write call's response. */
  writeOk: (r: Record<string, unknown>) => boolean;
  before?: unknown;
  requested: Record<string, unknown>;
  name: string;
}

/**
 * Run one filter-rule change (add, set or delete) through the savepoint
 * flow: savepoint, write, apply with the 60-second rollback timer, probe,
 * cancel. Fails closed at every step and records a firewall-change whose
 * `outcome` says what is known: applied, reverting (the timer should restore
 * the savepoint), unknown (cannot tell; verify), or failed.
 *
 * Cancel success follows the 26.1 source (see {@link isCancelOk}): success
 * is HTTP 200 with `status` "\n\n"; an exact "" means the cancel failed or
 * configd errored, and is recorded as unknown. A live run is refused while a
 * previous run's rollback window may still be open (rollback-window
 * resource), because OPNsense has a single global timer lock.
 *
 * @param i The change to make.
 * @returns The firewall-change data handle.
 */
async function runFilterChange(i: FilterChangeInput): Promise<unknown> {
  const { g, context } = i;
  const steps: ChangeStep[] = [];
  let applied: boolean | null = false;
  let outcome: ChangeOutcome = i.dryRun ? "planned" : "failed";
  let note: string | undefined;
  // Filled in by the savepoint step (the first live call, before any change,
  // so the rollback restores the pre-change state).
  const sp: {
    revision?: string;
    rollbackMode: "none" | "savepoint" | "unavailable";
  } = { rollbackMode: "none" };
  /** Set once apply was sent with a revision, i.e. a timer may be running. */
  let windowOpen = false;
  let applyStartedMs = 0;

  const write = async () => {
    if (windowOpen) {
      await context.writeResource("rollback-window", ROLLBACK_WINDOW_NAME, {
        changeName: i.name,
        revision: sp.revision ?? "",
        outcome,
        applyStartedMs,
        applyStartedAt: new Date(applyStartedMs).toISOString(),
        endedMs: Date.now(),
      });
    }
    return await context.writeResource("firewall-change", i.name, {
      target: "filter-rule",
      operation: i.operation,
      uuid: i.uuid,
      dryRun: i.dryRun,
      applied,
      outcome,
      note,
      rollbackMode: sp.rollbackMode,
      revision: sp.revision,
      before: redactSecretsDeep(i.before),
      requested: redactSecretsDeep(i.requested) as Record<string, unknown>,
      steps,
    });
  };
  /** Record the change, then throw with the same message. */
  const fail = async (o: ChangeOutcome, a: boolean | null, msg: string) => {
    outcome = o;
    applied = a;
    note = msg;
    await recordOrExplain(write, msg);
    throw new Error(msg);
  };

  if (i.dryRun) {
    for (
      const path of [
        "/firewall/filter/savepoint",
        i.writePath,
        "/firewall/filter/apply/<revision>",
        PROBE_PATH,
        "/firewall/filter/cancelRollback/<revision>",
      ]
    ) steps.push({ step: "plan", path, ok: true });
    return await write();
  }

  // A previous run whose rollback timer may still be running blocks this
  // one: OPNsense holds one global timer lock, so a new apply could not arm
  // its own timer, and the old timer would later restore the OLDER savepoint,
  // undoing this change as well.
  const refuse = (reason: string, detail: unknown) => {
    steps.push({
      step: "rollback-window",
      path: "/firewall/filter/savepoint",
      ok: false,
      detail,
    });
    return fail(
      "failed",
      false,
      `filter-rule live run refused: ${reason} Nothing was changed.`,
    );
  };
  if (!context.readResource) {
    // Without the record the guard cannot work; fail closed.
    return await refuse(
      "this swamp runtime offers no readResource, so the rollback-window guard cannot check for a previous run whose timer may still be running.",
      "readResource unavailable",
    );
  }
  const prev = await context.readResource(ROLLBACK_WINDOW_NAME) as
    | {
      outcome?: string;
      applyStartedMs?: number;
      endedMs?: number;
      changeName?: string;
    }
    | null;
  if (prev) {
    const now = Date.now();
    const age = (now - Number(prev.applyStartedMs ?? 0)) / 1000;
    const settled = prev.outcome === "applied" || prev.outcome === "failed" ||
      prev.outcome === "absent";
    // Symmetric bounds: a record stamped in the future (clock skew between
    // hosts sharing the datastore) blocks too, rather than failing open.
    if (
      !settled && age > -ROLLBACK_GUARD_SECONDS && age < ROLLBACK_GUARD_SECONDS
    ) {
      return await refuse(
        `the previous change ${prev.changeName} is ${prev.outcome} (apply ${
          age.toFixed(0)
        } s ago) and its rollback timer may still be running. A new apply could not arm its own timer, and the old timer would restore the older savepoint, undoing this change too. Re-run after ${
          // For a future-stamped record (age < 0) this is longer than the
          // guard itself: the wait runs until GUARD s after that stamp.
          Math.ceil(
            ROLLBACK_GUARD_SECONDS - age,
          )} s and check filter-rules-list first.`,
        prev,
      );
    }
    if (prev.endedMs !== undefined) {
      const since = (now - Number(prev.endedMs)) / 1000;
      if (
        since > -ROLLBACK_COOLDOWN_SECONDS && since < ROLLBACK_COOLDOWN_SECONDS
      ) {
        return await refuse(
          `the previous change ${prev.changeName} ended ${
            since.toFixed(1)
          } s ago; its cancelled timer may still hold the global rollback lock. Re-run in ${ROLLBACK_COOLDOWN_SECONDS} s.`,
          prev,
        );
      }
    }
  }

  try {
    sp.revision = await takeSavepoint(g);
  } catch (err) {
    steps.push({
      step: "savepoint",
      path: "/firewall/filter/savepoint",
      ok: false,
      detail: String(err),
    });
    return await fail("failed", false, String((err as Error).message ?? err));
  }
  sp.rollbackMode = sp.revision ? "savepoint" : "unavailable";
  const revision = sp.revision;
  steps.push({
    step: "savepoint",
    path: "/firewall/filter/savepoint",
    ok: Boolean(revision),
    detail: revision ?? "savepoint API not available (HTTP 404)",
  });
  if (!revision && !i.allowWithoutRollback) {
    return await fail(
      "failed",
      false,
      "filter-rule live run refused: this OPNsense release has no filter savepoint/rollback API (removed in 26.7), so a bad rule would not auto-revert. Nothing was changed. Re-run with allowWithoutRollback=true to apply anyway.",
    );
  }

  let saved: Record<string, unknown>;
  try {
    saved = await opnsenseApi(i.writePath, g, {
      method: "POST",
      body: i.writeBody,
      timeoutSeconds: WRITE_TIMEOUT_SECONDS,
    }) as Record<string, unknown>;
  } catch (err) {
    steps.push({
      step: i.operation,
      path: i.writePath,
      ok: false,
      detail: String(err),
    });
    if (err instanceof OPNsenseHttpError) {
      return await fail(
        "failed",
        false,
        `filter rule ${i.operation} rejected (not applied): ${err.message}`,
      );
    }
    // Transport failure: the save may have landed. It is not applied (no
    // apply was sent), but the next apply by anyone would activate it.
    return await fail(
      "unknown",
      null,
      `filter rule ${i.operation} call failed in transit (${err}); the change may be saved but not applied. Check filter-rules-list before retrying; the next filter apply would activate a saved change.`,
    );
  }
  steps.push({
    step: i.operation,
    path: i.writePath,
    ok: i.writeOk(saved),
    detail: saved,
  });
  if (!i.writeOk(saved)) {
    return await fail(
      "failed",
      false,
      `filter rule ${i.operation} failed (not applied): ${
        JSON.stringify(saved)
      }`,
    );
  }

  const applyPath = revision
    ? `/firewall/filter/apply/${encodeURIComponent(revision)}`
    : "/firewall/filter/apply";
  // The rollback timer starts when apply is received, so elapsed time is
  // measured from just before the call.
  // Wall-clock time for the record (other runs compare against it);
  // monotonic time for the in-run deadline.
  const applyStarted = performance.now();
  const elapsed = () => (performance.now() - applyStarted) / 1000;
  if (revision) {
    applyStartedMs = Date.now();
    // Record the open window before apply. An "in-progress" record left by
    // a run that crashed after apply blocks later runs for the full guard
    // period, which covers the apply call, the timer, and its restore.
    try {
      await context.writeResource("rollback-window", ROLLBACK_WINDOW_NAME, {
        changeName: i.name,
        revision,
        outcome: "in-progress",
        applyStartedMs,
        applyStartedAt: new Date(applyStartedMs).toISOString(),
      });
    } catch (err) {
      // Without the record a crash could leave the next run unguarded, so
      // do not apply. The change is saved on the appliance but not applied.
      steps.push({
        step: "rollback-window",
        path: ROLLBACK_WINDOW_NAME,
        ok: false,
        detail: String(err),
      });
      return await fail(
        "unknown",
        false,
        `could not record the rollback window (${err}); apply was not sent. The ${i.operation} is saved on the appliance but not applied, and the next filter apply by anyone would activate it. Check filter-rules-list.`,
      );
    }
    windowOpen = true;
    outcome = "unknown";
  }
  let apOk = false;
  let apDetail: unknown;
  try {
    const ap = await opnsenseJson(applyPath, g, {
      method: "POST",
      body: {},
      timeoutSeconds: APPLY_TIMEOUT_SECONDS,
    });
    apDetail = { http: ap.status, body: ap.json };
    apOk = ap.status === 200 && isStatusOk(ap.json);
  } catch (err) {
    apDetail = { error: String(err) };
  }
  steps.push({ step: "apply", path: applyPath, ok: apOk, detail: apDetail });
  if (!apOk) {
    // Never cancel after an apply that did not confirm: the timer may be the
    // only thing that restores the ruleset.
    return await fail(
      "unknown",
      null,
      `filter apply did not confirm (${
        JSON.stringify(apDetail)
      }); the rollback was not cancelled and the change is saved but its running state is unknown.${
        revision
          ? ` If the timer armed, it restores revision ${revision} within ${ROLLBACK_WINDOW_SECONDS} s. ${VERIFY_NOTE}`
          : " No rollback timer exists on this release; check filter-rules-list."
      }`,
    );
  }

  const probe = await probeApi(g);
  steps.push({ step: "probe", path: PROBE_PATH, ok: probe });
  if (!probe) {
    if (revision) {
      return await fail(
        "reverting",
        null,
        `API probe failed after apply; the rollback timer should restore revision ${revision} within ${ROLLBACK_WINDOW_SECONDS} s. ${VERIFY_NOTE}`,
      );
    }
    // Without a rollback timer the rule stays in force.
    return await fail(
      "applied",
      true,
      "API probe failed after apply and this release has no rollback timer; check management access and revert the rule by hand if needed.",
    );
  }

  if (revision) {
    const cancelPath = `/firewall/filter/cancelRollback/${
      encodeURIComponent(revision)
    }`;
    const spent = elapsed();
    if (spent > CANCEL_DEADLINE_SECONDS) {
      steps.push({
        step: "cancelRollback",
        path: cancelPath,
        ok: false,
        detail: `not attempted: ${
          spent.toFixed(1)
        }s elapsed since apply, past the ${CANCEL_DEADLINE_SECONDS}s cancel deadline`,
      });
      return await fail(
        "reverting",
        null,
        `filter rule was applied, but ${
          spent.toFixed(1)
        }s passed before the rollback could be cancelled; the rollback timer should restore revision ${revision}, so the rule is expected to be reverted. ${VERIFY_NOTE}`,
      );
    }
    let crOk = false;
    let crDetail: unknown;
    try {
      const cr = await opnsenseJson(cancelPath, g, {
        method: "POST",
        body: {},
        timeoutSeconds: Math.max(
          1,
          Math.min(
            CANCEL_TIMEOUT_SECONDS,
            Math.floor(ROLLBACK_WINDOW_SECONDS - spent - 1),
          ),
        ),
      });
      crDetail = { http: cr.status, body: cr.json };
      crOk = isCancelOk(cr.status, cr.json);
    } catch (err) {
      crDetail = { error: String(err) };
    }
    steps.push({
      step: "cancelRollback",
      path: cancelPath,
      ok: crOk,
      detail: crDetail,
    });
    if (!crOk) {
      // A hung or dropped cancel may still have removed the lock; an empty
      // status means the lock was already gone (timer fired, or never armed
      // under flock -n) or configd errored. None tells us the rule's state.
      return await fail(
        "unknown",
        null,
        `cancelRollback did not confirm (${
          JSON.stringify(crDetail)
        }); the rule may stay live or be reverted to revision ${revision}. ${VERIFY_NOTE}`,
      );
    }
  }
  outcome = "applied";
  applied = true;
  return await recordApplied(write, `filter rule ${i.operation}`);
}

/**
 * True when a cancelRollback answer reports success. Traced through the
 * 26.1 source: cancel_rollback is a configd script_output action and
 * rollback_cancel.php prints nothing on success; configd appends "\n\n" to
 * every result (processhandler.py), and Backend::configdRun maps
 * "Execute error", a timeout or a disconnect to "". So success is HTTP 200
 * with `status` "\n\n" (non-empty, whitespace only) and failure is an exact
 * "" — which must never read as success.
 *
 * @param http HTTP status.
 * @param body Parsed body.
 * @returns Whether the cancel succeeded.
 */
export function isCancelOk(http: number, body: unknown): boolean {
  if (http !== 200) return false;
  const st = (body as Record<string, unknown> | null)?.status;
  return typeof st === "string" && st !== "" && st.trim() === "";
}

/** Inputs to {@link runAliasChange}. */
interface AliasChangeInput {
  g: OPNsenseGlobalArgs;
  context: MethodContext;
  operation: "add" | "set" | "delete";
  uuid?: string;
  dryRun: boolean;
  writePath: string;
  writeBody: Record<string, unknown>;
  writeOk: (r: Record<string, unknown>) => boolean;
  before?: unknown;
  requested: Record<string, unknown>;
  name: string;
}

/**
 * Run one alias change: write, firewall/alias/reconfigure, probe. Aliases
 * have no rollback API, so every failure after the write is recorded and
 * reported with the stored `before` for a manual revert.
 *
 * @param i The change to make.
 * @returns The firewall-change data handle.
 */
async function runAliasChange(i: AliasChangeInput): Promise<unknown> {
  const { g, context } = i;
  const steps: ChangeStep[] = [];
  let applied: boolean | null = false;
  let outcome: ChangeOutcome = i.dryRun ? "planned" : "failed";
  let note: string | undefined;
  const write = () =>
    context.writeResource("firewall-change", i.name, {
      target: "alias",
      operation: i.operation,
      uuid: i.uuid,
      dryRun: i.dryRun,
      applied,
      outcome,
      note,
      rollbackMode: "none",
      before: redactSecretsDeep(i.before),
      requested: redactSecretsDeep(i.requested) as Record<string, unknown>,
      steps,
    });
  const fail = async (o: ChangeOutcome, a: boolean | null, msg: string) => {
    outcome = o;
    applied = a;
    note = msg;
    await recordOrExplain(write, msg);
    throw new Error(msg);
  };

  if (i.dryRun) {
    steps.push({ step: "plan", path: i.writePath, ok: true });
    steps.push({ step: "plan", path: "/firewall/alias/reconfigure", ok: true });
    steps.push({ step: "plan", path: PROBE_PATH, ok: true });
    return await write();
  }

  let saved: Record<string, unknown>;
  try {
    saved = await opnsenseApi(i.writePath, g, {
      method: "POST",
      body: i.writeBody,
      timeoutSeconds: WRITE_TIMEOUT_SECONDS,
    }) as Record<string, unknown>;
  } catch (err) {
    steps.push({
      step: i.operation,
      path: i.writePath,
      ok: false,
      detail: String(err),
    });
    if (err instanceof OPNsenseHttpError) {
      return await fail(
        "failed",
        false,
        `alias ${i.operation} rejected: ${err.message}`,
      );
    }
    return await fail(
      "unknown",
      null,
      `alias ${i.operation} call failed in transit (${err}); the change may be saved but not reconfigured. Check alias-list before retrying.`,
    );
  }
  steps.push({
    step: i.operation,
    path: i.writePath,
    ok: i.writeOk(saved),
    detail: saved,
  });
  if (!i.writeOk(saved)) {
    return await fail(
      "failed",
      false,
      `alias ${i.operation} failed: ${JSON.stringify(saved)}`,
    );
  }
  // Saved from here on: record before any failure is reported, so the
  // stored `before` supports a revert.
  let rc: unknown;
  try {
    rc = await opnsenseApi("/firewall/alias/reconfigure", g, {
      method: "POST",
      body: {},
    });
  } catch (err) {
    rc = { error: String(err) };
  }
  const rcOk = isStatusOk(rc);
  steps.push({
    step: "reconfigure",
    path: "/firewall/alias/reconfigure",
    ok: rcOk,
    detail: rc,
  });
  if (!rcOk) {
    return await fail(
      "unknown",
      null,
      `alias ${i.operation} was saved but firewall/alias/reconfigure did not report ok (${
        JSON.stringify(rc)
      }); the running ruleset may not reflect it. The previous item is in the firewall-change resource for a manual revert.`,
    );
  }
  const probe = await probeApi(g);
  steps.push({ step: "probe", path: PROBE_PATH, ok: probe });
  if (!probe) {
    return await fail(
      "applied",
      true,
      `alias ${i.operation} was applied, but the API probe (${PROBE_PATH}) failed afterwards. Alias changes have no automatic rollback: check management access, and revert from the previous item stored in the firewall-change resource if needed.`,
    );
  }
  outcome = "applied";
  applied = true;
  return await recordApplied(write, `alias ${i.operation}`);
}

/**
 * True when an OPNsense delItem/delRule response reports success.
 *
 * @param r Parsed response.
 * @returns Whether `result` is `deleted`.
 */
function isDeleted(r: Record<string, unknown>): boolean {
  return String(r?.result ?? "") === "deleted";
}

/**
 * `@dougschaefer/opnsense-firewall` model — manages an OPNsense
 * firewall via its REST API. Status reports system health (CPU,
 * memory, uptime), gateway latency/loss, PF state usage and whether the
 * firmware series is one the API paths were checked against. Read
 * methods cover interfaces, Unbound DNS statistics, ARP and DHCP tables,
 * firmware/plugin inventory, release notes and the package vulnerability
 * audit, firewall aliases and filter rules, and config.xml revisions
 * (stored redacted, for drift history). Mutating methods are reboot,
 * service control, plugin install, tunables, Tailscale settings and service
 * control, the firmware audit, and the dry-run-by-default alias-set,
 * alias-delete, filter-rule-set and filter-rule-delete (the rule methods use
 * the filter savepoint/rollback flow where the release still offers it).
 * Api is a generic passthrough for endpoints not wrapped explicitly. Auth
 * uses an API key + secret pair via globalArguments (vault-resolved).
 */
export const model = {
  type: "@dougschaefer/opnsense-firewall",
  version: "2026.12.14.2",
  globalArguments: OPNsenseGlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.12.14.1",
      description:
        "Add alias/filter-rule (set and delete), firmware changelog/audit and config backup methods. " +
        "globalArguments.baseUrl is now required (the factory-default LAN address default is gone, so credentials are never sent to an address the definition did not name): definitions that relied on the default must set baseUrl explicitly. " +
        "New optional globalArguments caBundle and pinnedPublicKey. Every API call now fails on HTTP 4xx/5xx and carries curl timeouts. " +
        "firewall-alias and filter-rule resources keep the API row under raw instead of as extra top-level fields. " +
        "firewall-change records are named change-alias-<key> / change-rule-<key> and gain outcome/note (applied may be null = unknown). " +
        "arp-table and dhcp-leases now write the same instance names as sync (arp-<ip>-<mac>, dhcp-<address>). Stored API responses are redacted. " +
        "Instance names are prefixed so specs never share a name, because storage is keyed by instance name: status-system, firmware-system, dns-unbound, service-<id>, gateway-<name>, interface-<name>-<device>, tunable-<name>, firewall-alias-<name>, filter-rule-<uuid>, firmware-changelog-<version>, firmware-audit-latest, config-backup-list-<host>, config-xml-<host> and config-backup-<host> (previously config-xml and config-backup both wrote config-<host>), " +
        "arp-<ip>-<mac> for arp-entry, dhcp-<address> for dhcp-lease, change-alias-*/change-rule-* for firewall-change, and api-* for api-response (reboot is now api-reboot). " +
        "New rollback-window resource (instance rollback-window-filter) guards live filter-rule runs; firewall-change outcome gains absent (delete target already gone). baseUrl may no longer contain user:password@.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.2",
      description:
        "License metadata only. No change to globalArguments, methods or resource data.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    status: {
      description:
        "OPNsense system status: firmware, CPU, memory, uptime, gateway health",
      schema: z.object({
        hostname: z.string(),
        firmware: z.string(),
        series: z.string(),
        cpuUsage: z.string(),
        memoryActive: z.string(),
        memoryFree: z.string(),
        swap: z.string(),
        uptime: z.string(),
        loadAverage: z.string(),
        pfStates: z.string(),
        pfStateLimit: z.string(),
        seriesTested: z.boolean().optional().describe(
          "False when the firmware series is newer than the series this extension's API paths were checked against",
        ),
        gateways: z.array(z.object({
          name: z.string(),
          address: z.string(),
          status: z.string(),
          loss: z.string(),
          delay: z.string(),
        })),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    interface: {
      description:
        "Network interface with traffic stats, MTU, link state, and hardware offloads",
      schema: z.object({
        name: z.string(),
        device: z.string(),
        macaddr: z.string(),
        mtu: z.number(),
        linkRate: z.string(),
        flags: z.array(z.string()),
        capabilities: z.array(z.string()),
        options: z.array(z.string()),
        packetsReceived: z.number(),
        packetsSent: z.number(),
        bytesReceived: z.number(),
        bytesSent: z.number(),
        inputErrors: z.number(),
        outputErrors: z.number(),
        collisions: z.number(),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    dns: {
      description: "Unbound DNS resolver statistics",
      schema: z.object({
        totalQueries: z.number(),
        cacheHits: z.number(),
        cacheMisses: z.number(),
        cacheHitRate: z.number(),
        prefetches: z.number(),
        timedOut: z.number(),
        discardedTimeout: z.number(),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    tunable: {
      description: "System tunable (sysctl) with current and default values",
      schema: z.object({
        tunable: z.string(),
        value: z.string(),
        defaultValue: z.string(),
        description: z.string(),
        type: z.string(),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    "api-response": {
      description: "Raw API response from any OPNsense endpoint",
      schema: z.object({
        path: z.string(),
        method: z.string(),
        response: z.any(),
      }),
      lifetime: "1h",
      garbageCollection: 3,
    },
    service: {
      description: "OPNsense service with running state",
      schema: z.object({
        id: z.string(),
        name: z.string(),
        description: z.string(),
        running: z.boolean(),
        locked: z.boolean(),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    gateway: {
      description: "Gateway status with latency and packet loss",
      schema: z.object({
        name: z.string(),
        address: z.string(),
        status: z.string(),
        loss: z.string(),
        delay: z.string(),
        stddev: z.string(),
        interface: z.string(),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    "dhcp-lease": {
      description: "DHCP lease from dnsmasq or Kea",
      schema: z.object({
        address: z.string(),
        mac: z.string(),
        hostname: z.string(),
        starts: z.string(),
        ends: z.string(),
        status: z.string(),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    "arp-entry": {
      description: "ARP table entry",
      schema: z.object({
        ip: z.string(),
        mac: z.string(),
        manufacturer: z.string(),
        interface: z.string(),
        hostname: z.string(),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    firmware: {
      description: "Firmware and plugin information",
      schema: z.object({
        currentVersion: z.string(),
        needsUpdate: z.boolean(),
        plugins: z.array(z.object({
          name: z.string(),
          version: z.string(),
          installed: z.boolean(),
        })),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    "firewall-alias": {
      description:
        "Firewall alias from firewall/alias/searchItem (name, type, content, enabled)",
      schema: z.object({
        uuid: z.string(),
        name: z.string(),
        type: z.string(),
        enabled: z.boolean(),
        content: z.string(),
        description: z.string(),
        raw: z.record(z.string(), z.unknown()).describe(
          "The searchItem row as returned by the API",
        ),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    "filter-rule": {
      description:
        "Firewall filter rule from firewall/filter/searchRule (MVC rules; on 26.1 only the Automation rules)",
      schema: z.object({
        uuid: z.string(),
        enabled: z.boolean(),
        sequence: z.string(),
        action: z.string(),
        interface: z.string(),
        direction: z.string(),
        protocol: z.string(),
        source: z.string(),
        destination: z.string(),
        description: z.string(),
        raw: z.record(z.string(), z.unknown()).describe(
          "The searchRule row as returned by the API",
        ),
      }),
      lifetime: "1h",
      garbageCollection: 5,
    },
    "firewall-change": {
      description:
        "Planned or attempted alias/filter-rule add, update or delete, with its outcome, the rollback mode used, each API step's result and the previous item (secrets redacted)",
      schema: z.object({
        target: z.enum(["alias", "filter-rule"]),
        operation: z.enum(["add", "set", "delete"]),
        uuid: z.string().optional(),
        dryRun: z.boolean(),
        applied: z.boolean().nullable().describe(
          "true applied, false not in force, null unknown (verify on the appliance)",
        ),
        outcome: z.enum([
          "planned",
          "applied",
          "reverting",
          "unknown",
          "failed",
          "absent",
        ]).describe(
          "planned (dry-run), applied, reverting (rollback timer expected to restore the savepoint; verify), unknown (cannot tell; verify after 60 s), failed (not applied), absent (delete target already gone)",
        ),
        note: z.string().optional().describe(
          "Why the outcome is what it is, and what to check",
        ),
        rollbackMode: z.enum(["none", "savepoint", "unavailable"]),
        revision: z.string().optional(),
        before: z.any().optional(),
        requested: z.record(z.string(), z.any()),
        steps: z.array(z.object({
          step: z.string(),
          path: z.string(),
          ok: z.boolean(),
          detail: z.any().optional(),
        })),
      }),
      lifetime: "30d",
      garbageCollection: 20,
    },
    "rollback-window": {
      description:
        "The last live filter-rule run that sent apply with a rollback revision; read before the next live run to refuse one while that run's 60 s rollback timer may still be running",
      schema: z.object({
        changeName: z.string(),
        revision: z.string(),
        outcome: z.enum([
          "in-progress",
          "planned",
          "applied",
          "reverting",
          "unknown",
          "failed",
          "absent",
        ]),
        applyStartedMs: z.number(),
        applyStartedAt: z.string(),
        endedMs: z.number().optional().describe(
          "When the run finished (absent while in progress or after a crash)",
        ),
      }),
      lifetime: "1d",
      garbageCollection: 5,
    },
    "firmware-changelog": {
      description: "Release notes for one OPNsense version, as HTML and text",
      schema: z.object({
        version: z.string(),
        available: z.boolean(),
        date: z.string(),
        text: z.string(),
        html: z.string(),
      }),
      lifetime: "30d",
      garbageCollection: 10,
    },
    "firmware-audit": {
      description:
        "Package vulnerability audit (pkg audit -F) run through core/firmware/audit",
      schema: z.object({
        completed: z.boolean().describe(
          "false means the findings are not from a finished audit",
        ),
        logFromThisRun: z.boolean().describe(
          "false when no log from this run was seen; the findings fields are then empty/null rather than the previous job's",
        ),
        vulnerable: z.boolean().nullable(),
        problemCount: z.number().nullable(),
        packageCount: z.number().nullable(),
        findings: z.array(z.object({
          package: z.string(),
          advisories: z.array(z.string()),
          cves: z.array(z.string()),
          urls: z.array(z.string()),
        })),
        log: z.string(),
      }),
      lifetime: "7d",
      garbageCollection: 20,
    },
    "config-backup-list": {
      description:
        "Backup providers and stored config revisions from core/backup",
      schema: z.object({
        host: z.string(),
        providers: z.record(z.string(), z.any()),
        backups: z.array(z.object({
          id: z.string(),
          time: z.string(),
          timeIso: z.string(),
          description: z.string(),
          username: z.string(),
          filesize: z.number(),
        })),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    "config-backup": {
      description:
        "Metadata for a downloaded, redacted config.xml revision (hashes, redaction counts)",
      schema: z.object({
        host: z.string(),
        backupId: z.string(),
        sizeBytes: z.number(),
        sha256: z.string().describe("SHA-256 of the unredacted XML"),
        redactedSha256: z.string().describe(
          "SHA-256 of the stored redacted XML",
        ),
        redactedCount: z.number(),
        redactedTags: z.array(z.string()),
      }),
      lifetime: "90d",
      garbageCollection: 50,
    },
  },

  files: {
    "config-xml": {
      description:
        "Redacted OPNsense config.xml revision; versions form the config-drift history",
      contentType: "application/xml",
      lifetime: "90d",
      garbageCollection: 50,
    },
  },

  checks: {
    "appliance-reachable": {
      description:
        "Verify the OPNsense appliance is reachable and the API key is valid before executing mutating operations.",
      labels: ["live", "destructive"],
      appliesTo: [
        "api",
        "reboot",
        "set-tunable",
        "add-tunable",
        "tailscale-set",
        "tailscale-service",
        "service-control",
        "firmware-install",
        "firmware-audit",
        "alias-set",
        "alias-delete",
        "filter-rule-set",
        "filter-rule-delete",
      ],
      execute: async (context) => {
        try {
          const g = context.globalArgs;
          // opnsenseApi throws on a 401/403 JSON body; also require the
          // firmware status shape so an unrelated device does not pass.
          const r = await opnsenseApi("/core/firmware/status", g, {
            timeoutSeconds: 20,
          }) as Record<string, unknown>;
          if (
            !r || typeof r.product !== "object" || r.product === null ||
            !("product_version" in (r.product as Record<string, unknown>))
          ) {
            return {
              pass: false,
              errors: [
                "core/firmware/status answered without product information; this does not look like an OPNsense API.",
              ],
            };
          }
          return { pass: true };
        } catch (err) {
          return {
            pass: false,
            errors: [
              `OPNsense appliance not reachable or API credentials invalid: ${
                String(err)
              }`,
            ],
          };
        }
      },
    },
  },

  methods: {
    // =========================================================================
    // RAW API PASSTHROUGH — replaces MCP server entirely
    // =========================================================================

    api: {
      description:
        "Raw API passthrough — hit any OPNsense endpoint directly. Use for any operation not covered by a dedicated method. Path is relative to /api/ (e.g., 'tailscale/service/status').",
      arguments: z.object({
        path: z.string().describe(
          "API path after /api/ (e.g., 'core/firmware/status', 'tailscale/settings/get')",
        ),
        method: z.enum(["GET", "POST"]).default("GET").describe(
          "HTTP method — GET for reads, POST for writes/actions",
        ),
        body: z.record(z.string(), z.any()).optional().describe(
          "POST body as JSON object (not allowed with GET)",
        ),
      }).refine((a) => !(a.method === "GET" && a.body !== undefined), {
        message: "A GET request cannot carry a body; use method POST",
        path: ["body"],
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const path = args.path.startsWith("/") ? args.path : `/${args.path}`;

        const res = await opnsenseJson(path, g, {
          method: args.method,
          body: args.body,
        });
        context.logger.info("{method} /api{path} -> HTTP {status}", {
          method: args.method,
          path,
          status: res.status,
        });
        if (res.status < 200 || res.status > 299) {
          throw new OPNsenseHttpError(
            path,
            res.status,
            JSON.stringify(res.json),
          );
        }

        // Passthrough answers can carry secrets (plugin settings, keys);
        // store them redacted like every other API response.
        const handle = await context.writeResource(
          "api-response",
          sanitizeId(`api-call-${args.path}`),
          {
            path,
            method: args.method,
            response: redactSecretsDeep(res.json),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // SYSTEM
    // =========================================================================

    status: {
      description:
        "Get system status: firmware version, CPU/memory usage, uptime, gateway health, and PF state table size.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;

        const [firmware, gateways, activity, pfStates] = await Promise.all([
          opnsenseApi("/core/firmware/status", g) as Promise<
            Record<string, unknown>
          >,
          opnsenseApi("/routes/gateway/status", g) as Promise<
            Record<string, unknown>
          >,
          opnsenseApi("/diagnostics/activity/getActivity", g) as Promise<
            Record<string, unknown>
          >,
          opnsenseApi("/diagnostics/firewall/pf_states/0/1", g) as Promise<
            Record<string, unknown>
          >,
        ]);

        const product = firmware.product as Record<string, string> ?? {};
        const headers = (activity.headers as string[]) ?? [];

        const cpuLine = headers.find((h: string) => h.includes("CPU:")) ?? "";
        const memLine = headers.find((h: string) => h.includes("Mem:")) ?? "";
        const swapLine = headers.find((h: string) => h.includes("Swap:")) ??
          "";
        const uptimeLine =
          headers.find((h: string) => h.includes("load averages")) ?? "";

        const loadMatch = uptimeLine.match(/load averages:\s+([\d.,\s]+)/);
        const uptimeMatch = uptimeLine.match(/up\s+([\d+:]+)/);
        const memActive = memLine.match(/([\d.]+\w+)\s+Active/)?.[1] ??
          "unknown";
        const memFree = memLine.match(/([\d.]+\w+)\s+Free/)?.[1] ?? "unknown";
        const gwItems = (gateways.items as Array<Record<string, string>>) ?? [];

        const statusData = {
          hostname: product.product_name ?? "OPNsense",
          firmware: product.product_version ?? "unknown",
          series: product.product_series ?? "unknown",
          seriesTested: isTestedSeries(product.product_series ?? ""),
          cpuUsage: cpuLine,
          memoryActive: memActive,
          memoryFree: memFree,
          swap: swapLine,
          uptime: uptimeMatch?.[1] ?? "unknown",
          loadAverage: loadMatch?.[1]?.trim() ?? "unknown",
          pfStates: String(pfStates.current ?? "unknown"),
          pfStateLimit: String(pfStates.limit ?? "unknown"),
          gateways: gwItems.map((gw) => ({
            name: gw.name,
            address: gw.address,
            status: gw.status_translated ?? gw.status,
            loss: gw.loss,
            delay: gw.delay,
          })),
        };

        context.logger.info(
          "OPNsense {version} — {states}/{limit} PF states, {gwCount} gateways{untested}",
          {
            untested: statusData.seriesTested
              ? ""
              : ` (series not in tested list ${TESTED_SERIES.join(", ")})`,
            version: statusData.firmware,
            states: statusData.pfStates,
            limit: statusData.pfStateLimit,
            gwCount: gwItems.length,
          },
        );

        const handle = await context.writeResource(
          "status",
          "status-system",
          statusData,
        );
        return { dataHandles: [handle] };
      },
    },

    reboot: {
      description:
        "Reboot the OPNsense appliance. Network will drop for 60-90 seconds.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi("/core/system/reboot", g, {
          method: "POST",
          body: {},
        }) as Record<string, string>;

        context.logger.info("Reboot initiated: {status}", {
          status: result.status ?? "unknown",
        });

        const handle = await context.writeResource(
          "api-response",
          "api-reboot",
          {
            path: "/core/system/reboot",
            method: "POST",
            response: redactSecretsDeep(result),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // SERVICES
    // =========================================================================

    services: {
      description: "List all services with their running state.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi("/core/service/search", g) as Record<
          string,
          unknown
        >;
        const rows = (result.rows as Array<Record<string, unknown>>) ?? [];

        const handles = [];
        for (const svc of rows) {
          const data = {
            id: String(svc.id ?? ""),
            name: String(svc.name ?? ""),
            description: String(svc.description ?? ""),
            running: svc.running === 1 || svc.running === true,
            locked: svc.locked === 1 || svc.locked === true,
          };

          const handle = await context.writeResource(
            "service",
            sanitizeId(`service-${data.id || data.name}`),
            data,
          );
          handles.push(handle);
        }

        context.logger.info("Found {count} services", {
          count: handles.length,
        });
        return { dataHandles: handles };
      },
    },

    "service-control": {
      description:
        "Start, stop, or restart a service by name (e.g., 'unbound', 'dnsmasq', 'tailscale').",
      arguments: z.object({
        service: z.string().regex(NAME_RE).describe(
          "Service name (e.g., 'unbound', 'tailscale')",
        ),
        action: z.enum(["start", "stop", "restart", "status"]).describe(
          "Action to perform",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const opts = args.action === "status"
          ? { method: "GET" as const }
          : { method: "POST" as const, body: {} };

        const result = await opnsenseApi(
          `/core/service/${args.action}/${args.service}`,
          g,
          opts,
        ) as Record<string, unknown>;

        context.logger.info("Service {service}: {action} — {result}", {
          service: args.service,
          action: args.action,
          result: JSON.stringify(result),
        });

        const handle = await context.writeResource(
          "api-response",
          sanitizeId(`api-service-${args.service}-${args.action}`),
          {
            path: `/core/service/${args.action}/${args.service}`,
            method: opts.method,
            response: redactSecretsDeep(result),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // FIRMWARE & PLUGINS
    // =========================================================================

    "firmware-status": {
      description:
        "Check firmware version, pending updates, and list installed plugins.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;

        const [status, plugins] = await Promise.all([
          opnsenseApi("/core/firmware/status", g) as Promise<
            Record<string, unknown>
          >,
          opnsenseApi("/core/firmware/info", g) as Promise<
            Record<string, unknown>
          >,
        ]);

        const product = status.product as Record<string, string> ?? {};
        const pkgList = (plugins.package as Array<Record<string, string>>) ??
          [];

        const installedPlugins = pkgList
          .filter((p) => p.installed === "1")
          .map((p) => ({
            name: p.name ?? "",
            version: p.version ?? "",
            installed: true,
          }));

        const data = {
          currentVersion: product.product_version ?? "unknown",
          needsUpdate: status.needs_reboot === "1" ||
            (Number(status.updates ?? 0)) > 0,
          plugins: installedPlugins,
        };

        context.logger.info(
          "Firmware {version}, {pluginCount} plugins installed",
          {
            version: data.currentVersion,
            pluginCount: installedPlugins.length,
          },
        );

        const handle = await context.writeResource(
          "firmware",
          "firmware-system",
          data,
        );
        return { dataHandles: [handle] };
      },
    },

    "firmware-install": {
      description:
        "Install an OPNsense plugin by package name (e.g., 'os-tailscale').",
      arguments: z.object({
        package: z.string().regex(NAME_RE).describe(
          "Plugin package name (e.g., 'os-tailscale', 'os-realtek-re-kmod')",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi(
          `/core/firmware/install/${args.package}`,
          g,
          { method: "POST", body: {} },
        ) as Record<string, unknown>;

        context.logger.info("Plugin install {pkg}: {status}", {
          pkg: args.package,
          status: JSON.stringify(result),
        });

        const handle = await context.writeResource(
          "api-response",
          sanitizeId(`api-firmware-install-${args.package}`),
          {
            path: `/core/firmware/install/${args.package}`,
            method: "POST",
            response: redactSecretsDeep(result),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // NETWORK & INTERFACES
    // =========================================================================

    interfaces: {
      description:
        "List all network interfaces with traffic counters, MTU, link rate, hardware offloads, and error counts.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;

        const [overview, stats] = await Promise.all([
          opnsenseApi("/interfaces/overview/export", g) as Promise<
            Array<Record<string, unknown>>
          >,
          opnsenseApi("/diagnostics/traffic/interface", g) as Promise<
            Record<string, unknown>
          >,
        ]);

        const statsInterfaces = (stats.interfaces ?? {}) as Record<
          string,
          Record<string, unknown>
        >;
        const handles = [];

        for (const iface of overview) {
          const ifName =
            (iface.description ?? iface.identifier ?? "unknown") as string;
          const device =
            (iface.device ?? iface.identifier ?? "unknown") as string;
          // /diagnostics/traffic/interface keys its dict by the OPNsense
          // identifier (lan/wan/optN), NOT the device name or description.
          // Physical interfaces happened to match on description; VLAN
          // sub-interfaces (device vlan0.<tag>, identifier optN) missed both
          // lookups and reported a flat zero. Prefer the identifier.
          const identifier = (iface.identifier ?? "") as string;
          const ifStats = statsInterfaces[identifier.toLowerCase()] ??
            statsInterfaces[device.toLowerCase()] ??
            statsInterfaces[ifName.toLowerCase()] ?? {};

          const data = {
            name: ifName,
            device,
            macaddr: (iface.macaddr ?? "unknown") as string,
            mtu: Number(iface.mtu ?? ifStats.mtu ?? 0),
            linkRate: (ifStats["line rate"] ?? "unknown") as string,
            flags: (iface.flags ?? []) as string[],
            capabilities: (iface.capabilities ?? []) as string[],
            options: (iface.options ?? []) as string[],
            packetsReceived: Number(ifStats["packets received"] ?? 0),
            packetsSent: Number(ifStats["packets transmitted"] ?? 0),
            bytesReceived: Number(ifStats["bytes received"] ?? 0),
            bytesSent: Number(ifStats["bytes transmitted"] ?? 0),
            inputErrors: Number(ifStats["input errors"] ?? 0),
            outputErrors: Number(ifStats["output errors"] ?? 0),
            collisions: Number(ifStats.collisions ?? 0),
          };

          context.logger.info(
            "Interface {name} ({device}): {rx} rx / {tx} tx bytes",
            {
              name: ifName,
              device,
              rx: data.bytesReceived,
              tx: data.bytesSent,
            },
          );

          const uniqueKey = interfaceName(ifName, device);
          const handle = await context.writeResource(
            "interface",
            uniqueKey,
            data,
          );
          handles.push(handle);
        }

        return { dataHandles: handles };
      },
    },

    "gateway-status": {
      description:
        "Get gateway health with latency, packet loss, and dpinger metrics.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi("/routes/gateway/status", g) as Record<
          string,
          unknown
        >;
        const gwItems = (result.items as Array<Record<string, string>>) ?? [];

        const handles = [];
        for (const gw of gwItems) {
          const data = {
            name: gw.name ?? "",
            address: gw.address ?? "",
            status: gw.status_translated ?? gw.status ?? "unknown",
            loss: gw.loss ?? "~",
            delay: gw.delay ?? "~",
            stddev: gw.stddev ?? "~",
            interface: gw.interface ?? "",
          };

          context.logger.info(
            "Gateway {name}: {status} — delay {delay}, loss {loss}",
            {
              name: data.name,
              status: data.status,
              delay: data.delay,
              loss: data.loss,
            },
          );

          const handle = await context.writeResource(
            "gateway",
            sanitizeId(`gateway-${data.name}`),
            data,
          );
          handles.push(handle);
        }

        return { dataHandles: handles };
      },
    },

    "arp-table": {
      description:
        "List ARP table entries with MAC addresses, hostnames, and manufacturers.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi(
          "/diagnostics/interface/getArp",
          g,
        ) as Array<Record<string, string>>;

        const handles = [];
        for (const entry of result) {
          const data = {
            ip: entry.ip ?? "",
            mac: entry.mac ?? "",
            manufacturer: entry.manufacturer ?? "",
            interface: entry.intf ?? "",
            hostname: entry.hostname ?? "",
          };

          const handle = await context.writeResource(
            "arp-entry",
            arpName(data.ip, data.mac),
            data,
          );
          handles.push(handle);
        }

        context.logger.info("ARP table: {count} entries", {
          count: handles.length,
        });
        return { dataHandles: handles };
      },
    },

    "dhcp-leases": {
      description: "List active DHCP leases from dnsmasq.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi(
          "/dnsmasq/leases/search",
          g,
          { method: "GET" },
        ) as Record<string, unknown>;
        const rows = (result.rows as Array<Record<string, string>>) ?? [];

        const handles = [];
        for (const lease of rows) {
          const data = {
            address: lease.address ?? "",
            mac: lease.mac ?? lease.hwaddr ?? "",
            hostname: lease.hostname ?? lease.client ?? "",
            starts: lease.starts ?? "",
            ends: lease.ends ?? "",
            status: lease.state ?? lease.status ?? "active",
          };

          const handle = await context.writeResource(
            "dhcp-lease",
            dhcpName(data.address, data.mac),
            data,
          );
          handles.push(handle);
        }

        context.logger.info("DHCP leases: {count} active", {
          count: handles.length,
        });
        return { dataHandles: handles };
      },
    },

    // =========================================================================
    // FIREWALL
    // =========================================================================

    "firewall-states": {
      description: "Get PF firewall state table summary and statistics.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi(
          "/diagnostics/firewall/pf_statistics",
          g,
        ) as Record<string, unknown>;

        context.logger.info("PF statistics retrieved");

        const handle = await context.writeResource(
          "api-response",
          "api-pf-statistics",
          {
            path: "/diagnostics/firewall/pf_statistics",
            method: "GET",
            response: redactSecretsDeep(result),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // DNS
    // =========================================================================

    dns: {
      description:
        "Get Unbound DNS resolver statistics: query counts, cache hit rate, timeouts.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi(
          "/unbound/diagnostics/stats",
          g,
        ) as Record<string, unknown>;
        if (
          !result || typeof result.data !== "object" || result.data === null
        ) {
          throw new Error(
            "unbound/diagnostics/stats answered without a data object; is Unbound enabled and running?",
          );
        }
        const data = result.data as Record<
          string,
          Record<string, Record<string, string>>
        >;

        let totalQueries = 0;
        let cacheHits = 0;
        let cacheMisses = 0;
        let prefetches = 0;
        let timedOut = 0;
        let discardedTimeout = 0;

        for (const [threadName, thread] of Object.entries(data)) {
          if (!threadName.startsWith("thread")) continue;
          const num = thread.num as Record<string, string> | undefined;
          if (!num) continue;
          totalQueries += Number(num.queries ?? 0);
          cacheHits += Number(num.cachehits ?? 0);
          cacheMisses += Number(num.cachemiss ?? 0);
          prefetches += Number(num.prefetch ?? 0);
          timedOut += Number(num["queries_timed_out"] ?? 0);
          discardedTimeout += Number(num["queries_discard_timeout"] ?? 0);
        }

        const hitRate = totalQueries > 0
          ? Math.round((cacheHits / totalQueries) * 10000) / 100
          : 0;

        const dnsData = {
          totalQueries,
          cacheHits,
          cacheMisses,
          cacheHitRate: hitRate,
          prefetches,
          timedOut,
          discardedTimeout,
        };

        context.logger.info("DNS: {total} queries, {rate}% cache hit rate", {
          total: totalQueries,
          rate: hitRate,
        });

        const handle = await context.writeResource(
          "dns",
          "dns-unbound",
          dnsData,
        );
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // TUNABLES
    // =========================================================================

    tunables: {
      description:
        "List all system tunables (sysctls) with current and default values.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi("/core/tunables/get", g) as Record<
          string,
          unknown
        >;
        const items =
          ((result.sysctl as Record<string, unknown>)?.item ?? {}) as Record<
            string,
            Record<string, string>
          >;

        const handles = [];
        for (const [_id, item] of Object.entries(items)) {
          const data = {
            tunable: item.tunable,
            value: item.value || item.default_value,
            defaultValue: item.default_value,
            description: item.descr,
            type: item.type || "w",
          };

          const key = sanitizeId(`tunable-${item.tunable}`);
          const handle = await context.writeResource("tunable", key, data);
          handles.push(handle);
        }

        context.logger.info("Found {count} tunables", {
          count: handles.length,
        });
        return { dataHandles: handles };
      },
    },

    "set-tunable": {
      description:
        "Set an existing system tunable value. Calls reconfigure after saving.",
      arguments: z.object({
        tunable: z.string().describe(
          "Sysctl name (e.g., net.inet.tcp.recvspace)",
        ),
        value: z.string().describe("New value to set"),
        description: z.string().optional().describe(
          "Description (defaults to existing)",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;

        const result = await opnsenseApi("/core/tunables/get", g) as Record<
          string,
          unknown
        >;
        const items =
          ((result.sysctl as Record<string, unknown>)?.item ?? {}) as Record<
            string,
            Record<string, string>
          >;

        let targetId = "";
        let existing: Record<string, string> = {
          tunable: args.tunable,
          descr: "",
          type: "w",
          value: "",
          default_value: "",
        };
        for (const [id, item] of Object.entries(items)) {
          if (item.tunable === args.tunable) {
            targetId = id;
            existing = item;
            break;
          }
        }

        if (!targetId) {
          throw new Error(
            `Tunable "${args.tunable}" not found. Use add-tunable to create new tunables.`,
          );
        }

        const payload = {
          sysctl: {
            tunable: args.tunable,
            value: args.value,
            descr: args.description ?? existing.descr,
            type: existing.type || "w",
          },
        };

        const setResult = await opnsenseApi(
          `/core/tunables/setItem/${targetId}`,
          g,
          { method: "POST", body: payload },
        ) as Record<string, string>;

        if (setResult.result !== "saved") {
          throw new Error(
            `Failed to set tunable: ${JSON.stringify(setResult)}`,
          );
        }

        await reconfigureOrThrow(
          g,
          "/core/tunables/reconfigure",
          `tunable ${args.tunable} was saved`,
        );

        context.logger.info("Set {tunable} = {value} (was: {old})", {
          tunable: args.tunable,
          value: args.value,
          old: existing.value || existing.default_value,
        });

        const data = {
          tunable: args.tunable,
          value: args.value,
          defaultValue: existing.default_value ?? "",
          description: args.description ?? existing.descr,
          type: existing.type || "w",
        };

        const handle = await context.writeResource(
          "tunable",
          sanitizeId(`tunable-${args.tunable}`),
          data,
        );
        return { dataHandles: [handle] };
      },
    },

    "add-tunable": {
      description:
        "Add a new system tunable. Use type 'w' for runtime sysctls, 't' for boot-time loader tunables.",
      arguments: z.object({
        tunable: z.string().describe(
          "Sysctl/loader name (e.g., if_re_load, hw.re.max_rx_mbuf_sz)",
        ),
        value: z.string().describe("Value to set"),
        description: z.string().default("").describe("Description"),
        type: z.enum(["w", "t"]).default("w").describe(
          "'w' = runtime sysctl, 't' = boot-time loader tunable",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;

        const payload = {
          sysctl: {
            tunable: args.tunable,
            value: args.value,
            descr: args.description,
            type: args.type,
          },
        };

        const result = await opnsenseApi("/core/tunables/addItem", g, {
          method: "POST",
          body: payload,
        }) as Record<string, string>;

        if (result.result !== "saved") {
          throw new Error(
            `Failed to add tunable: ${JSON.stringify(result)}`,
          );
        }

        await reconfigureOrThrow(
          g,
          "/core/tunables/reconfigure",
          `tunable ${args.tunable} was added`,
        );

        context.logger.info(
          "Added tunable {tunable} = {value} (type: {type})",
          {
            tunable: args.tunable,
            value: args.value,
            type: args.type,
          },
        );

        const data = {
          tunable: args.tunable,
          value: args.value,
          defaultValue: "",
          description: args.description,
          type: args.type,
        };

        const handle = await context.writeResource(
          "tunable",
          sanitizeId(`tunable-${args.tunable}`),
          data,
        );
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // TAILSCALE
    // =========================================================================

    "tailscale-get": {
      description:
        "Get Tailscale plugin configuration (tailscale/settings/get, stored with the pre-auth key redacted) and service status.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;

        const [settings, status] = await Promise.all([
          opnsenseApi("/tailscale/settings/get", g) as Promise<
            Record<string, unknown>
          >,
          optionalEndpoint<Record<string, unknown>>(
            opnsenseApi("/tailscale/service/status", g),
            { status: "not installed" },
          ),
        ]);

        context.logger.info("Tailscale config retrieved, service: {status}", {
          status: JSON.stringify(status),
        });

        // The settings carry the pre-auth key (authKey) when one is set;
        // store them redacted so the key never lands in the datastore.
        const handle = await context.writeResource(
          "api-response",
          "api-tailscale-config",
          {
            path: "/tailscale/settings/get",
            method: "GET",
            response: {
              settings: redactSecretsDeep(settings),
              serviceStatus: status,
            },
          },
        );
        return { dataHandles: [handle] };
      },
    },

    "tailscale-set": {
      description:
        "Configure Tailscale settings. Pass the settings object from tailscale-get, modified as needed.",
      arguments: z.object({
        settings: z.record(z.string(), z.any()).meta({ sensitive: true })
          .describe(
            "Tailscale settings object to save (may hold the pre-auth key; treated as sensitive)",
          ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;

        const result = await opnsenseApi("/tailscale/settings/set", g, {
          method: "POST",
          body: args.settings,
        }) as Record<string, unknown>;
        if (!isSaved(result)) {
          throw new Error(
            `Tailscale settings not saved: ${
              JSON.stringify(redactSecretsDeep(result))
            }`,
          );
        }

        // Apply configuration
        await reconfigureOrThrow(
          g,
          "/tailscale/service/reconfigure",
          "Tailscale settings were saved",
        );

        context.logger.info("Tailscale settings saved and reconfigured");

        const handle = await context.writeResource(
          "api-response",
          "api-tailscale-set",
          {
            path: "/tailscale/settings/set",
            method: "POST",
            response: redactSecretsDeep(result),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    "tailscale-service": {
      description: "Start, stop, or restart the Tailscale service.",
      arguments: z.object({
        action: z.enum(["start", "stop", "restart", "reconfigure", "status"])
          .describe("Service action"),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const opts = args.action === "status"
          ? { method: "GET" as const }
          : { method: "POST" as const, body: {} };

        const result = await opnsenseApi(
          `/tailscale/service/${args.action}`,
          g,
          opts,
        ) as Record<string, unknown>;

        context.logger.info("Tailscale {action}: {result}", {
          action: args.action,
          result: JSON.stringify(result),
        });

        const handle = await context.writeResource(
          "api-response",
          sanitizeId(`api-tailscale-${args.action}`),
          {
            path: `/tailscale/service/${args.action}`,
            method: opts.method,
            response: redactSecretsDeep(result),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // WIREGUARD
    // =========================================================================

    "wireguard-status": {
      description: "Get WireGuard tunnels, peers, and service status.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;

        const [general, status, show] = await Promise.all([
          optionalEndpoint<Record<string, unknown>>(
            opnsenseApi("/wireguard/general/get", g),
            {},
          ),
          optionalEndpoint<Record<string, unknown>>(
            opnsenseApi("/wireguard/service/status", g),
            { status: "not installed" },
          ),
          optionalEndpoint<Record<string, unknown>>(
            opnsenseApi("/wireguard/service/show", g),
            {},
          ),
        ]);

        context.logger.info("WireGuard status retrieved");

        const handle = await context.writeResource(
          "api-response",
          "api-wireguard-status",
          {
            path: "/wireguard",
            method: "GET",
            response: redactSecretsDeep({ general, status, show }),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // FIREWALL ALIASES & FILTER RULES
    // =========================================================================

    "alias-list": {
      description:
        "List firewall aliases (firewall/alias/searchItem). Read-only; writes one firewall-alias resource per alias.",
      arguments: z.object({
        searchPhrase: z.string().optional().describe(
          "Optional server-side search filter (matches name, description, content)",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi("/firewall/alias/searchItem", g, {
          // rowCount -1 asks the grid for every row (no paging).
          params: { rowCount: "-1", searchPhrase: args.searchPhrase ?? "" },
        }) as Record<string, unknown>;
        const rows = (result.rows as Array<Record<string, unknown>>) ?? [];
        const handles = [];
        for (const r of rows) {
          const name = String(r.name ?? r.uuid ?? "");
          handles.push(
            await context.writeResource(
              "firewall-alias",
              sanitizeId(`firewall-alias-${name}`),
              {
                uuid: String(r.uuid ?? ""),
                name,
                type: String(r.type ?? ""),
                enabled: String(r.enabled ?? "1") === "1",
                content: String(r.content ?? ""),
                description: String(r.description ?? ""),
                raw: r,
              },
            ),
          );
        }
        context.logger.info("{count} firewall aliases", { count: rows.length });
        return { dataHandles: handles };
      },
    },

    "alias-get": {
      description:
        "Get one firewall alias with every field and option list (firewall/alias/getItem/<uuid>). Read-only.",
      arguments: z.object({
        uuid: z.string().regex(UUID_RE).describe(
          "Alias UUID (from alias-list)",
        ),
      }),
      execute: async (args, context) => {
        const path = `/firewall/alias/getItem/${args.uuid}`;
        const result = await opnsenseApi(path, context.globalArgs);
        // URL-table aliases carry a password field.
        const handle = await context.writeResource(
          "api-response",
          sanitizeId(`api-alias-get-${args.uuid}`),
          { path, method: "GET", response: redactSecretsDeep(result) },
        );
        context.logger.info("alias {uuid} retrieved", { uuid: args.uuid });
        return { dataHandles: [handle] };
      },
    },

    "filter-rules-list": {
      description:
        "List firewall filter rules managed by the MVC filter API (firewall/filter/searchRule). On 26.1 this covers only the Automation rules; on 26.7 it covers rules migrated to the new rules page. Read-only.",
      arguments: z.object({
        searchPhrase: z.string().optional().describe(
          "Optional server-side search filter",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const result = await opnsenseApi("/firewall/filter/searchRule", g, {
          // rowCount -1 asks the grid for every row (no paging).
          params: { rowCount: "-1", searchPhrase: args.searchPhrase ?? "" },
        }) as Record<string, unknown>;
        const rows = (result.rows as Array<Record<string, unknown>>) ?? [];
        const str = (v: unknown) =>
          v === undefined || v === null ? "" : String(v);
        const handles = [];
        for (const r of rows) {
          const uuid = str(r.uuid);
          handles.push(
            await context.writeResource(
              "filter-rule",
              sanitizeId(`filter-rule-${uuid}`),
              {
                uuid,
                enabled: str(r.enabled) !== "0",
                sequence: str(r.sequence),
                action: str(r.action),
                interface: str(r.interface),
                direction: str(r.direction),
                protocol: str(r.protocol),
                source: [str(r.source_net), str(r.source_port)]
                  .filter((x) => x).join(":"),
                destination: [str(r.destination_net), str(r.destination_port)]
                  .filter((x) => x).join(":"),
                description: str(r.description),
                raw: r,
              },
            ),
          );
        }
        context.logger.info("{count} filter rules", { count: rows.length });
        return { dataHandles: handles };
      },
    },

    "alias-set": {
      description:
        "Add (no uuid) or update (uuid) a firewall alias, then firewall/alias/reconfigure. DRY-RUN BY DEFAULT: reports the planned calls and the current item. OPNsense has no rollback for alias changes, so a live run also requires acknowledgeNoRollback=true; the previous item is stored (secrets redacted) in the firewall-change resource for a manual revert. Any failure after the save is recorded with its outcome and raised.",
      arguments: z.object({
        uuid: z.string().regex(UUID_RE).optional().describe(
          "Alias UUID to update; omit to add a new alias",
        ),
        alias: z.record(z.string(), z.any()).describe(
          "Alias fields as the API expects them, e.g. { enabled: '1', name: 'example_hosts', type: 'host', content: '192.0.2.10\\n192.0.2.11', description: '...' }",
        ),
        dryRun: z.boolean().default(true).describe(
          "Plan only (default). Set false to write and reconfigure.",
        ),
        acknowledgeNoRollback: z.boolean().default(false).describe(
          "Required for a live run: confirms you accept that alias changes have no automatic revert",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const operation = args.uuid ? "set" : "add";
        if (!args.dryRun && !args.acknowledgeNoRollback) {
          throw new Error(
            "alias-set live run refused: OPNsense cannot roll back alias changes. Re-run with acknowledgeNoRollback=true after reviewing the dry-run.",
          );
        }
        const before = args.uuid
          ? await opnsenseApi(`/firewall/alias/getItem/${args.uuid}`, g)
          : undefined;
        const handle = await runAliasChange({
          g,
          context,
          operation,
          uuid: args.uuid,
          dryRun: args.dryRun,
          writePath: args.uuid
            ? `/firewall/alias/setItem/${args.uuid}`
            : "/firewall/alias/addItem",
          writeBody: { alias: args.alias },
          writeOk: isSaved,
          before,
          requested: args.alias,
          name: await changeName(
            "alias",
            args.uuid,
            String(args.alias.name ?? ""),
            args.alias,
          ),
        });
        context.logger.info("alias {op} {mode}", {
          op: operation,
          mode: args.dryRun ? "planned (dry-run)" : "applied",
        });
        return { dataHandles: [handle] };
      },
    },

    "alias-delete": {
      description:
        "Delete a firewall alias (firewall/alias/delItem/<uuid>), then firewall/alias/reconfigure. DRY-RUN BY DEFAULT. Aliases have no rollback API, so a live run requires confirm=true; the deleted item is stored (secrets redacted) in the firewall-change resource so it can be re-added. OPNsense refuses to delete an alias a rule still uses.",
      arguments: z.object({
        uuid: z.string().regex(UUID_RE).describe(
          "Alias UUID (from alias-list)",
        ),
        dryRun: z.boolean().default(true).describe(
          "Plan only (default). Set false to delete.",
        ),
        confirm: z.boolean().default(false).describe(
          "Required for a live run: confirms the delete, which has no automatic revert",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        if (!args.dryRun && !args.confirm) {
          throw new Error(
            "alias-delete live run refused: re-run with confirm=true after reviewing the dry-run (alias deletes have no automatic revert).",
          );
        }
        const before = await opnsenseApi(
          `/firewall/alias/getItem/${args.uuid}`,
          g,
        ) as Record<string, unknown>;
        if (!before || typeof before.alias !== "object") {
          // Already gone: the desired end state holds, so succeed and say so.
          const handle = await context.writeResource(
            "firewall-change",
            await changeName("alias", args.uuid, undefined, {}),
            {
              target: "alias",
              operation: "delete",
              uuid: args.uuid,
              dryRun: args.dryRun,
              applied: false,
              outcome: "absent",
              note: `No alias with uuid ${args.uuid}; nothing to delete.`,
              rollbackMode: "none",
              requested: {},
              steps: [],
            },
          );
          context.logger.info("alias {uuid} already absent", {
            uuid: args.uuid,
          });
          return { dataHandles: [handle] };
        }
        const handle = await runAliasChange({
          g,
          context,
          operation: "delete",
          uuid: args.uuid,
          dryRun: args.dryRun,
          writePath: `/firewall/alias/delItem/${args.uuid}`,
          writeBody: {},
          writeOk: isDeleted,
          before,
          requested: {},
          name: await changeName("alias", args.uuid, undefined, {}),
        });
        context.logger.info("alias delete {uuid} {mode}", {
          uuid: args.uuid,
          mode: args.dryRun ? "planned (dry-run)" : "applied",
        });
        return { dataHandles: [handle] };
      },
    },

    "filter-rule-set": {
      description:
        "Add (no uuid) or update (uuid) a firewall filter rule and apply it. DRY-RUN BY DEFAULT. A live run takes a filter savepoint first, applies with a 60-second rollback timer, probes the API, and cancels the rollback only if apply confirmed, the probe succeeds and the cancel can start within 50 seconds of the apply. " +
        "Every failure is recorded in firewall-change with an outcome (reverting, unknown, failed) and raised; an unconfirmable cancel is recorded as unknown with a verify-after-60-s note. A savepoint call that fails for any reason other than HTTP 404 aborts before any change. OPNsense 26.7 removed the savepoint/rollback API; on such releases a live run is refused unless allowWithoutRollback=true.",
      arguments: z.object({
        uuid: z.string().regex(UUID_RE).optional().describe(
          "Rule UUID to update; omit to add a new rule",
        ),
        rule: z.record(z.string(), z.any()).describe(
          "Rule fields as the API expects them, e.g. { enabled: '1', action: 'pass', interface: 'lan', direction: 'in', ipprotocol: 'inet', protocol: 'TCP', source_net: 'example_hosts', destination_net: 'any', destination_port: '443', description: '...' }",
        ),
        dryRun: z.boolean().default(true).describe(
          "Plan only (default). Set false to write and apply.",
        ),
        allowWithoutRollback: z.boolean().default(false).describe(
          "Permit a live run on releases without the savepoint/rollback API (26.7+). No automatic revert in that case.",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const operation = args.uuid ? "set" : "add";
        const before = args.uuid
          ? await opnsenseApi(`/firewall/filter/getRule/${args.uuid}`, g)
          : undefined;
        // Guard against duplicate rules on re-runs: an add whose description
        // already exists is refused and the existing uuid is reported.
        const desc = String(args.rule.description ?? "").trim();
        if (!args.uuid && desc !== "") {
          const found = await opnsenseApi("/firewall/filter/searchRule", g, {
            params: { rowCount: "-1", searchPhrase: desc },
          }) as Record<string, unknown>;
          const dup = ((found.rows as Array<Record<string, unknown>>) ?? [])
            .find((r) => String(r.description ?? "").trim() === desc);
          if (dup) {
            throw new Error(
              `A filter rule with description "${desc}" already exists (uuid ${dup.uuid}); pass uuid to update it instead of adding a duplicate.`,
            );
          }
        }
        const handle = await runFilterChange({
          g,
          context,
          operation,
          uuid: args.uuid,
          dryRun: args.dryRun,
          allowWithoutRollback: args.allowWithoutRollback,
          writePath: args.uuid
            ? `/firewall/filter/setRule/${args.uuid}`
            : "/firewall/filter/addRule",
          writeBody: { rule: args.rule },
          writeOk: isSaved,
          before,
          requested: args.rule,
          name: await changeName("rule", args.uuid, desc, args.rule),
        });
        context.logger.info("filter rule {op} {mode}", {
          op: operation,
          mode: args.dryRun ? "planned (dry-run)" : "applied",
        });
        return { dataHandles: [handle] };
      },
    },

    "filter-rule-delete": {
      description:
        "Delete a firewall filter rule (firewall/filter/delRule/<uuid>) through the same savepoint/apply/probe/cancel flow as filter-rule-set, so a delete that cuts off management reverts on its own. DRY-RUN BY DEFAULT; a live run requires confirm=true. The deleted rule is stored in the firewall-change resource. On 26.7+ (no rollback API) a live run also needs allowWithoutRollback=true.",
      arguments: z.object({
        uuid: z.string().regex(UUID_RE).describe(
          "Rule UUID (from filter-rules-list)",
        ),
        dryRun: z.boolean().default(true).describe(
          "Plan only (default). Set false to delete and apply.",
        ),
        confirm: z.boolean().default(false).describe(
          "Required for a live run: confirms the delete",
        ),
        allowWithoutRollback: z.boolean().default(false).describe(
          "Permit a live run on releases without the savepoint/rollback API (26.7+)",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        if (!args.dryRun && !args.confirm) {
          throw new Error(
            "filter-rule-delete live run refused: re-run with confirm=true after reviewing the dry-run.",
          );
        }
        const before = await opnsenseApi(
          `/firewall/filter/getRule/${args.uuid}`,
          g,
        ) as Record<string, unknown>;
        if (!before || typeof before.rule !== "object") {
          // Already gone: the desired end state holds, so succeed and say so.
          const handle = await context.writeResource(
            "firewall-change",
            await changeName("rule", args.uuid, undefined, {}),
            {
              target: "filter-rule",
              operation: "delete",
              uuid: args.uuid,
              dryRun: args.dryRun,
              applied: false,
              outcome: "absent",
              note: `No filter rule with uuid ${args.uuid}; nothing to delete.`,
              rollbackMode: "none",
              requested: {},
              steps: [],
            },
          );
          context.logger.info("filter rule {uuid} already absent", {
            uuid: args.uuid,
          });
          return { dataHandles: [handle] };
        }
        const handle = await runFilterChange({
          g,
          context,
          operation: "delete",
          uuid: args.uuid,
          dryRun: args.dryRun,
          allowWithoutRollback: args.allowWithoutRollback,
          writePath: `/firewall/filter/delRule/${args.uuid}`,
          writeBody: {},
          writeOk: isDeleted,
          before,
          requested: {},
          name: await changeName("rule", args.uuid, undefined, {}),
        });
        context.logger.info("filter rule delete {uuid} {mode}", {
          uuid: args.uuid,
          mode: args.dryRun ? "planned (dry-run)" : "applied",
        });
        return { dataHandles: [handle] };
      },
    },

    // =========================================================================
    // FIRMWARE CHANGELOG, AUDIT & CONFIG BACKUP (read-only)
    // =========================================================================

    "firmware-changelog": {
      description:
        "Fetch the release notes for one OPNsense version (POST core/firmware/changelog/<version>). Read-only; never starts an update.",
      arguments: z.object({
        version: z.string().regex(/^\d+\.\d+(\.\d+)?(_\d+)?$/).describe(
          "Version, e.g. '26.7.11'",
        ),
      }),
      execute: async (args, context) => {
        const r = await opnsenseApi(
          `/core/firmware/changelog/${args.version}`,
          context.globalArgs,
          { method: "POST", body: {} },
        ) as Record<string, string>;
        const html = r.html ?? "";
        const handle = await context.writeResource(
          "firmware-changelog",
          sanitizeId(`firmware-changelog-${args.version}`),
          {
            version: args.version,
            available: r.status === "ok" && html !== "",
            date: r.date ?? "",
            text: htmlToText(html),
            html,
          },
        );
        context.logger.info("Changelog {version}: {state}", {
          version: args.version,
          state: html ? "found" : "not available (run a firmware check first)",
        });
        return { dataHandles: [handle] };
      },
    },

    "firmware-audit": {
      description:
        "Run the package vulnerability audit (core/firmware/audit, i.e. pkg audit -F) and parse the findings. Refuses to start if a firmware job is already running. Read-only for configuration and packages; never upgrades.",
      arguments: z.object({
        timeoutSeconds: z.number().int().min(10).max(900).default(180)
          .describe("How long to wait for the audit to finish"),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const running = await opnsenseApi(
          "/core/firmware/running",
          g,
        ) as Record<
          string,
          string
        >;
        if (String(running.status ?? "").trim() !== "ready") {
          throw new Error(
            `Firmware subsystem is not idle (status: ${running.status}); not starting an audit.`,
          );
        }
        // Snapshot the log the previous firmware job left, before starting.
        const before = await opnsenseApi(
          "/core/firmware/upgradestatus",
          g,
        ) as Record<string, string>;
        const prior = before.log ?? "";
        await opnsenseApi("/core/firmware/audit", g, {
          method: "POST",
          body: {},
        });

        const deadline = Date.now() + args.timeoutSeconds * 1000;
        let log = "";
        let completed = false;
        // The firmware log persists between jobs. A log counts as this run's
        // once it has been seen in progress (no ***DONE*** yet) or differs
        // from the snapshot taken before starting; OPNsense's "Currently
        // running ... at <date>" header makes a new run's log differ. Until
        // then nothing from the log is stored, so the previous job's
        // findings are never reported as this run's: a run that never shows
        // a fresh log is stored with completed:false, logFromThisRun:false
        // and empty findings.
        let fresh = false;
        while (Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 2000));
          const st = await opnsenseApi(
            "/core/firmware/upgradestatus",
            g,
          ) as Record<string, string>;
          log = st.log ?? "";
          const done = log.includes("***DONE***");
          if (!done || log !== prior) fresh = true;
          if (fresh && done && log.includes("AUDIT SECURITY")) {
            completed = true;
            break;
          }
        }
        const parsed = parseAuditLog(fresh ? log : "");
        const handle = await context.writeResource(
          "firmware-audit",
          "firmware-audit-latest",
          fresh
            ? {
              completed,
              logFromThisRun: true,
              vulnerable: parsed.findings.length > 0 ||
                (parsed.problemCount ?? 0) > 0,
              problemCount: parsed.problemCount,
              packageCount: parsed.packageCount,
              findings: parsed.findings,
              log,
            }
            : {
              completed: false,
              logFromThisRun: false,
              vulnerable: null,
              problemCount: null,
              packageCount: null,
              findings: [],
              log: "",
            },
        );
        context.logger.info(
          "Audit {state}: {problems} problem(s) in {pkgs} package(s)",
          {
            state: completed
              ? "complete"
              : fresh
              ? "timed out (partial log)"
              : "timed out (no log from this run)",
            problems: parsed.problemCount ?? "?",
            pkgs: parsed.findings.length,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    "backup-list": {
      description:
        "List backup providers and the stored config.xml revisions (core/backup/providers, core/backup/backups/<host>). Read-only.",
      arguments: z.object({
        host: z.string().regex(/^[\w.-]+$/).default("this").describe(
          "Backup provider id; 'this' is the local firewall",
        ),
      }),
      execute: async (args, context) => {
        const g = context.globalArgs;
        const [prov, list] = await Promise.all([
          opnsenseApi("/core/backup/providers", g) as Promise<
            Record<string, unknown>
          >,
          opnsenseApi(`/core/backup/backups/${args.host}`, g) as Promise<
            Record<string, unknown>
          >,
        ]);
        const items = (list.items as Array<Record<string, unknown>>) ?? [];
        const handle = await context.writeResource(
          "config-backup-list",
          sanitizeId(`config-backup-list-${args.host}`),
          {
            host: args.host,
            providers: (prov.items as Record<string, unknown>) ?? {},
            backups: items.map((i) => ({
              id: String(i.id ?? ""),
              time: String(i.time ?? ""),
              timeIso: String(i.time_iso ?? ""),
              description: String(i.description ?? ""),
              username: String(i.username ?? ""),
              filesize: Number(i.filesize ?? 0),
            })),
          },
        );
        context.logger.info("{count} config revisions on {host}", {
          count: items.length,
          host: args.host,
        });
        return { dataHandles: [handle] };
      },
    },

    "backup-download": {
      description:
        "Download a config.xml revision (core/backup/download/<host>[/<backup>]; newest when no backup id is given), redact secret-bearing elements, and store it as a versioned config-xml file plus hashes for drift history. The unredacted XML is never stored. Read-only; no restore.",
      arguments: z.object({
        host: z.string().regex(/^[\w.-]+$/).default("this").describe(
          "Backup provider id; 'this' is the local firewall",
        ),
        backup: z.string().regex(/^config-[\w.]+\.xml$/).optional().describe(
          "Backup id from backup-list (e.g. 'config-1765700000.1234.xml'); omit for the newest",
        ),
      }),
      execute: async (args, context) => {
        const path = args.backup
          ? `/core/backup/download/${args.host}/${args.backup}`
          : `/core/backup/download/${args.host}`;
        const res = await opnsenseRequest(path, context.globalArgs, {
          timeoutSeconds: 60,
        });
        if (res.status !== 200 || !/<opnsense[\s>]/.test(res.body)) {
          throw new Error(
            `No config backup returned from ${path} (HTTP ${res.status})`,
          );
        }
        const red = redactConfigXml(res.body);
        const backupId = args.backup ?? "newest";
        const fileHandle = await context
          .createFileWriter("config-xml", sanitizeId(`config-xml-${args.host}`))
          .writeText(red.xml);
        const metaHandle = await context.writeResource(
          "config-backup",
          sanitizeId(`config-backup-${args.host}`),
          {
            host: args.host,
            backupId,
            sizeBytes: new TextEncoder().encode(res.body).length,
            sha256: await sha256Hex(res.body),
            redactedSha256: await sha256Hex(red.xml),
            redactedCount: red.redactedCount,
            redactedTags: red.redactedTags,
          },
        );
        context.logger.info(
          "Stored {backup} from {host}: {count} secret value(s) redacted",
          { backup: backupId, host: args.host, count: red.redactedCount },
        );
        return { dataHandles: [fileHandle, metaHandle] };
      },
    },

    // =========================================================================
    // SYNC
    // =========================================================================

    sync: {
      description:
        "Refresh all OPNsense state into resources: system status, interfaces, gateways, DHCP leases, and ARP table.",
      arguments: z.object({}),
      execute: async (_args, context) => {
        const g = context.globalArgs;

        // System status
        const [firmware, gateways, activity, pfStates] = await Promise.all([
          opnsenseApi("/core/firmware/status", g) as Promise<
            Record<string, unknown>
          >,
          opnsenseApi("/routes/gateway/status", g) as Promise<
            Record<string, unknown>
          >,
          opnsenseApi("/diagnostics/activity/getActivity", g) as Promise<
            Record<string, unknown>
          >,
          opnsenseApi("/diagnostics/firewall/pf_states/0/1", g) as Promise<
            Record<string, unknown>
          >,
        ]);

        const product = firmware.product as Record<string, string> ?? {};
        const headers = (activity.headers as string[]) ?? [];
        const cpuLine = headers.find((h: string) => h.includes("CPU:")) ?? "";
        const memLine = headers.find((h: string) => h.includes("Mem:")) ?? "";
        const swapLine = headers.find((h: string) => h.includes("Swap:")) ?? "";
        const uptimeLine =
          headers.find((h: string) => h.includes("load averages")) ?? "";
        const loadMatch = uptimeLine.match(/load averages:\s+([\d.,\s]+)/);
        const uptimeMatch = uptimeLine.match(/up\s+([\d+:]+)/);
        const memActive = memLine.match(/([\d.]+\w+)\s+Active/)?.[1] ??
          "unknown";
        const memFree = memLine.match(/([\d.]+\w+)\s+Free/)?.[1] ?? "unknown";
        const gwItems = (gateways.items as Array<Record<string, string>>) ?? [];

        const statusData = {
          hostname: product.product_name ?? "OPNsense",
          firmware: product.product_version ?? "unknown",
          series: product.product_series ?? "unknown",
          seriesTested: isTestedSeries(product.product_series ?? ""),
          cpuUsage: cpuLine,
          memoryActive: memActive,
          memoryFree: memFree,
          swap: swapLine,
          uptime: uptimeMatch?.[1] ?? "unknown",
          loadAverage: loadMatch?.[1]?.trim() ?? "unknown",
          pfStates: String(pfStates.current ?? "unknown"),
          pfStateLimit: String(pfStates.limit ?? "unknown"),
          gateways: gwItems.map((gw) => ({
            name: gw.name,
            address: gw.address,
            status: gw.status_translated ?? gw.status,
            loss: gw.loss,
            delay: gw.delay,
          })),
        };

        const handles = [];
        handles.push(
          await context.writeResource("status", "status-system", statusData),
        );

        // Gateways
        for (const gw of gwItems) {
          const data = {
            name: gw.name ?? "",
            address: gw.address ?? "",
            status: gw.status_translated ?? gw.status ?? "unknown",
            loss: gw.loss ?? "~",
            delay: gw.delay ?? "~",
            stddev: gw.stddev ?? "~",
            interface: gw.interface ?? "",
          };
          handles.push(
            await context.writeResource(
              "gateway",
              sanitizeId(`gateway-${data.name}`),
              data,
            ),
          );
        }

        // Interfaces
        const [overview, stats] = await Promise.all([
          opnsenseApi("/interfaces/overview/export", g) as Promise<
            Array<Record<string, unknown>>
          >,
          opnsenseApi("/diagnostics/traffic/interface", g) as Promise<
            Record<string, unknown>
          >,
        ]);
        const statsInterfaces = (stats.interfaces ?? {}) as Record<
          string,
          Record<string, unknown>
        >;
        for (const iface of overview) {
          const ifName =
            (iface.description ?? iface.identifier ?? "unknown") as string;
          const device =
            (iface.device ?? iface.identifier ?? "unknown") as string;
          // /diagnostics/traffic/interface keys its dict by the OPNsense
          // identifier (lan/wan/optN), NOT the device name or description.
          // Physical interfaces happened to match on description; VLAN
          // sub-interfaces (device vlan0.<tag>, identifier optN) missed both
          // lookups and reported a flat zero. Prefer the identifier.
          const identifier = (iface.identifier ?? "") as string;
          const ifStats = statsInterfaces[identifier.toLowerCase()] ??
            statsInterfaces[device.toLowerCase()] ??
            statsInterfaces[ifName.toLowerCase()] ?? {};
          const ifData = {
            name: ifName,
            device,
            macaddr: (iface.macaddr ?? "unknown") as string,
            mtu: Number(iface.mtu ?? ifStats.mtu ?? 0),
            linkRate: (ifStats["line rate"] ?? "unknown") as string,
            flags: (iface.flags ?? []) as string[],
            capabilities: (iface.capabilities ?? []) as string[],
            options: (iface.options ?? []) as string[],
            packetsReceived: Number(ifStats["packets received"] ?? 0),
            packetsSent: Number(ifStats["packets transmitted"] ?? 0),
            bytesReceived: Number(ifStats["bytes received"] ?? 0),
            bytesSent: Number(ifStats["bytes transmitted"] ?? 0),
            inputErrors: Number(ifStats["input errors"] ?? 0),
            outputErrors: Number(ifStats["output errors"] ?? 0),
            collisions: Number(ifStats.collisions ?? 0),
          };
          handles.push(
            await context.writeResource(
              "interface",
              interfaceName(ifName, device),
              ifData,
            ),
          );
        }

        // DHCP leases
        try {
          const leaseResult = await opnsenseApi(
            "/dnsmasq/leases/search",
            g,
          ) as Record<string, unknown>;
          const rows = (leaseResult.rows as Array<Record<string, string>>) ??
            [];
          for (const lease of rows) {
            const leaseData = {
              address: lease.address ?? "",
              mac: lease.mac ?? lease.hwaddr ?? "",
              hostname: lease.hostname ?? lease.client ?? "",
              starts: lease.starts ?? "",
              ends: lease.ends ?? "",
              status: lease.state ?? lease.status ?? "active",
            };
            handles.push(
              await context.writeResource(
                "dhcp-lease",
                dhcpName(leaseData.address, leaseData.mac),
                leaseData,
              ),
            );
          }
        } catch (err) {
          // Only a missing endpoint is tolerated; auth, server and transport
          // errors fail the sync like every other call.
          if (!(err instanceof OPNsenseHttpError && err.status === 404)) {
            throw err;
          }
          context.logger.info(
            "DHCP leases not available (dnsmasq/leases/search returned HTTP 404)",
          );
        }

        // ARP table
        const arpResult = await opnsenseApi(
          "/diagnostics/interface/getArp",
          g,
        ) as Array<Record<string, string>>;
        for (const entry of arpResult) {
          const arpData = {
            ip: entry.ip ?? "",
            mac: entry.mac ?? "",
            manufacturer: entry.manufacturer ?? "",
            interface: entry.intf ?? "",
            hostname: entry.hostname ?? "",
          };
          handles.push(
            await context.writeResource(
              "arp-entry",
              arpName(arpData.ip, arpData.mac),
              arpData,
            ),
          );
        }

        context.logger.info(
          "Sync complete: {status} status, {gw} gateways, {if} interfaces, {arp} ARP entries",
          {
            status: "1",
            gw: gwItems.length,
            if: overview.length,
            arp: arpResult.length,
          },
        );

        return { dataHandles: handles };
      },
    },
  },
} satisfies ModelShape;

// Entry log for every method (and a warning when baseUrl is plain http://,
// which sends the API key and secret unencrypted), applied in one place so
// no method can be added without it.
for (const [name, m] of Object.entries(model.methods)) {
  const run = m.execute as (
    args: unknown,
    context: MethodContext,
  ) => Promise<{ dataHandles: unknown[] }>;
  (m as { execute: typeof run }).execute = (args, context) => {
    const target = displayBaseUrl(context.globalArgs.baseUrl);
    context.logger.info("opnsense {method} starting against {baseUrl}", {
      method: name,
      baseUrl: target,
    });
    if (isPlainHttp(context.globalArgs.baseUrl)) {
      context.logger.info(
        "WARNING: baseUrl {baseUrl} is plain http://; the API key and secret travel unencrypted. Use https://.",
        { baseUrl: target },
      );
    }
    return run(args, context);
  };
}
