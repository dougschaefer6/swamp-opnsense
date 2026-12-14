import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import { stub } from "jsr:@std/testing@1.0.16/mock";
import { arpName, dhcpName, isCancelOk, model } from "./firewall.ts";
import { buildCurlArgs, displayBaseUrl, opnsenseRequest } from "./_client.ts";

/** Fake context that records writes; any network call would need curl. */
function fakeContext() {
  const writes: Array<{ spec: string; name: string; data: unknown }> = [];
  // rollback-window records are kept apart so writes[n] stays the n-th
  // firewall-change / resource write.
  const windows: Array<{ spec: string; name: string; data: unknown }> = [];
  const logs: string[] = [];
  return {
    writes,
    windows,
    logs,
    ctx: {
      globalArgs: {
        apiKey: "k",
        apiSecret: "fake-s3cr3t",
        // Unroutable TEST-NET address: a test that reaches the network fails.
        baseUrl: "https://192.0.2.1",
        verifySsl: false,
      },
      logger: {
        info: (msg: string, props?: Record<string, unknown>) =>
          void logs.push(
            msg.replace(/\{(\w+)\}/g, (_m, k) => String(props?.[k] ?? "")),
          ),
      },
      writeResource: (spec: string, name: string, data: unknown) => {
        (spec === "rollback-window" ? windows : writes).push({
          spec,
          name,
          data,
        });
        return Promise.resolve({ name });
      },
      readResource: (name: string) => {
        const hit = [...writes, ...windows].filter((w) => w.name === name)
          .at(-1);
        return Promise.resolve(
          (hit?.data as Record<string, unknown> | undefined) ?? null,
        );
      },
      createFileWriter: () => ({
        writeText: (_text: string) => Promise.resolve({}),
      }),
    },
  };
}

Deno.test("model declares the new read and write methods", () => {
  for (
    const m of [
      "alias-list",
      "alias-get",
      "filter-rules-list",
      "alias-set",
      "filter-rule-set",
      "firmware-changelog",
      "firmware-audit",
      "backup-list",
      "backup-download",
    ]
  ) assert(m in model.methods, m);
  assertEquals(model.upgrades.at(-1)?.toVersion, model.version);
});

Deno.test("write methods default to dry-run", () => {
  const ruleArgs = model.methods["filter-rule-set"].arguments.parse({
    rule: { action: "pass" },
  });
  assertEquals(ruleArgs.dryRun, true);
  assertEquals(ruleArgs.allowWithoutRollback, false);
  const aliasArgs = model.methods["alias-set"].arguments.parse({
    alias: { name: "x" },
  });
  assertEquals(aliasArgs.dryRun, true);
  assertEquals(aliasArgs.acknowledgeNoRollback, false);
});

Deno.test("filter-rule-set dry-run plans the savepoint flow without API calls", async () => {
  const { ctx, writes } = fakeContext();
  const args = model.methods["filter-rule-set"].arguments.parse({
    rule: { action: "pass" },
  });
  await model.methods["filter-rule-set"].execute(args, ctx);
  assertEquals(writes.length, 1);
  const change = writes[0].data as Record<string, unknown>;
  assertEquals(change.dryRun, true);
  assertEquals(change.applied, false);
  const paths = (change.steps as Array<{ path: string }>).map((s) => s.path);
  assertEquals(paths, [
    "/firewall/filter/savepoint",
    "/firewall/filter/addRule",
    "/firewall/filter/apply/<revision>",
    "/core/firmware/running",
    "/firewall/filter/cancelRollback/<revision>",
  ]);
});

Deno.test("alias-set live run without acknowledgement is refused before any write", async () => {
  const { ctx, writes } = fakeContext();
  const args = model.methods["alias-set"].arguments.parse({
    alias: { name: "x" },
    dryRun: false,
  });
  await assertRejects(
    () => model.methods["alias-set"].execute(args, ctx),
    Error,
    "acknowledgeNoRollback",
  );
  assertEquals(writes.length, 0);
});

Deno.test("argument validation rejects path injection", () => {
  assert(
    !model.methods["backup-download"].arguments.safeParse({
      backup: "../../etc/passwd",
    }).success,
  );
  assert(
    !model.methods["alias-get"].arguments.safeParse({ uuid: "x/../y" })
      .success,
  );
  assert(
    !model.methods["firmware-changelog"].arguments.safeParse({
      version: "26.7;reboot",
    }).success,
  );
});

// ---------------------------------------------------------------------------
// Live-path tests against a fake appliance: Deno.Command is replaced so the
// curl client talks to an in-memory route table instead of the network.
// ---------------------------------------------------------------------------

type Route = (method: string) => { status: number; body: string };

/** One recorded curl invocation: argv and the config text fed on stdin. */
interface CurlCall {
  path: string;
  args: string[];
  stdin: string;
}

function withFakeCurl(
  routes: Record<string, Route>,
  fn: (calls: string[], detail: CurlCall[]) => Promise<void>,
): Promise<void> {
  const calls: string[] = [];
  const detail: CurlCall[] = [];
  // stub() invokes the fake as a function (the wrapper itself is what `new`
  // constructs), so the fake is a factory returning the command object.
  const fakeCommand = (_cmd: string, opts: { args: string[] }) => ({
    spawn() {
      const args = opts.args;
      const url = new URL(args[args.length - 1]);
      const method = args.includes("POST") ? "POST" : "GET";
      const path = url.pathname.replace(/^\/api/, "");
      calls.push(`${method} ${path}`);
      const rec: CurlCall = { path, args: [...args], stdin: "" };
      detail.push(rec);
      const route = routes[path];
      const res = route ? route(method) : { status: 404, body: "{}" };
      const dec = new TextDecoder();
      return {
        stdin: new WritableStream<Uint8Array>({
          write(chunk) {
            rec.stdin += dec.decode(chunk);
          },
        }),
        output: () =>
          Promise.resolve(
            res.status < 0
              // A negative status simulates curl itself failing (timeout).
              ? {
                success: false,
                code: 28,
                stdout: new Uint8Array(),
                stderr: new TextEncoder().encode(
                  "curl: (28) Operation timed out after 25001 milliseconds with 0 bytes received",
                ),
              }
              : {
                success: true,
                code: 0,
                stdout: new TextEncoder().encode(`${res.body}\n${res.status}`),
                stderr: new Uint8Array(),
              },
          ),
      };
    },
  });
  // Deno.Command is a getter-only property on Deno 2.8; stub() redefines it
  // and restore() puts the original descriptor back.
  // deno-lint-ignore no-explicit-any
  const commandStub = stub(Deno, "Command", fakeCommand as any);
  return fn(calls, detail).finally(() => commandStub.restore());
}

/** Value of `--max-time` in a recorded curl argv, or undefined. */
function maxTime(c: CurlCall | undefined): number | undefined {
  if (!c) return undefined;
  const i = c.args.indexOf("--max-time");
  return i >= 0 ? Number(c.args[i + 1]) : undefined;
}

const json = (o: unknown) => () => ({ status: 200, body: JSON.stringify(o) });

Deno.test("filter-rule-set live on 26.1: savepoint, add, apply with revision, probe, cancelRollback", async () => {
  await withFakeCurl({
    "/firewall/filter/savepoint": json({ status: "ok", revision: "1765.5" }),
    "/firewall/filter/addRule": json({ result: "saved", uuid: "u" }),
    "/firewall/filter/apply/1765.5": json({ status: "OK" }),
    "/core/firmware/running": json({ status: "ready" }),
    "/firewall/filter/cancelRollback/1765.5": json({ status: "\n\n" }),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    const args = model.methods["filter-rule-set"].arguments.parse({
      rule: { action: "pass" },
      dryRun: false,
    });
    await model.methods["filter-rule-set"].execute(args, ctx);
    assertEquals(calls, [
      "POST /firewall/filter/savepoint",
      "POST /firewall/filter/addRule",
      "POST /firewall/filter/apply/1765.5",
      "GET /core/firmware/running",
      "POST /firewall/filter/cancelRollback/1765.5",
    ]);
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.applied, true);
    assertEquals(change.rollbackMode, "savepoint");
    assert(
      (change.steps as Array<{ ok: boolean }>).every((st) => st.ok),
      "every live step ok",
    );
  });
});

Deno.test("filter-rule-set live: failed probe leaves the rollback timer running", async () => {
  await withFakeCurl({
    "/firewall/filter/savepoint": json({ status: "ok", revision: "9" }),
    "/firewall/filter/addRule": json({ result: "saved" }),
    "/firewall/filter/apply/9": json({ status: "OK" }),
    "/core/firmware/running": () => ({ status: 0, body: "" }),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    const args = model.methods["filter-rule-set"].arguments.parse({
      rule: { action: "block" },
      dryRun: false,
    });
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(args, ctx),
      Error,
      "rollback timer should restore revision 9",
    );
    assert(!calls.some((c) => c.includes("cancelRollback")));
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.outcome, "reverting");
    // The timer may never have armed (single global flock), so not "false".
    assertEquals(change.applied, null);
    assertStringIncludes(String(change.note), "Verify after 60 s");
  });
});

Deno.test("filter-rule-set live on 26.7 (no savepoint) is refused before any change", async () => {
  await withFakeCurl({}, async (calls) => {
    const { ctx, writes } = fakeContext();
    const args = model.methods["filter-rule-set"].arguments.parse({
      rule: { action: "pass" },
      dryRun: false,
    });
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(args, ctx),
      Error,
      "allowWithoutRollback",
    );
    assertEquals(calls, ["POST /firewall/filter/savepoint"]);
    assertEquals(writes.length, 1);
    assertEquals((writes[0].data as Record<string, unknown>).outcome, "failed");
  });
});

Deno.test("filter-rule-set live: validation failure is not applied", async () => {
  await withFakeCurl({
    "/firewall/filter/savepoint": json({ status: "ok", revision: "9" }),
    "/firewall/filter/addRule": json({
      result: "failed",
      validations: { "rule.action": "invalid" },
    }),
  }, async (calls) => {
    const { ctx } = fakeContext();
    const args = model.methods["filter-rule-set"].arguments.parse({
      rule: { action: "nope" },
      dryRun: false,
    });
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(args, ctx),
      Error,
      "not applied",
    );
    assert(!calls.some((c) => c.includes("apply")));
  });
});

Deno.test("firmware-audit refuses while a firmware job runs", async () => {
  await withFakeCurl({
    "/core/firmware/running": json({ status: "busy" }),
  }, async (calls) => {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods["firmware-audit"].execute(
          model.methods["firmware-audit"].arguments.parse({}),
          ctx,
        ),
      Error,
      "not idle",
    );
    assertEquals(calls, ["GET /core/firmware/running"]);
  });
});

Deno.test("backup-download stores only redacted XML", async () => {
  const xml =
    '<?xml version="1.0"?>\n<opnsense><user><password>SECRETHASH</password></user></opnsense>';
  await withFakeCurl({
    "/core/backup/download/this": () => ({ status: 200, body: xml }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    let stored = "";
    ctx.createFileWriter = () => ({
      writeText: (t: string) => {
        stored = t;
        return Promise.resolve({});
      },
    });
    await model.methods["backup-download"].execute(
      model.methods["backup-download"].arguments.parse({}),
      ctx,
    );
    assert(!stored.includes("SECRETHASH"));
    const meta = writes[0].data as Record<string, unknown>;
    assertEquals(meta.redactedCount, 1);
    assertEquals(meta.backupId, "newest");
  });
});

Deno.test("backup-download fails cleanly when no backup exists", async () => {
  await withFakeCurl({
    "/core/backup/download/this": () => ({ status: 200, body: "" }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () =>
        model.methods["backup-download"].execute(
          model.methods["backup-download"].arguments.parse({}),
          ctx,
        ),
      Error,
      "No config backup",
    );
    assertEquals(writes.length, 0);
  });
});

Deno.test("filter-rule-set refuses to add a duplicate described rule", async () => {
  await withFakeCurl({
    "/firewall/filter/searchRule": json({
      rows: [{ uuid: "abc", description: "lan https" }],
    }),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    const args = model.methods["filter-rule-set"].arguments.parse({
      rule: { action: "pass", description: "lan https" },
      dryRun: false,
    });
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(args, ctx),
      Error,
      "already exists (uuid abc)",
    );
    assertEquals(calls, ["GET /firewall/filter/searchRule"]);
    assertEquals(writes.length, 0);
  });
});

// ---------------------------------------------------------------------------
// Fail-closed cases of the savepoint/rollback flow and credential handling.
// ---------------------------------------------------------------------------

const ADD_RULE_ROUTES = {
  "/firewall/filter/savepoint": json({ status: "ok", revision: "77" }),
  "/firewall/filter/addRule": json({ result: "saved", uuid: "u" }),
};

function liveRuleArgs(extra: Record<string, unknown> = {}) {
  return model.methods["filter-rule-set"].arguments.parse({
    rule: { action: "pass" },
    dryRun: false,
    ...extra,
  });
}

Deno.test("filter-rule-set: apply without status ok never cancels the rollback", async () => {
  await withFakeCurl({
    ...ADD_RULE_ROUTES,
    "/firewall/filter/apply/77": json({ status: "error" }),
    "/core/firmware/running": json({ status: "ready" }),
    "/firewall/filter/cancelRollback/77": json({ status: "\n\n" }),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
      Error,
      "the rollback was not cancelled",
    );
    assert(!calls.some((c) => c.includes("cancelRollback")));
    assert(!calls.some((c) => c.includes("/core/firmware/running")));
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.applied, null);
    assertEquals(change.outcome, "unknown");
    const apply = (change.steps as Array<{ step: string; ok: boolean }>)
      .find((st) => st.step === "apply");
    assertEquals(apply?.ok, false);
  });
});

Deno.test("filter-rule-set: an apply that times out is reported, not cancelled", async () => {
  await withFakeCurl({
    ...ADD_RULE_ROUTES,
    "/firewall/filter/apply/77": () => ({ status: -1, body: "" }),
  }, async (calls, detail) => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
      Error,
      "restores revision 77",
    );
    assert(!calls.some((c) => c.includes("cancelRollback")));
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.applied, null);
    assertEquals(change.outcome, "unknown");
    // curl's exit code and message reach the record.
    assertStringIncludes(JSON.stringify(change.steps), "exited with code 28");
    assert(
      (maxTime(
        detail.find((d) => d.path.startsWith("/firewall/filter/apply")),
      ) ??
        0) > 0,
      "apply carries --max-time",
    );
  });
});

Deno.test("filter-rule-set: an empty cancelRollback status (the real failure shape) is recorded as unknown", async () => {
  await withFakeCurl({
    ...ADD_RULE_ROUTES,
    "/firewall/filter/apply/77": json({ status: "OK\n\n" }),
    "/core/firmware/running": json({ status: "ready" }),
    "/firewall/filter/cancelRollback/77": json({ status: "" }),
  }, async (calls, detail) => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
      Error,
      "Verify after 60 s",
    );
    assertEquals(calls.at(-1), "POST /firewall/filter/cancelRollback/77");
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.applied, null);
    assertEquals(change.outcome, "unknown");
    const cancel = detail.find((d) => d.path.includes("cancelRollback"));
    const t = maxTime(cancel) ?? 0;
    assert(t > 0 && t <= 10, `cancel --max-time ${t}`);
  });
});

Deno.test("filter-rule-set: no cancel once the 50 s deadline has passed", async () => {
  // The in-run deadline uses the monotonic clock.
  let now = 1_000_000;
  const clock = stub(performance, "now", () => now);
  try {
    await withFakeCurl({
      ...ADD_RULE_ROUTES,
      "/firewall/filter/apply/77": () => {
        now += 55_000; // a slow apply eats most of the 60 s window
        return { status: 200, body: JSON.stringify({ status: "OK" }) };
      },
      "/core/firmware/running": json({ status: "ready" }),
      "/firewall/filter/cancelRollback/77": json({ status: "\n\n" }),
    }, async (calls) => {
      const { ctx, writes } = fakeContext();
      await assertRejects(
        () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
        Error,
        "expected to be reverted",
      );
      assert(!calls.some((c) => c.includes("cancelRollback")));
      const change = writes[0].data as Record<string, unknown>;
      assertEquals(change.applied, null);
      assertEquals(change.outcome, "reverting");
      const cancel = (change.steps as Array<{ step: string; ok: boolean }>)
        .find((st) => st.step === "cancelRollback");
      assertEquals(cancel?.ok, false);
    });
  } finally {
    clock.restore();
  }
});

for (const status of [401, 403, 500]) {
  Deno.test(`filter-rule-set: savepoint HTTP ${status} aborts instead of claiming 26.7`, async () => {
    await withFakeCurl({
      "/firewall/filter/savepoint": () => ({ status, body: "{}" }),
    }, async (calls) => {
      const { ctx, writes } = fakeContext();
      const err = await assertRejects(
        () =>
          model.methods["filter-rule-set"].execute(
            liveRuleArgs({ allowWithoutRollback: true }),
            ctx,
          ),
        Error,
        `HTTP ${status}`,
      );
      assert(!err.message.includes("26.7"));
      // Even with allowWithoutRollback, nothing past the savepoint runs.
      assertEquals(calls, ["POST /firewall/filter/savepoint"]);
      const change = writes[0].data as Record<string, unknown>;
      assertEquals(change.outcome, "failed");
      assertEquals(change.applied, false);
    });
  });
}

Deno.test("filter-rule-set without rollback: failed probe is an error, rule recorded as applied", async () => {
  await withFakeCurl({
    "/firewall/filter/addRule": json({ result: "saved" }),
    "/firewall/filter/apply": json({ status: "OK" }),
    "/core/firmware/running": () => ({ status: 0, body: "" }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () =>
        model.methods["filter-rule-set"].execute(
          liveRuleArgs({ allowWithoutRollback: true }),
          ctx,
        ),
      Error,
      "no rollback timer",
    );
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.applied, true);
    assertEquals(change.rollbackMode, "unavailable");
  });
});

function liveAliasArgs() {
  return model.methods["alias-set"].arguments.parse({
    alias: { name: "example_hosts", type: "host", content: "192.0.2.10" },
    dryRun: false,
    acknowledgeNoRollback: true,
  });
}

Deno.test("alias-set: failed post-change probe is reported, not applied:true silently", async () => {
  await withFakeCurl({
    "/firewall/alias/addItem": json({ result: "saved", uuid: "a" }),
    "/firewall/alias/reconfigure": json({ status: "ok" }),
    "/core/firmware/running": () => ({ status: 0, body: "" }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods["alias-set"].execute(liveAliasArgs(), ctx),
      Error,
      "probe",
    );
    assertEquals(writes.length, 1);
    const change = writes[0].data as Record<string, unknown>;
    const probe = (change.steps as Array<{ step: string; ok: boolean }>)
      .find((st) => st.step === "probe");
    assertEquals(probe?.ok, false);
  });
});

Deno.test("alias-set: reconfigure without status ok is an error", async () => {
  await withFakeCurl({
    "/firewall/alias/addItem": json({ result: "saved", uuid: "a" }),
    "/firewall/alias/reconfigure": json({ status: "failed" }),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods["alias-set"].execute(liveAliasArgs(), ctx),
      Error,
      "did not report ok",
    );
    assert(!calls.some((c) => c.includes("/core/firmware/running")));
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.applied, null);
    assertEquals(change.outcome, "unknown");
  });
});

Deno.test("alias-set: live success records applied with every step ok", async () => {
  await withFakeCurl({
    "/firewall/alias/addItem": json({ result: "saved", uuid: "a" }),
    "/firewall/alias/reconfigure": json({ status: "ok" }),
    "/core/firmware/running": json({ status: "ready" }),
  }, async (_calls, detail) => {
    const { ctx, writes } = fakeContext();
    await model.methods["alias-set"].execute(liveAliasArgs(), ctx);
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.applied, true);
    const add = detail.find((d) => d.path === "/firewall/alias/addItem");
    assertStringIncludes(add?.stdin ?? "", "data-binary");
    assertStringIncludes(add?.stdin ?? "", "example_hosts");
  });
});

Deno.test("tailscale-get stores the settings with the pre-auth key redacted", async () => {
  await withFakeCurl({
    "/tailscale/settings/get": json({
      settings: {
        general: {
          enabled: "1",
          authKey: "tskey-auth-TESTONLY",
          loginServer: "",
        },
      },
    }),
    "/tailscale/service/status": json({ status: "running" }),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    await model.methods["tailscale-get"].execute({}, ctx);
    assert(calls.includes("GET /tailscale/settings/get"));
    const stored = JSON.stringify(writes[0].data);
    assert(!stored.includes("tskey-auth-TESTONLY"), stored);
    assertStringIncludes(stored, "[REDACTED]");
    assertEquals(
      (writes[0].data as Record<string, unknown>).path,
      "/tailscale/settings/get",
    );
  });
});

Deno.test("tailscale-set sends the body on stdin, never in argv, and records the real path", async () => {
  await withFakeCurl({
    "/tailscale/settings/set": json({ result: "saved" }),
    "/tailscale/service/reconfigure": json({ status: "ok" }),
  }, async (_calls, detail) => {
    const { ctx, writes } = fakeContext();
    await model.methods["tailscale-set"].execute({
      settings: { general: { authKey: "tskey-auth-TESTONLY" } },
    }, ctx);
    const set = detail.find((d) => d.path === "/tailscale/settings/set");
    assert(set);
    assert(!set.args.join(" ").includes("tskey-auth-TESTONLY"), "argv clean");
    assert(!set.args.includes("-d"));
    assertStringIncludes(set.stdin, "tskey-auth-TESTONLY");
    // Neither the API secret nor the body is ever on the command line.
    assert(
      !detail.some((d) => d.args.join(" ").includes("fake-s3cr3t")),
    );
    assertStringIncludes(set.stdin, "fake-s3cr3t");
    assertEquals(
      (writes[0].data as Record<string, unknown>).path,
      "/tailscale/settings/set",
    );
  });
});

Deno.test("baseUrl is required and must be an http(s) URL", () => {
  const schema = model.globalArguments;
  assert(!schema.safeParse({ apiKey: "k", apiSecret: "s" }).success);
  assert(
    !schema.safeParse({ apiKey: "k", apiSecret: "s", baseUrl: "192.0.2.1" })
      .success,
  );
  assert(
    schema.safeParse({
      apiKey: "k",
      apiSecret: "s",
      baseUrl: "https://192.0.2.1",
    }).success,
  );
});

Deno.test("pre-flight check covers every mutating method, firmware-install included", () => {
  const applies = model.checks["appliance-reachable"].appliesTo as string[];
  for (
    const m of [
      "reboot",
      "set-tunable",
      "add-tunable",
      "tailscale-set",
      "service-control",
      "firmware-install",
      "alias-set",
      "filter-rule-set",
    ]
  ) assert(applies.includes(m), m);
});

Deno.test("alias and rule resources are strict (no passthrough) and keep the row under raw", async () => {
  const aliasSchema = model.resources["firewall-alias"].schema;
  const row = {
    uuid: "u",
    name: "n",
    type: "host",
    enabled: true,
    content: "",
    description: "",
    raw: { extra: "x" },
  };
  const parsed = aliasSchema.parse({ ...row, stray: 1 }) as Record<
    string,
    unknown
  >;
  assert(!("stray" in parsed), "unknown keys are not passed through");
  await withFakeCurl({
    "/firewall/alias/searchItem": json({
      rows: [{ uuid: "u", name: "example_hosts", type: "host", counters: 3 }],
    }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await model.methods["alias-list"].execute({}, ctx);
    const data = writes[0].data as Record<string, unknown>;
    assert(!("counters" in data));
    assertEquals((data.raw as Record<string, unknown>).counters, 3);
    aliasSchema.parse(data);
  });
});

// ---------------------------------------------------------------------------
// Re-gate fixes: real 26.1 response shapes, HTTP status checking, deletes,
// naming, redaction, logging and TLS options.
// ---------------------------------------------------------------------------

/** OPNsense's real answer to a bad API key. */
const AUTH_FAILED = () => ({
  status: 401,
  body: JSON.stringify({ status: 401, message: "Authentication Failed" }),
});
/** OPNsense's real answer to a key without the needed privilege. */
const FORBIDDEN = () => ({
  status: 403,
  body: JSON.stringify({ status: 403, message: "Forbidden" }),
});

Deno.test("isCancelOk follows the 26.1 configd contract: success \\n\\n, failure exactly empty", () => {
  assert(isCancelOk(200, { status: "\n\n" }));
  assert(!isCancelOk(200, { status: "" }));
  assert(!isCancelOk(200, { status: "Execute error" }));
  assert(!isCancelOk(200, { status: "OK" }));
  assert(!isCancelOk(200, {}));
  assert(!isCancelOk(401, { status: 401, message: "Authentication Failed" }));
  assert(!isCancelOk(500, { status: "" }));
});

Deno.test("filter-rule-set on 26.1: a successful cancel records outcome applied", async () => {
  await withFakeCurl({
    ...ADD_RULE_ROUTES,
    "/firewall/filter/apply/77": json({ status: "OK\n\n" }),
    "/core/firmware/running": json({ status: "ready" }),
    "/firewall/filter/cancelRollback/77": json({ status: "\n\n" }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx);
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.applied, true);
    assertEquals(change.outcome, "applied");
  });
});

for (
  const [label, route] of [
    ["401 JSON body", AUTH_FAILED],
    ["transport drop", () => ({ status: -1, body: "" })],
  ] as const
) {
  Deno.test(`filter-rule-set: cancel ${label} is recorded as unknown`, async () => {
    await withFakeCurl({
      ...ADD_RULE_ROUTES,
      "/firewall/filter/apply/77": json({ status: "OK" }),
      "/core/firmware/running": json({ status: "ready" }),
      "/firewall/filter/cancelRollback/77": route,
    }, async () => {
      const { ctx, writes } = fakeContext();
      await assertRejects(
        () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
        Error,
        "Verify after 60 s",
      );
      const change = writes[0].data as Record<string, unknown>;
      assertEquals(change.applied, null);
      assertEquals(change.outcome, "unknown");
    });
  });
}

Deno.test("filter-rule-set: addRule dropped in transit records a saved-but-unapplied change", async () => {
  await withFakeCurl({
    "/firewall/filter/savepoint": json({ status: "ok", revision: "77" }),
    "/firewall/filter/addRule": () => ({ status: -1, body: "" }),
  }, async (calls, detail) => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
      Error,
      "may be saved but not applied",
    );
    assert(!calls.some((c) => c.includes("/apply")));
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.outcome, "unknown");
    assertEquals(
      maxTime(detail.find((d) => d.path === "/firewall/filter/addRule")),
      30,
    );
  });
});

Deno.test("filter-rule-set: addRule rejected with 403 is failed, not applied", async () => {
  await withFakeCurl({
    "/firewall/filter/savepoint": json({ status: "ok", revision: "77" }),
    "/firewall/filter/addRule": FORBIDDEN,
  }, async () => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
      Error,
      "HTTP 403",
    );
    assertEquals((writes[0].data as Record<string, unknown>).outcome, "failed");
  });
});

const RULE_UUID = "00000000-0000-4000-8000-000000000001";
const ALIAS_UUID = "00000000-0000-4000-8000-000000000002";

Deno.test("filter-rule-delete: dry-run by default, confirm required, then the savepoint flow", async () => {
  const del = model.methods["filter-rule-delete"];
  const dry = del.arguments.parse({ uuid: RULE_UUID });
  assertEquals(dry.dryRun, true);
  assertEquals(dry.confirm, false);
  await withFakeCurl({
    [`/firewall/filter/getRule/${RULE_UUID}`]: json({
      rule: { description: "old rule" },
    }),
    "/firewall/filter/savepoint": json({ status: "ok", revision: "5" }),
    [`/firewall/filter/delRule/${RULE_UUID}`]: json({ result: "deleted" }),
    "/firewall/filter/apply/5": json({ status: "OK" }),
    "/core/firmware/running": json({ status: "ready" }),
    "/firewall/filter/cancelRollback/5": json({ status: "\n\n" }),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () =>
        del.execute(
          del.arguments.parse({ uuid: RULE_UUID, dryRun: false }),
          ctx,
        ),
      Error,
      "confirm=true",
    );
    assertEquals(calls.length, 0);
    await del.execute(dry, ctx);
    assertEquals(
      (writes[0].data as Record<string, unknown>).outcome,
      "planned",
    );
    assertEquals(calls, [`GET /firewall/filter/getRule/${RULE_UUID}`]);
    await del.execute(
      del.arguments.parse({ uuid: RULE_UUID, dryRun: false, confirm: true }),
      ctx,
    );
    assertEquals(calls.slice(1), [
      `GET /firewall/filter/getRule/${RULE_UUID}`,
      "POST /firewall/filter/savepoint",
      `POST /firewall/filter/delRule/${RULE_UUID}`,
      "POST /firewall/filter/apply/5",
      "GET /core/firmware/running",
      "POST /firewall/filter/cancelRollback/5",
    ]);
    const change = writes[1].data as Record<string, unknown>;
    assertEquals(change.operation, "delete");
    assertEquals(change.outcome, "applied");
    assertEquals(writes[1].name, `change-rule-${RULE_UUID}`);
  });
});

Deno.test("filter-rule-delete succeeds on an already-gone uuid", async () => {
  await withFakeCurl({
    [`/firewall/filter/getRule/${RULE_UUID}`]: json([]),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    const del = model.methods["filter-rule-delete"];
    await del.execute(
      del.arguments.parse({
        uuid: RULE_UUID,
        dryRun: false,
        confirm: true,
      }),
      ctx,
    );
    assertEquals(calls.length, 1);
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.outcome, "absent");
    assertStringIncludes(String(change.note), "nothing to delete");
  });
});

Deno.test("alias-delete: confirm required; live delete reconfigures and keeps the redacted item", async () => {
  await withFakeCurl({
    [`/firewall/alias/getItem/${ALIAS_UUID}`]: json({
      alias: { name: "example_urls", type: "urltable", password: "pw-x" },
    }),
    [`/firewall/alias/delItem/${ALIAS_UUID}`]: json({ result: "deleted" }),
    "/firewall/alias/reconfigure": json({ status: "ok" }),
    "/core/firmware/running": json({ status: "ready" }),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    const del = model.methods["alias-delete"];
    await assertRejects(
      () =>
        del.execute(
          del.arguments.parse({ uuid: ALIAS_UUID, dryRun: false }),
          ctx,
        ),
      Error,
      "confirm=true",
    );
    await del.execute(
      del.arguments.parse({ uuid: ALIAS_UUID, dryRun: false, confirm: true }),
      ctx,
    );
    assert(calls.includes(`POST /firewall/alias/delItem/${ALIAS_UUID}`));
    const change = writes[0].data as Record<string, unknown>;
    assertEquals(change.outcome, "applied");
    assertEquals(change.operation, "delete");
    assert(!JSON.stringify(change).includes("pw-x"), "before is redacted");
  });
});

Deno.test("alias-delete: OPNsense refusing an alias in use is reported as failed", async () => {
  await withFakeCurl({
    [`/firewall/alias/getItem/${ALIAS_UUID}`]: json({ alias: { name: "a" } }),
    [`/firewall/alias/delItem/${ALIAS_UUID}`]: json({
      result: "failed",
      message: "Alias in use",
    }),
  }, async (calls) => {
    const { ctx } = fakeContext();
    const del = model.methods["alias-delete"];
    await assertRejects(
      () =>
        del.execute(
          del.arguments.parse({
            uuid: ALIAS_UUID,
            dryRun: false,
            confirm: true,
          }),
          ctx,
        ),
      Error,
      "alias delete failed",
    );
    assert(!calls.some((c) => c.includes("reconfigure")));
  });
});

Deno.test("change names: distinct for description-less adds, never shared with resource specs", async () => {
  const { ctx, writes } = fakeContext();
  const set = model.methods["filter-rule-set"];
  await set.execute(set.arguments.parse({ rule: { action: "pass" } }), ctx);
  await set.execute(set.arguments.parse({ rule: { action: "block" } }), ctx);
  assert(writes[0].name !== writes[1].name);
  assert(writes[0].name.startsWith("change-rule-add-"));
  const alias = model.methods["alias-set"];
  await alias.execute(alias.arguments.parse({ alias: { name: "web" } }), ctx);
  assertEquals(writes[2].name, "change-alias-web");
});

const MUTATING_401: Array<[string, Record<string, unknown>, string]> = [
  ["reboot", {}, "/core/system/reboot"],
  [
    "service-control",
    { service: "unbound", action: "restart" },
    "/core/service/restart/unbound",
  ],
  [
    "firmware-install",
    { package: "os-example" },
    "/core/firmware/install/os-example",
  ],
  ["tailscale-set", { settings: { general: {} } }, "/tailscale/settings/set"],
  ["tailscale-service", { action: "restart" }, "/tailscale/service/restart"],
  [
    "api",
    { path: "core/system/reboot", method: "POST", body: {} },
    "/core/system/reboot",
  ],
];
for (const [method, input, path] of MUTATING_401) {
  Deno.test(`${method} fails on a 401 JSON body instead of storing it`, async () => {
    await withFakeCurl({ [path]: AUTH_FAILED }, async () => {
      const { ctx, writes } = fakeContext();
      const m = model.methods[method as keyof typeof model.methods];
      await assertRejects(
        () =>
          // deno-lint-ignore no-explicit-any
          (m.execute as any)(m.arguments.parse(input), ctx),
        Error,
        "HTTP 401: Authentication Failed",
      );
      assertEquals(writes.length, 0);
    });
  });
}

Deno.test("set-tunable and add-tunable fail when reconfigure is not ok", async () => {
  await withFakeCurl({
    "/core/tunables/get": json({
      sysctl: {
        item: { t1: { tunable: "net.example", value: "1", type: "w" } },
      },
    }),
    "/core/tunables/setItem/t1": json({ result: "saved" }),
    "/core/tunables/addItem": json({ result: "saved", uuid: "t2" }),
    "/core/tunables/reconfigure": json({ status: "failed" }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () =>
        model.methods["set-tunable"].execute(
          { tunable: "net.example", value: "2" },
          ctx,
        ),
      Error,
      "did not report ok",
    );
    await assertRejects(
      () =>
        model.methods["add-tunable"].execute(
          model.methods["add-tunable"].arguments.parse({
            tunable: "net.other",
            value: "1",
          }),
          ctx,
        ),
      Error,
      "did not report ok",
    );
    assertEquals(writes.length, 0);
  });
});

Deno.test("tailscale-set checks the save result and the reconfigure", async () => {
  await withFakeCurl({
    "/tailscale/settings/set": json({
      result: "failed",
      validations: { "settings.general.authKey": "invalid" },
    }),
  }, async (calls) => {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods["tailscale-set"].execute(
          { settings: { general: { authKey: "tskey-auth-TESTONLY" } } },
          ctx,
        ),
      Error,
      "not saved",
    );
    assert(!calls.some((c) => c.includes("reconfigure")));
  });
  await withFakeCurl({
    "/tailscale/settings/set": json({ result: "saved" }),
    "/tailscale/service/reconfigure": json({ status: "failed" }),
  }, async () => {
    const { ctx } = fakeContext();
    await assertRejects(
      () => model.methods["tailscale-set"].execute({ settings: {} }, ctx),
      Error,
      "did not report ok",
    );
  });
  const schema = model.methods["tailscale-set"].arguments.shape.settings;
  assertEquals(
    (schema.meta() as Record<string, unknown> | undefined)?.sensitive,
    true,
  );
});

Deno.test("appliance-reachable fails on 401/403 and on a non-OPNsense answer", async () => {
  const check = model.checks["appliance-reachable"];
  for (const route of [AUTH_FAILED, FORBIDDEN, json({ hello: "world" })]) {
    await withFakeCurl({ "/core/firmware/status": route }, async () => {
      const { ctx } = fakeContext();
      const r = await check.execute(ctx);
      assertEquals(r.pass, false);
    });
  }
  await withFakeCurl({
    "/core/firmware/status": json({ product: { product_version: "26.1.5" } }),
  }, async () => {
    const { ctx } = fakeContext();
    assertEquals((await check.execute(ctx)).pass, true);
  });
  const applies = check.appliesTo as string[];
  for (
    const m of [
      "api",
      "tailscale-service",
      "firmware-audit",
      "alias-delete",
      "filter-rule-delete",
    ]
  ) assert(applies.includes(m), m);
});

Deno.test("a GET never carries a body (it would silently become a POST)", async () => {
  assert(
    !model.methods.api.arguments.safeParse({
      path: "core/firmware/status",
      method: "GET",
      body: { a: 1 },
    }).success,
  );
  await withFakeCurl({}, async (calls) => {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        opnsenseRequest("/core/firmware/status", ctx.globalArgs, {
          method: "GET",
          body: {},
        }),
      Error,
      "GET request cannot carry a body",
    );
    assertEquals(calls.length, 0);
  });
});

Deno.test("service and package names are validated before they reach a path", () => {
  assert(
    !model.methods["service-control"].arguments.safeParse({
      service: "unbound/../../core/system/reboot",
      action: "start",
    }).success,
  );
  assert(
    !model.methods["firmware-install"].arguments.safeParse({
      package: "os-x?y=1",
    }).success,
  );
  assert(
    model.methods["firmware-install"].arguments.safeParse({
      package: "os-realtek-re-kmod",
    }).success,
  );
});

Deno.test("every request carries -sS, --connect-timeout and a default --max-time", async () => {
  await withFakeCurl({
    "/diagnostics/firewall/pf_statistics": json({}),
  }, async (_calls, detail) => {
    const { ctx } = fakeContext();
    await model.methods["firewall-states"].execute({}, ctx);
    const a = detail[0].args;
    assert(a.includes("-sS"));
    assertEquals(a[a.indexOf("--connect-timeout") + 1], "10");
    assertEquals(maxTime(detail[0]), 60);
  });
});

Deno.test("curl failures report the exit code", async () => {
  await withFakeCurl({
    "/diagnostics/firewall/pf_statistics": () => ({ status: -1, body: "" }),
  }, async () => {
    const { ctx } = fakeContext();
    await assertRejects(
      () => model.methods["firewall-states"].execute({}, ctx),
      Error,
      "curl exited with code 28: curl: (28) Operation timed out",
    );
  });
});

Deno.test("TLS options: a CA bundle verifies, a pinned key is passed, -k only otherwise", () => {
  const base = {
    apiKey: "k",
    apiSecret: "s",
    baseUrl: "https://192.0.2.1",
    verifySsl: false,
  };
  const pin = "sha256//" + "A".repeat(43) + "=";
  const plain = buildCurlArgs("https://192.0.2.1/api/x", base, "GET", 5);
  assert(plain.includes("-k"));
  const ca = buildCurlArgs(
    "https://192.0.2.1/api/x",
    { ...base, caBundle: "/etc/ssl/example-ca.pem" },
    "GET",
    5,
  );
  assert(!ca.includes("-k"));
  assertEquals(ca[ca.indexOf("--cacert") + 1], "/etc/ssl/example-ca.pem");
  const pinned = buildCurlArgs(
    "https://192.0.2.1/api/x",
    { ...base, pinnedPublicKey: pin },
    "GET",
    5,
  );
  assertEquals(pinned[pinned.indexOf("--pinnedpubkey") + 1], pin);
  assert(
    model.globalArguments.safeParse({ ...base, pinnedPublicKey: pin }).success,
  );
  assert(
    !model.globalArguments.safeParse({ ...base, pinnedPublicKey: "abc" })
      .success,
  );
});

Deno.test("every method logs on entry; plain http:// baseUrl is warned about", async () => {
  await withFakeCurl({
    "/core/backup/providers": json({ items: {} }),
    "/core/backup/backups/this": json({ items: [] }),
  }, async () => {
    const { ctx, logs } = fakeContext();
    ctx.globalArgs.baseUrl = "http://192.0.2.1";
    await model.methods["backup-list"].execute(
      model.methods["backup-list"].arguments.parse({}),
      ctx,
    );
    assertStringIncludes(logs[0], "backup-list starting");
    assert(logs.some((l) => l.startsWith("WARNING") && l.includes("http://")));
  });
});

Deno.test("api passthrough stores redacted responses and logs the HTTP status", async () => {
  await withFakeCurl({
    "/tailscale/settings/get": json({
      settings: { general: { authKey: "tskey-auth-TESTONLY" } },
    }),
  }, async () => {
    const { ctx, writes, logs } = fakeContext();
    await model.methods.api.execute(
      model.methods.api.arguments.parse({ path: "tailscale/settings/get" }),
      ctx,
    );
    assert(!JSON.stringify(writes[0].data).includes("tskey-auth-TESTONLY"));
    assert(logs.some((l) => l.includes("-> HTTP 200")));
    assert(!logs.some((l) => l.includes("— OK")));
  });
});

Deno.test("alias-get stores the item with secrets redacted", async () => {
  await withFakeCurl({
    [`/firewall/alias/getItem/${ALIAS_UUID}`]: json({
      alias: { name: "example_urls", password: "pw-x" },
    }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await model.methods["alias-get"].execute({ uuid: ALIAS_UUID }, ctx);
    assert(!JSON.stringify(writes[0].data).includes("pw-x"));
  });
});

Deno.test("arp-table and dhcp-leases write the same instance names as sync", async () => {
  await withFakeCurl({
    "/diagnostics/interface/getArp": json([
      { ip: "192.0.2.20", mac: "00:00:5e:00:53:01", intf: "lan" },
    ]),
    "/dnsmasq/leases/search": json({
      rows: [{ address: "192.0.2.30", mac: "00:00:5e:00:53:02" }],
    }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await model.methods["arp-table"].execute({}, ctx);
    await model.methods["dhcp-leases"].execute({}, ctx);
    assertEquals(writes[0].name, arpName("192.0.2.20", "00:00:5e:00:53:01"));
    assertEquals(writes[0].name, "arp-192-0-2-20-00-00-5e-00-53-01");
    assertEquals(writes[1].name, dhcpName("192.0.2.30", ""));
    assertEquals(writes[1].name, "dhcp-192-0-2-30");
  });
});

// ---------------------------------------------------------------------------
// configd contract, failure records, rollback-window guard, plugin 404s.
// ---------------------------------------------------------------------------

Deno.test("an HTTP-200 write that is not saved records a failed change", async () => {
  await withFakeCurl({
    "/firewall/filter/savepoint": json({ status: "ok", revision: "77" }),
    "/firewall/filter/addRule": json({
      result: "failed",
      validations: { "rule.action": "invalid" },
    }),
    "/firewall/alias/addItem": json({ result: "failed" }),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
      Error,
      "not applied",
    );
    await assertRejects(
      () => model.methods["alias-set"].execute(liveAliasArgs(), ctx),
      Error,
      "alias add failed",
    );
    assertEquals(
      writes.map((w) => (w.data as Record<string, unknown>).outcome),
      ["failed", "failed"],
    );
    assert(
      !calls.some((c) => c.includes("apply") || c.includes("reconfigure")),
    );
  });
});

Deno.test("a live rule change is refused while a previous run's rollback window may be open", async () => {
  let now = 5_000_000;
  const clock = stub(Date, "now", () => now);
  try {
    await withFakeCurl({
      ...ADD_RULE_ROUTES,
      "/firewall/filter/apply/77": json({ status: "OK\n\n" }),
      "/core/firmware/running": () => ({ status: 0, body: "" }),
    }, async (calls) => {
      const { ctx, writes, windows } = fakeContext();
      // First run ends "reverting" (probe failed): its timer may be running.
      await assertRejects(
        () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
        Error,
        "should restore",
      );
      assertEquals(
        (windows.at(-1)?.data as Record<string, unknown>).outcome,
        "reverting",
      );
      const before = calls.length;
      now += 20_000;
      await assertRejects(
        () =>
          model.methods["filter-rule-set"].execute(
            liveRuleArgs({ rule: { action: "block" } }),
            ctx,
          ),
        Error,
        "rollback timer may still be running",
      );
      // Refused before any API call, and recorded as failed.
      assertEquals(calls.length, before);
      assertEquals(
        (writes.at(-1)?.data as Record<string, unknown>).outcome,
        "failed",
      );
      // Once the window has certainly closed, the next run proceeds.
      now += 100_000; // past the 115 s guard
      await assertRejects(
        () =>
          model.methods["filter-rule-set"].execute(
            liveRuleArgs({ rule: { action: "reject" } }),
            ctx,
          ),
        Error,
        "should restore",
      );
      assert(calls.length > before);
    });
  } finally {
    clock.restore();
  }
});

Deno.test("a confirmed (applied) previous run does not block the next one", async () => {
  await withFakeCurl({
    ...ADD_RULE_ROUTES,
    "/firewall/filter/apply/77": json({ status: "OK\n\n" }),
    "/core/firmware/running": json({ status: "ready" }),
    "/firewall/filter/cancelRollback/77": json({ status: "\n\n" }),
  }, async () => {
    const { ctx, writes, windows } = fakeContext();
    let now = 9_000_000;
    const clock = stub(Date, "now", () => now);
    try {
      await model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx);
      now += 6_000; // past the 5 s cooldown
      await model.methods["filter-rule-set"].execute(
        liveRuleArgs({ rule: { action: "block" } }),
        ctx,
      );
    } finally {
      clock.restore();
    }
    assertEquals(
      writes.map((w) => (w.data as Record<string, unknown>).outcome),
      ["applied", "applied"],
    );
    assertEquals(
      (windows.at(-1)?.data as Record<string, unknown>).outcome,
      "applied",
    );
  });
});

Deno.test("alias-delete succeeds on an already-gone uuid", async () => {
  await withFakeCurl({
    [`/firewall/alias/getItem/${ALIAS_UUID}`]: json([]),
  }, async (calls) => {
    const { ctx, writes } = fakeContext();
    const del = model.methods["alias-delete"];
    await del.execute(
      del.arguments.parse({ uuid: ALIAS_UUID, dryRun: false, confirm: true }),
      ctx,
    );
    assertEquals(calls.length, 1);
    assertEquals((writes[0].data as Record<string, unknown>).outcome, "absent");
  });
});

Deno.test("wireguard-status tolerates only a 404 (not installed); 401 fails", async () => {
  const notFound = () => ({
    status: 404,
    body: '{"errorMessage":"Endpoint not found"}',
  });
  await withFakeCurl({
    "/wireguard/general/get": notFound,
    "/wireguard/service/status": notFound,
    "/wireguard/service/show": notFound,
  }, async () => {
    const { ctx, writes } = fakeContext();
    await model.methods["wireguard-status"].execute({}, ctx);
    assertStringIncludes(JSON.stringify(writes[0].data), "not installed");
  });
  await withFakeCurl({
    "/wireguard/general/get": AUTH_FAILED,
    "/wireguard/service/status": json({ status: "running" }),
    "/wireguard/service/show": json({}),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods["wireguard-status"].execute({}, ctx),
      Error,
      "HTTP 401",
    );
    assertEquals(writes.length, 0);
  });
});

Deno.test("tailscale-get rethrows a 403 on the status call", async () => {
  await withFakeCurl({
    "/tailscale/settings/get": json({ settings: {} }),
    "/tailscale/service/status": FORBIDDEN,
  }, async () => {
    const { ctx } = fakeContext();
    await assertRejects(
      () => model.methods["tailscale-get"].execute({}, ctx),
      Error,
      "HTTP 403",
    );
  });
});

const SYNC_ROUTES = {
  "/core/firmware/status": json({ product: { product_version: "26.1.5" } }),
  "/routes/gateway/status": json({ items: [] }),
  "/diagnostics/activity/getActivity": json({ headers: [] }),
  "/diagnostics/firewall/pf_states/0/1": json({}),
  "/interfaces/overview/export": json([]),
  "/diagnostics/traffic/interface": json({ interfaces: {} }),
  "/diagnostics/interface/getArp": json([]),
};

Deno.test("sync tolerates a missing DHCP endpoint but not an auth failure", async () => {
  await withFakeCurl({
    ...SYNC_ROUTES,
    "/dnsmasq/leases/search": () => ({ status: 404, body: "{}" }),
  }, async () => {
    const { ctx, logs } = fakeContext();
    await model.methods.sync.execute({}, ctx);
    assert(logs.some((l) => l.includes("HTTP 404")));
  });
  await withFakeCurl({
    ...SYNC_ROUTES,
    "/dnsmasq/leases/search": AUTH_FAILED,
  }, async () => {
    const { ctx } = fakeContext();
    await assertRejects(
      () => model.methods.sync.execute({}, ctx),
      Error,
      "HTTP 401",
    );
  });
});

Deno.test("logged baseUrl drops userinfo and path", async () => {
  assertEquals(
    displayBaseUrl("https://user:pass@192.0.2.1:8443/ui"),
    "https://192.0.2.1:8443",
  );
  await withFakeCurl({
    "/diagnostics/firewall/pf_statistics": json({}),
  }, async () => {
    const { ctx, logs } = fakeContext();
    ctx.globalArgs.baseUrl = "https://user:pass@192.0.2.1";
    await model.methods["firewall-states"].execute({}, ctx);
    assert(!logs.join("\n").includes("pass@"));
  });
});

// ---------------------------------------------------------------------------
// Rollback-window guard edge cases (records seeded directly).
// ---------------------------------------------------------------------------

const T0 = 20_000_000;

/** Run one live rule change against a context pre-seeded with a record. */
async function guarded(
  record: Record<string, unknown> | null,
  nowMs: number,
  opts: { noReadResource?: boolean; windowWriteFails?: boolean } = {},
) {
  const clock = stub(Date, "now", () => nowMs);
  try {
    let result: {
      error?: Error;
      calls: string[];
      change?: Record<string, unknown>;
    } = {
      calls: [],
    };
    await withFakeCurl({
      ...ADD_RULE_ROUTES,
      "/firewall/filter/apply/77": json({ status: "OK\n\n" }),
      "/core/firmware/running": json({ status: "ready" }),
      "/firewall/filter/cancelRollback/77": json({ status: "\n\n" }),
    }, async (calls) => {
      const { ctx, writes, windows } = fakeContext();
      if (record) {
        windows.push({
          spec: "rollback-window",
          name: "rollback-window-filter",
          data: record,
        });
      }
      // deno-lint-ignore no-explicit-any
      const c = ctx as any;
      if (opts.noReadResource) delete c.readResource;
      if (opts.windowWriteFails) {
        const orig = c.writeResource;
        c.writeResource = (spec: string, name: string, data: unknown) =>
          spec === "rollback-window"
            ? Promise.reject(new Error("datastore unavailable"))
            : orig(spec, name, data);
      }
      try {
        await model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx);
      } catch (e) {
        result.error = e as Error;
      }
      result = {
        ...result,
        calls: [...calls],
        change: writes.at(-1)?.data as Record<string, unknown>,
      };
    });
    return result;
  } finally {
    clock.restore();
  }
}

const rec = (o: Record<string, unknown>) => ({
  changeName: "change-rule-prev",
  revision: "70",
  applyStartedAt: "",
  ...o,
});

Deno.test("guard: an in-progress record from a crashed run blocks, then expires", async () => {
  const crashed = rec({ outcome: "in-progress", applyStartedMs: T0 });
  const blocked = await guarded(crashed, T0 + 100_000);
  assertStringIncludes(String(blocked.error?.message), "in-progress");
  assertEquals(blocked.calls, []);
  assertEquals(blocked.change?.outcome, "failed");
  const later = await guarded(crashed, T0 + 116_000);
  assertEquals(later.error, undefined);
  assertEquals(later.change?.outcome, "applied");
});

Deno.test("guard: an unknown record blocks inside the window", async () => {
  const r = await guarded(
    rec({ outcome: "unknown", applyStartedMs: T0, endedMs: T0 + 30_000 }),
    T0 + 60_000,
  );
  assertStringIncludes(String(r.error?.message), "may still be running");
  assertEquals(r.calls, []);
});

Deno.test("guard: a future-timestamped record blocks instead of failing open", async () => {
  const r = await guarded(
    rec({ outcome: "reverting", applyStartedMs: T0 + 30_000 }),
    T0,
  );
  assertStringIncludes(String(r.error?.message), "refused");
  assertEquals(r.calls, []);
});

Deno.test("guard: boundary at 115 s", async () => {
  const r = rec({ outcome: "reverting", applyStartedMs: T0, endedMs: T0 });
  const inside = await guarded(r, T0 + 114_900);
  assert(inside.error, "114.9 s is still inside the guard");
  const at = await guarded(r, T0 + 115_000);
  assertEquals(at.error, undefined);
  const future = await guarded(r, T0 - 115_000);
  assertEquals(future.error, undefined, "-115 s is outside the bound");
});

Deno.test("guard: a short cooldown follows even an applied run", async () => {
  const r = rec({
    outcome: "applied",
    applyStartedMs: T0,
    endedMs: T0 + 10_000,
  });
  const soon = await guarded(r, T0 + 12_000);
  assertStringIncludes(String(soon.error?.message), "cancelled timer");
  assertEquals(soon.calls, []);
  const after = await guarded(r, T0 + 15_001);
  assertEquals(after.error, undefined);
});

Deno.test("guard: no readResource fails closed", async () => {
  const r = await guarded(null, T0, { noReadResource: true });
  assertStringIncludes(String(r.error?.message), "readResource");
  assertEquals(r.calls, []);
  assertEquals(r.change?.outcome, "failed");
});

Deno.test("guard: a failed pre-apply window write never applies", async () => {
  const r = await guarded(null, T0, { windowWriteFails: true });
  assertStringIncludes(String(r.error?.message), "apply was not sent");
  assert(!r.calls.some((c) => c.includes("/apply")));
  assertEquals(r.change?.outcome, "unknown");
  assertEquals(r.change?.applied, false);
});

Deno.test("baseUrl with user:password@ is rejected by the schema", () => {
  const base = { apiKey: "k", apiSecret: "s", verifySsl: false };
  assert(
    !model.globalArguments.safeParse({
      ...base,
      baseUrl: "https://user:pw@192.0.2.1",
    }).success,
  );
  assert(
    model.globalArguments.safeParse({ ...base, baseUrl: "https://192.0.2.1" })
      .success,
  );
});

Deno.test("instance names are spec-prefixed so specs never share a name", async () => {
  const xml = '<?xml version="1.0"?>\n<opnsense><system/></opnsense>';
  await withFakeCurl({
    "/core/backup/download/this": () => ({ status: 200, body: xml }),
    "/core/firmware/status": json({ product: { product_version: "26.1.5" } }),
    "/core/firmware/info": json({ package: [] }),
    "/unbound/diagnostics/stats": json({ data: {} }),
    "/core/service/search": json({
      rows: [{ id: "unbound", name: "unbound" }],
    }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    const files: string[] = [];
    // deno-lint-ignore no-explicit-any
    (ctx as any).createFileWriter = (_spec: string, name: string) => {
      files.push(name);
      return { writeText: () => Promise.resolve({}) };
    };
    await model.methods["backup-download"].execute(
      model.methods["backup-download"].arguments.parse({}),
      ctx,
    );
    await model.methods["firmware-status"].execute({}, ctx);
    await model.methods.dns.execute({}, ctx);
    await model.methods.services.execute({}, ctx);
    assertEquals(files, ["config-xml-this"]);
    const names = writes.map((w) => `${w.spec}:${w.name}`);
    assertEquals(names, [
      "config-backup:config-backup-this",
      "firmware:firmware-system",
      "dns:dns-unbound",
      "service:service-unbound",
    ]);
    for (const w of writes) assert(w.name.startsWith(w.spec), w.name);
  });
});

// ---------------------------------------------------------------------------
// Polish round: names, guard hint, dns shape, record-failure message, audit.
// ---------------------------------------------------------------------------

Deno.test("reboot stores its response as api-reboot", async () => {
  await withFakeCurl({
    "/core/system/reboot": json({ status: "ok" }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await model.methods.reboot.execute({}, ctx);
    assertEquals(writes[0].name, "api-reboot");
    assertEquals(writes[0].spec, "api-response");
  });
});

Deno.test("guard: a future-stamped record's hint waits until GUARD after that stamp", async () => {
  const r = await guarded(
    rec({ outcome: "reverting", applyStartedMs: T0 + 30_000 }),
    T0,
  );
  // age = -30 s, so the wait is 115 - (-30) = 145 s.
  assertStringIncludes(String(r.error?.message), "Re-run after 145 s");
});

Deno.test("dns fails clearly when the stats body has no data object", async () => {
  await withFakeCurl({
    "/unbound/diagnostics/stats": json({ status: "error" }),
  }, async () => {
    const { ctx, writes } = fakeContext();
    await assertRejects(
      () => model.methods.dns.execute({}, ctx),
      Error,
      "without a data object",
    );
    assertEquals(writes.length, 0);
  });
});

Deno.test("fail(): a failed record write keeps the original change error", async () => {
  await withFakeCurl({
    "/firewall/filter/savepoint": FORBIDDEN,
  }, async () => {
    const { ctx } = fakeContext();
    // deno-lint-ignore no-explicit-any
    (ctx as any).writeResource = () =>
      Promise.reject(new Error("datastore unavailable"));
    const err = await assertRejects(
      () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
      Error,
      "HTTP 403",
    );
    assertStringIncludes(err.message, "Recording this outcome");
    assertStringIncludes(err.message, "datastore unavailable");
  });
});

/** Drive firmware-audit with instant sleeps and a scripted upgradestatus. */
async function runAudit(logs: string[]) {
  let now = 30_000_000;
  const clock = stub(Date, "now", () => (now += 3_000));
  const sleep = stub(
    globalThis,
    "setTimeout",
    ((fn: () => void) => {
      fn();
      return 0;
    }) as unknown as typeof setTimeout,
  );
  let i = 0;
  try {
    let out: Record<string, unknown> = {};
    await withFakeCurl({
      "/core/firmware/running": json({ status: "ready" }),
      "/core/firmware/audit": json({ status: "ok" }),
      "/core/firmware/upgradestatus": () => ({
        status: 200,
        body: JSON.stringify({ log: logs[Math.min(i++, logs.length - 1)] }),
      }),
    }, async () => {
      const { ctx, writes } = fakeContext();
      await model.methods["firmware-audit"].execute(
        model.methods["firmware-audit"].arguments.parse({ timeoutSeconds: 30 }),
        ctx,
      );
      out = writes[0].data as Record<string, unknown>;
    });
    return out;
  } finally {
    sleep.restore();
    clock.restore();
  }
}

const auditLog = (date: string, body: string, done = true) =>
  "***GOT REQUEST TO AUDIT SECURITY***\n" +
  `Currently running OPNsense 26.1.5 at ${date}\n` +
  body + (done ? "\n***DONE***" : "");
const OLD_LOG = auditLog(
  "Mon Dec 14 09:00:00 UTC 2026",
  "example-pkg-1.0 is vulnerable:\n  Example advisory\n  CVE: CVE-2026-0001\n1 problem(s) in 1 installed package(s) found.",
);
const NEW_LOG = auditLog(
  "Mon Dec 14 17:00:00 UTC 2026",
  "0 problem(s) in 0 installed package(s) found.",
);

Deno.test("firmware-audit never reports the previous job's log as this run", async () => {
  // Snapshot, then the stale log is still shown once, then the new run.
  const r = await runAudit([
    OLD_LOG,
    OLD_LOG,
    auditLog("Mon Dec 14 17:00:00 UTC 2026", "Fetching", false),
    NEW_LOG,
  ]);
  assertEquals(r.completed, true);
  assertEquals(r.log, NEW_LOG);
  assertEquals(r.logFromThisRun, true);
  assertEquals(r.vulnerable, false);
});

Deno.test("firmware-audit that never sees a fresh log stores nulls, not the old findings", async () => {
  const stale = await runAudit([OLD_LOG]);
  assertEquals(stale.completed, false);
  assertEquals(stale.logFromThisRun, false);
  assertEquals(stale.vulnerable, null);
  assertEquals(stale.problemCount, null);
  assertEquals(stale.packageCount, null);
  assertEquals(stale.findings, []);
  assertEquals(stale.log, "");
  assert(model.resources["firmware-audit"].schema.safeParse(stale).success);
});

Deno.test("firmware-audit accepts a log that jumped old to new before the first poll", async () => {
  // Snapshot shows the old job; the very first poll already shows the new,
  // finished run (its header date differs), with no in-progress sighting.
  const r = await runAudit([OLD_LOG, NEW_LOG]);
  assertEquals(r.completed, true);
  assertEquals(r.logFromThisRun, true);
  assertEquals(r.log, NEW_LOG);
  assertEquals(r.problemCount, 0);
});

Deno.test("a failed record write after a successful change says the change IS applied", async () => {
  await withFakeCurl({
    "/firewall/alias/addItem": json({ result: "saved", uuid: "a" }),
    "/firewall/alias/reconfigure": json({ status: "ok" }),
    "/core/firmware/running": json({ status: "ready" }),
  }, async () => {
    const { ctx } = fakeContext();
    // deno-lint-ignore no-explicit-any
    (ctx as any).writeResource = () =>
      Promise.reject(new Error("datastore unavailable"));
    const err = await assertRejects(
      () => model.methods["alias-set"].execute(liveAliasArgs(), ctx),
      Error,
      "was applied on the appliance",
    );
    assertStringIncludes(err.message, "datastore unavailable");
  });
  await withFakeCurl({
    ...ADD_RULE_ROUTES,
    "/firewall/filter/apply/77": json({ status: "OK\n\n" }),
    "/core/firmware/running": json({ status: "ready" }),
    "/firewall/filter/cancelRollback/77": json({ status: "\n\n" }),
  }, async () => {
    const { ctx } = fakeContext();
    // deno-lint-ignore no-explicit-any
    const c = ctx as any;
    const orig = c.writeResource;
    c.writeResource = (spec: string, name: string, data: unknown) =>
      spec === "firewall-change" &&
        (data as Record<string, unknown>).outcome === "applied"
        ? Promise.reject(new Error("datastore unavailable"))
        : orig(spec, name, data);
    await assertRejects(
      () => model.methods["filter-rule-set"].execute(liveRuleArgs(), ctx),
      Error,
      "filter rule add was applied on the appliance",
    );
  });
});
