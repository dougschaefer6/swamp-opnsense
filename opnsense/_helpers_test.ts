import { assert, assertEquals } from "jsr:@std/assert@1.0.13";
import {
  htmlToText,
  isSensitiveTag,
  isTestedSeries,
  parseAuditLog,
  redactConfigXml,
  redactSecretsDeep,
  sha256Hex,
} from "./_helpers.ts";
import { buildCurlConfig } from "./_client.ts";

Deno.test("isSensitiveTag flags secret-bearing names and leaves others", () => {
  for (
    const t of [
      "password",
      "bcrypt-hash",
      "privkey",
      "prv",
      "pre-shared-key",
      "key",
      "authkey",
      "tlskey",
      "otp_seed",
      "community",
      "ldap_bindpw",
      "secret",
      "tls",
      "apikeys",
      "subscription",
      "KerberosKeytab",
    ]
  ) assert(isSensitiveTag(t), t);
  for (
    const t of [
      "hostname",
      "descr",
      "crt",
      "keymap",
      "interface",
      "if",
      "tls_type",
      "tlsmode",
    ]
  ) {
    assert(!isSensitiveTag(t), t);
  }
});

Deno.test("redactConfigXml replaces secret leaves and keeps structure", () => {
  const xml = `<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw</hostname>
    <user><name>root</name><password>$2y$10$abc</password></user>
    <apikeys><item><key>AAAA</key><secret>BBBB</secret></item></apikeys>
  </system>
  <cert><crt>PUBLIC</crt><prv><![CDATA[PRIVATE]]></prv></cert>
  <snmpd><rocommunity>public</rocommunity></snmpd>
  <empty><password/></empty><blank><psk></psk></blank>
</opnsense>`;
  const r = redactConfigXml(xml);
  assert(!r.xml.includes("$2y$10$abc"));
  assert(!r.xml.includes("AAAA"));
  assert(!r.xml.includes("BBBB"));
  assert(!r.xml.includes("PRIVATE"));
  assert(!r.xml.includes(">public<"));
  assert(r.xml.includes("<hostname>fw</hostname>"));
  assert(r.xml.includes("<crt>PUBLIC</crt>"));
  assert(r.xml.includes("<password/>"));
  assert(r.xml.includes("<psk></psk>"));
  assertEquals(r.redactedCount, 5);
  assertEquals(r.redactedTags, [
    "key",
    "password",
    "prv",
    "rocommunity",
    "secret",
  ]);
});

Deno.test("parseAuditLog extracts findings and the summary line", () => {
  const log = `***GOT REQUEST TO AUDIT SECURITY***
Fetching vuln.xml.zst: .......... done
openssl-3.0.15,1 is vulnerable:
  OpenSSL -- multiple vulnerabilities
  CVE: CVE-2026-0001
  CVE: CVE-2026-0002
  WWW: https://vuxml.freebsd.org/freebsd/abc.html

2 problem(s) in 1 installed package(s) found.
***DONE***`;
  const r = parseAuditLog(log);
  assertEquals(r.problemCount, 2);
  assertEquals(r.packageCount, 1);
  assertEquals(r.findings.length, 1);
  assertEquals(r.findings[0].package, "openssl-3.0.15,1");
  assertEquals(r.findings[0].cves, ["CVE-2026-0001", "CVE-2026-0002"]);
  assertEquals(r.findings[0].advisories, [
    "OpenSSL -- multiple vulnerabilities",
  ]);
});

Deno.test("parseAuditLog handles a clean audit", () => {
  const r = parseAuditLog("0 problem(s) in 0 installed package(s) found.");
  assertEquals(r.findings, []);
  assertEquals(r.problemCount, 0);
});

Deno.test("htmlToText strips tags and decodes entities", () => {
  assertEquals(
    htmlToText("<h1>26.7.11</h1><ul><li>firewall: fix &amp; tidy</li></ul>"),
    "26.7.11\n- firewall: fix & tidy",
  );
});

Deno.test("isTestedSeries and sha256Hex", async () => {
  assert(isTestedSeries("26.7"));
  assert(!isTestedSeries("27.1"));
  assertEquals(
    await sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
});

Deno.test("redactConfigXml removes the legacy OpenVPN static key in <tls>", () => {
  const xml = "<opnsense><openvpn><openvpn-server><tls>" +
    "-----BEGIN OpenVPN Static key V1-----\nAAAATESTONLY\n-----END OpenVPN Static key V1-----" +
    "</tls><tls_type>auth</tls_type></openvpn-server></openvpn></opnsense>";
  const r = redactConfigXml(xml);
  assert(!r.xml.includes("AAAATESTONLY"));
  assert(r.xml.includes("<tls_type>auth</tls_type>"));
  assertEquals(r.redactedTags, ["tls"]);
});

Deno.test("redactSecretsDeep masks secret keys at any depth and keeps the rest", () => {
  const out = redactSecretsDeep({
    settings: {
      general: { enabled: "1", authKey: "tskey-auth-TESTONLY", preAuth: "" },
      routes: [{ subnet: "192.0.2.0/24", secret: "x" }],
    },
  }) as {
    settings: {
      general: Record<string, unknown>;
      routes: Array<Record<string, unknown>>;
    };
  };
  assertEquals(out.settings.general.authKey, "[REDACTED]");
  assertEquals(out.settings.general.enabled, "1");
  assertEquals(out.settings.routes[0].secret, "[REDACTED]");
  assertEquals(out.settings.routes[0].subnet, "192.0.2.0/24");
});

Deno.test("buildCurlConfig puts credentials and body in quoted, escaped config lines", () => {
  const cfg = buildCurlConfig(
    { apiKey: 'k"ey', apiSecret: "se\\cret" },
    { note: 'a "quoted"\nline' },
  );
  const lines = cfg.trimEnd().split("\n");
  assertEquals(lines.length, 2);
  assertEquals(lines[0], 'user = "k\\"ey:se\\\\cret"');
  assert(lines[1].startsWith('data-binary = "'));
  assert(lines[1].endsWith('"'));
  assertEquals(
    buildCurlConfig({ apiKey: "k", apiSecret: "s" }),
    'user = "k:s"\n',
  );
});
