/**
 * Pure helpers for the OPNsense model: config.xml secret redaction,
 * `pkg audit` log parsing, changelog HTML-to-text, and the release-series
 * compatibility check. Kept free of I/O so they can be unit-tested.
 */

/** OPNsense release series this extension's API paths were checked against. */
export const TESTED_SERIES = ["26.1", "26.7"] as const;

/**
 * Report whether a firmware series (e.g. `26.7`) is one the extension's API
 * paths were checked against.
 *
 * @param series The `product_series` value from `core/firmware/status`.
 * @returns True when the series is in {@link TESTED_SERIES}.
 */
export function isTestedSeries(series: string): boolean {
  return (TESTED_SERIES as readonly string[]).includes(series.trim());
}

const SENSITIVE_SUBSTRINGS =
  /(pass|secret|psk|priv|prv|hash|seed|token|community|bindpw|credential|keytab)/i;

/**
 * Secret-bearing element names too short or generic for a substring match:
 * `tls` is the legacy OpenVPN server/client static TLS auth/crypt key
 * (`<openvpn-server><tls>`), stored base64 in config.xml; `apikeys` is the
 * user's API key/secret-hash list; `subscription` is the business-edition
 * firmware subscription key; `pwd` is a password field some plugins use.
 */
const SENSITIVE_EXACT = new Set(["tls", "apikeys", "subscription", "pwd"]);

/**
 * Decide whether a config.xml element name holds a secret. Matches the exact
 * names in the short-tag list (`tls`, `apikeys`, `subscription`, `pwd`), names that contain a known secret
 * word (password, secret, psk, privkey, prv, hash, seed, token, community,
 * bindpw, credential, keytab) or whose name, or one of its
 * `-`/`_`-separated parts, ends in `key` (key, authkey, tlskey, apikey).
 * Over-redaction is preferred to leaking a secret.
 *
 * @param tag The XML element name.
 * @returns True when the element's text should be redacted.
 */
export function isSensitiveTag(tag: string): boolean {
  if (SENSITIVE_EXACT.has(tag.toLowerCase())) return true;
  if (SENSITIVE_SUBSTRINGS.test(tag)) return true;
  return tag.toLowerCase().split(/[-_.]/).some((part) => part.endsWith("key"));
}

/**
 * Recursively redact secret-bearing values in a parsed API response (for
 * example the Tailscale settings, whose `authKey` holds the pre-auth key).
 * A non-empty value under a key that passes {@link isSensitiveTag} becomes
 * `[REDACTED]`; empty strings stay so a cleared secret is still visible.
 *
 * @param value Parsed JSON value.
 * @returns A deep copy with sensitive values replaced.
 */
export function redactSecretsDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactSecretsDeep);
  if (value === null || typeof value !== "object") return value;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (isSensitiveTag(k) && v !== "" && v !== null && v !== undefined) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = redactSecretsDeep(v);
    }
  }
  return out;
}

/** Result of {@link redactConfigXml}. */
export interface RedactionResult {
  /** The XML with every sensitive leaf element's text replaced. */
  xml: string;
  /** Number of element values replaced. */
  redactedCount: number;
  /** Distinct element names that were redacted, sorted. */
  redactedTags: string[];
}

/**
 * Redact secret-bearing leaf elements in an OPNsense config.xml. Only leaf
 * elements (text or CDATA content, no child elements) whose name passes
 * {@link isSensitiveTag} are touched; their content becomes `[REDACTED]`.
 * Empty elements are left alone so drift diffs still show when a secret is
 * set or cleared.
 *
 * @param xml The raw config.xml text.
 * @returns The redacted XML plus a count and list of redacted element names.
 */
export function redactConfigXml(xml: string): RedactionResult {
  const tags = new Set<string>();
  let count = 0;
  const leaf =
    /<([A-Za-z_][\w.\-]*)(\s[^>]*)?>(<!\[CDATA\[[\s\S]*?\]\]>|[^<]*)<\/\1>/g;
  const out = xml.replace(
    leaf,
    (match, tag: string, attrs: string | undefined, content: string) => {
      if (!isSensitiveTag(tag) || content.trim() === "") return match;
      tags.add(tag);
      count++;
      return `<${tag}${attrs ?? ""}>[REDACTED]</${tag}>`;
    },
  );
  return { xml: out, redactedCount: count, redactedTags: [...tags].sort() };
}

/**
 * Hex-encoded SHA-256 of a UTF-8 string.
 *
 * @param text The text to hash.
 * @returns Lower-case hex digest.
 */
export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** One vulnerable package from `pkg audit`. */
export interface AuditFinding {
  /** Package name and version, e.g. `openssl-3.0.15,1`. */
  package: string;
  /** Advisory titles listed under the package. */
  advisories: string[];
  /** CVE identifiers listed under the package. */
  cves: string[];
  /** VuXML reference URLs listed under the package. */
  urls: string[];
}

/** Parsed `pkg audit` result. */
export interface AuditSummary {
  /** Vulnerable packages, in log order. */
  findings: AuditFinding[];
  /** Problem count from the summary line, or null when absent. */
  problemCount: number | null;
  /** Affected package count from the summary line, or null when absent. */
  packageCount: number | null;
}

/**
 * Parse the firmware log produced by `core/firmware/audit` (which runs
 * `pkg audit -F`) into structured findings.
 *
 * @param log The `log` text returned by `core/firmware/upgradestatus`.
 * @returns Findings plus the summary-line counts.
 */
export function parseAuditLog(log: string): AuditSummary {
  const findings: AuditFinding[] = [];
  let current: AuditFinding | null = null;
  for (const raw of log.split(/\r?\n/)) {
    const line = raw.trim();
    const head = line.match(/^(\S+) is vulnerable:?$/);
    if (head) {
      current = { package: head[1], advisories: [], cves: [], urls: [] };
      findings.push(current);
      continue;
    }
    if (!current || line === "") {
      if (line === "") current = null;
      continue;
    }
    const cve = line.match(/^CVE:\s*(\S+)/);
    const www = line.match(/^WWW:\s*(\S+)/);
    if (cve) current.cves.push(cve[1]);
    else if (www) current.urls.push(www[1]);
    else current.advisories.push(line);
  }
  const summary = log.match(
    /(\d+) problem\(s\) in (\d+) installed package\(s\) found/,
  );
  return {
    findings,
    problemCount: summary ? Number(summary[1]) : null,
    packageCount: summary ? Number(summary[2]) : null,
  };
}

/**
 * Convert the changelog HTML from `core/firmware/changelog` into plain text:
 * block tags become line breaks, other tags are dropped and common entities
 * are decoded.
 *
 * @param html The changelog HTML fragment.
 * @returns Plain text with collapsed blank lines.
 */
export function htmlToText(html: string): string {
  return html
    .replace(/<\s*br\s*\/?>/gi, "\n")
    .replace(/<\/\s*(p|li|h\d|div|tr)\s*>/gi, "\n")
    .replace(/<li[^>]*>/gi, "- ")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#0?39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}
