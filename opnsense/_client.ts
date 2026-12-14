import { z } from "npm:zod@4.3.6";

/**
 * Shared OPNsense API client and schemas for extension models.
 *
 * Credentials are passed via globalArguments, typically resolved from vault:
 *   apiKey:    ${{ vault.get(opnsense, api-key) }}
 *   apiSecret: ${{ vault.get(opnsense, api-secret) }}
 *   baseUrl:   https://192.0.2.1 (the appliance's management address)
 *
 * Uses curl for HTTPS requests to handle self-signed certificates.
 * OPNsense ships with self-signed certs by default, and Deno's native fetch
 * cannot skip hostname verification — so curl with -k is the reliable path.
 *
 * API notes (OPNsense 26.1):
 *   - GET requests must NOT include Content-Type header (causes 400 "Invalid JSON syntax")
 *   - POST requests require Content-Type: application/json
 *   - Tunables endpoint is /api/core/tunables/* (not /api/core/sysctl/*)
 *   - Tunable setItem requires full object: {"sysctl":{"tunable":"...","value":"...","descr":"...","type":"w"}}
 */

export const OPNsenseGlobalArgsSchema = z.object({
  apiKey: z.string().meta({ sensitive: true }).describe(
    "OPNsense API key. Use: ${{ vault.get(opnsense, api-key) }}",
  ),
  apiSecret: z.string().meta({ sensitive: true }).describe(
    "OPNsense API secret. Use: ${{ vault.get(opnsense, api-secret) }}",
  ),
  // Required, with no default: a default address (the old factory LAN
  // default LAN address) would send the API key and secret, with TLS verification
  // off, to whatever device answers there when a definition omits baseUrl.
  baseUrl: z
    .string()
    .regex(/^https?:\/\/[^\s/]+/, "baseUrl must be an http(s) URL")
    // Userinfo would end up on curl's argv (visible in ps); credentials
    // belong in apiKey/apiSecret, which travel on stdin.
    .refine((u) => !/^https?:\/\/[^/?#]*@/i.test(u), {
      message:
        "baseUrl must not contain user:password@; use apiKey and apiSecret",
    })
    .describe(
      "OPNsense base URL, e.g. https://192.0.2.1 (required; there is no default address)",
    ),
  verifySsl: z
    .boolean()
    .default(false)
    .describe("Verify TLS certificates (set false for self-signed certs)"),
  caBundle: z
    .string()
    .optional()
    .describe(
      "Path to a PEM CA bundle that signed the appliance certificate (curl --cacert). When set, TLS is verified against it whatever verifySsl says.",
    ),
  pinnedPublicKey: z
    .string()
    .regex(
      /^sha256\/\/[A-Za-z0-9+/=]{43,44}(;sha256\/\/[A-Za-z0-9+/=]{43,44})*$/,
      "pinnedPublicKey must be sha256//<base64>[;sha256//<base64>...]",
    )
    .optional()
    .describe(
      "Pin the appliance's public key (curl --pinnedpubkey, e.g. sha256//<base64 SPKI hash>). Checked even when verifySsl is false, so a self-signed appliance can still be authenticated.",
    ),
});

export type OPNsenseGlobalArgs = z.infer<typeof OPNsenseGlobalArgsSchema>;

/** Raw HTTP result from {@link opnsenseRequest}. */
export interface OPNsenseRawResponse {
  /** HTTP status code reported by curl (0 when curl could not connect). */
  status: number;
  /** Response body as UTF-8 text (JSON, XML or empty). */
  body: string;
}

/**
 * Escape a value for a double-quoted curl config-file string, so a value
 * containing backslashes or quotes cannot break out of the quotes.
 *
 * @param s Raw value.
 * @returns The escaped value (without surrounding quotes).
 */
function curlConfigEscape(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')
    .replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t");
}

/**
 * Build the curl config fed on stdin (`--config -`). It carries the API
 * credentials and, when present, the JSON request body (`data-binary`), so
 * neither the secret nor a body that may hold one (Tailscale pre-auth key,
 * passthrough payloads) ever appears in the process argv visible in `ps`.
 *
 * @param globalArgs Resolved global arguments (credentials).
 * @param body Optional JSON body.
 * @returns curl config-file text.
 */
export function buildCurlConfig(
  globalArgs: Pick<OPNsenseGlobalArgs, "apiKey" | "apiSecret">,
  body?: Record<string, unknown>,
): string {
  let cfg = `user = "${curlConfigEscape(globalArgs.apiKey)}:${
    curlConfigEscape(globalArgs.apiSecret)
  }"\n`;
  if (body) {
    cfg += `data-binary = "${curlConfigEscape(JSON.stringify(body))}"\n`;
  }
  return cfg;
}

/** Request options shared by {@link opnsenseRequest} and friends. */
export interface OPNsenseRequestOptions {
  method?: "GET" | "POST";
  body?: Record<string, unknown>;
  params?: Record<string, string>;
  /** curl `--max-time`, seconds. Defaults to {@link DEFAULT_MAX_TIME_SECONDS}. */
  timeoutSeconds?: number;
}

/** Default curl `--max-time` for every request, seconds. */
export const DEFAULT_MAX_TIME_SECONDS = 60;

/** curl `--connect-timeout` for every request, seconds. */
export const CONNECT_TIMEOUT_SECONDS = 10;

/** Thrown by {@link opnsenseApi} when the appliance answers outside 2xx. */
export class OPNsenseHttpError extends Error {
  /** HTTP status code. */
  readonly status: number;
  /** Raw response body (OPNsense sends JSON even for 401/403). */
  readonly body: string;
  constructor(path: string, status: number, body: string) {
    let detail = body.slice(0, 300);
    try {
      const j = JSON.parse(body) as Record<string, unknown>;
      detail = String(j.message ?? j.errorMessage ?? j.status ?? detail);
    } catch {
      // keep the raw text
    }
    super(`OPNsense API ${path} returned HTTP ${status}: ${detail}`);
    this.name = "OPNsenseHttpError";
    this.status = status;
    this.body = body;
  }
}

/**
 * Build the curl argv for one request. Credentials and body are never in
 * argv (see {@link buildCurlConfig}); this holds only the URL, headers,
 * timeouts and TLS options.
 *
 * @param url Full request URL.
 * @param globalArgs Resolved global arguments (TLS options).
 * @param method HTTP method.
 * @param timeoutSeconds curl --max-time.
 * @returns The argument list.
 */
export function buildCurlArgs(
  url: string,
  globalArgs: OPNsenseGlobalArgs,
  method: "GET" | "POST",
  timeoutSeconds: number,
): string[] {
  // -sS: no progress meter, but curl still prints its error on failure.
  const args = [
    "-sS",
    "--config",
    "-",
    "-H",
    "Accept: application/json",
    "-w",
    "\n%{http_code}",
    "--connect-timeout",
    String(CONNECT_TIMEOUT_SECONDS),
    "--max-time",
    String(timeoutSeconds),
  ];
  // Only send Content-Type on POST — GET with Content-Type causes OPNsense to
  // return 400 "Invalid JSON syntax" because it tries to parse a non-existent body.
  if (method === "POST") {
    args.push("-X", "POST", "-H", "Content-Type: application/json");
  }
  if (globalArgs.caBundle) {
    // A CA bundle means "verify against this CA", whatever verifySsl says.
    args.push("--cacert", globalArgs.caBundle);
  } else if (!globalArgs.verifySsl) {
    args.push("-k");
  }
  if (globalArgs.pinnedPublicKey) {
    // curl checks the pin even with -k, so a self-signed appliance can
    // still be authenticated by its key.
    args.push("--pinnedpubkey", globalArgs.pinnedPublicKey);
  }
  args.push(url);
  return args;
}

/**
 * Low-level OPNsense API request that returns the HTTP status and the raw
 * body text without parsing it or judging the status. Used where the body is
 * not JSON (config backup downloads) or where the caller must distinguish a
 * missing endpoint (HTTP 404 on releases that removed it) from a real answer.
 * Every request carries `--connect-timeout` and `--max-time`.
 *
 * @param path API path after `/api` (leading slash included).
 * @param globalArgs Resolved model global arguments (credentials, URL, TLS).
 * @param options HTTP method, optional JSON body (POST only), query params
 *   and a per-request timeout in seconds.
 * @returns The HTTP status and the body text.
 * @throws When a GET carries a body, or curl itself fails (the message holds
 *   curl's exit code and error text).
 */
export async function opnsenseRequest(
  path: string,
  globalArgs: OPNsenseGlobalArgs,
  options?: OPNsenseRequestOptions,
): Promise<OPNsenseRawResponse> {
  const url = new URL(`/api${path}`, globalArgs.baseUrl);
  if (options?.params) {
    for (const [k, v] of Object.entries(options.params)) {
      if (v !== undefined && v !== "") url.searchParams.set(k, v);
    }
  }

  const method = options?.method ?? "GET";
  if (method === "GET" && options?.body !== undefined) {
    // curl --data-binary would silently turn the GET into a POST.
    throw new Error(
      `OPNsense API ${path}: a GET request cannot carry a body; use POST`,
    );
  }
  const args = buildCurlArgs(
    url.toString(),
    globalArgs,
    method,
    options?.timeoutSeconds ?? DEFAULT_MAX_TIME_SECONDS,
  );

  // curl is required for self-signed appliance certificates (see README);
  // every argument is built here, never from free-form user input.
  // swamp-quality-ignore deno-command: spawns curl to reach the OPNsense REST API with per-request timeouts and TLS options; the extension wraps that API
  const cmd = new Deno.Command("curl", {
    args,
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  });
  const child = cmd.spawn();
  const writer = child.stdin.getWriter();
  await writer.write(
    new TextEncoder().encode(buildCurlConfig(globalArgs, options?.body)),
  );
  await writer.close();
  const output = await child.output();

  if (!output.success) {
    const stderr = new TextDecoder().decode(output.stderr).trim();
    throw new Error(
      `OPNsense API ${path}: curl exited with code ${output.code}${
        stderr ? `: ${stderr}` : ""
      }`,
    );
  }

  const text = new TextDecoder().decode(output.stdout);
  const cut = text.lastIndexOf("\n");
  const status = Number(text.slice(cut + 1).trim()) || 0;
  return { status, body: cut >= 0 ? text.slice(0, cut) : "" };
}

/**
 * JSON OPNsense API call that returns the HTTP status alongside the parsed
 * body, without judging the status. For callers whose success test depends
 * on both (cancelRollback answers HTTP 200 `{"status":"\n\n"}` on success
 * and `{"status":""}` on failure).
 *
 * @param path API path after `/api` (leading slash included).
 * @param globalArgs Resolved model global arguments.
 * @param options HTTP method, optional JSON body, query params, timeout.
 * @returns HTTP status and parsed JSON.
 * @throws When the body is not JSON or curl fails.
 */
export async function opnsenseJson(
  path: string,
  globalArgs: OPNsenseGlobalArgs,
  options?: OPNsenseRequestOptions,
): Promise<{ status: number; json: unknown }> {
  const res = await opnsenseRequest(path, globalArgs, options);
  try {
    return { status: res.status, json: JSON.parse(res.body) };
  } catch {
    throw new Error(
      `OPNsense API ${path} returned HTTP ${res.status} with a non-JSON body`,
    );
  }
}

/**
 * JSON OPNsense API call. Returns the parsed body of a 2xx answer and throws
 * {@link OPNsenseHttpError} for anything else, so a 401 "Authentication
 * Failed" or 403 JSON body is never mistaken for a result.
 *
 * @param path API path after `/api` (leading slash included).
 * @param globalArgs Resolved model global arguments.
 * @param options HTTP method, optional JSON body, query params, timeout.
 * @returns The parsed JSON response.
 * @throws OPNsenseHttpError on a non-2xx status; Error on curl failure or a
 *   non-JSON body.
 */
export async function opnsenseApi(
  path: string,
  globalArgs: OPNsenseGlobalArgs,
  options?: OPNsenseRequestOptions,
): Promise<unknown> {
  const res = await opnsenseRequest(path, globalArgs, options);
  if (res.status < 200 || res.status > 299) {
    throw new OPNsenseHttpError(path, res.status, res.body);
  }
  try {
    return JSON.parse(res.body);
  } catch {
    throw new Error(
      `OPNsense API ${path} returned HTTP ${res.status} with a non-JSON body`,
    );
  }
}

/**
 * The base URL for logs: scheme, host and port only, with any userinfo
 * (`user:pass@`) and path dropped.
 *
 * @param baseUrl The configured base URL.
 * @returns A loggable form of the URL.
 */
export function displayBaseUrl(baseUrl: string): string {
  try {
    const u = new URL(baseUrl);
    return `${u.protocol}//${u.host}`;
  } catch {
    return "(unparseable baseUrl)";
  }
}

/**
 * True when the base URL is plain http://, which sends the API key and
 * secret unencrypted.
 *
 * @param baseUrl The configured base URL.
 * @returns Whether the scheme is http.
 */
export function isPlainHttp(baseUrl: string): boolean {
  return /^http:\/\//i.test(baseUrl.trim());
}

export function sanitizeId(id: string): string {
  return id.toLowerCase().replace(/[^a-z0-9-]/g, "-");
}
