# @dougschaefer/opnsense-firewall

A [Swamp](https://github.com/swamp-club/swamp) extension model for full OPNsense
firewall management through the REST API. Covers system status, firmware and
plugin management, interface monitoring, DNS analytics, firewall state
inspection, DHCP leases, ARP table, sysctl tunable management, Tailscale VPN,
and WireGuard, plus a raw API passthrough method that can reach any of the
~1,850 OPNsense API endpoints directly.

## Methods

The methods are grouped by the part of the appliance they touch. Most are
read-only. The ones that change state are reboot, service control, plugin
installs, tunable changes, Tailscale settings and service control, the alias and
filter-rule writes, and whatever write the passthrough is pointed at. The
firewall writes carry their own safety rules, described in that section.

### Raw API Passthrough

The passthrough is the one method that is not tied to a feature area, and it
covers whatever the dedicated methods do not.

| Method | Description                                                                                                                             |
| ------ | --------------------------------------------------------------------------------------------------------------------------------------- |
| `api`  | Hit any OPNsense API endpoint directly. Accepts path, HTTP method, and optional JSON body. Replaces the need for a separate MCP server. |

### System

These methods report the appliance's overall health and control the box and its
services.

| Method            | Description                                                                              |
| ----------------- | ---------------------------------------------------------------------------------------- |
| `status`          | Firmware version, CPU/memory usage, uptime, load average, gateway health, PF state table |
| `reboot`          | Reboot the appliance                                                                     |
| `services`        | List all services with running state                                                     |
| `service-control` | Start, stop, or restart any service by name                                              |

### Firmware & Plugins

Firmware status and plugin installation go through the OPNsense firmware API.

| Method             | Description                                                  |
| ------------------ | ------------------------------------------------------------ |
| `firmware-status`  | Current firmware version, pending updates, installed plugins |
| `firmware-install` | Install an OPNsense plugin by package name                   |

### Network

The network methods read interface, gateway, neighbor and lease state without
changing anything.

| Method            | Description                                                                                |
| ----------------- | ------------------------------------------------------------------------------------------ |
| `interfaces`      | All interfaces with traffic counters, MTU, link rate, hardware offload flags, error counts |
| `gateway-status`  | Gateway health with dpinger latency, loss, and stddev                                      |
| `arp-table`       | ARP table with MAC addresses, manufacturers, and hostnames                                 |
| `dhcp-leases`     | Active DHCP leases from dnsmasq                                                            |
| `firewall-states` | PF firewall statistics                                                                     |

### Firewall Aliases & Filter Rules

This is the part of the extension that can change what the firewall lets
through, so it gets the most care: three read-only methods for inspection, and
four write methods that default to a dry run and, for filter rules, apply
behind a rollback timer where the OPNsense release still offers one.

| Method               | Description                                                                                                                 |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `alias-list`         | List firewall aliases (one `firewall-alias` resource each, with the API row under `raw`). Read-only.                        |
| `alias-get`          | One alias with every field, by UUID. Read-only.                                                                             |
| `filter-rules-list`  | List filter rules managed by the MVC filter API (one `filter-rule` resource each, with the API row under `raw`). Read-only. |
| `alias-set`          | Add or update an alias, then reconfigure. Dry-run by default.                                                               |
| `alias-delete`       | Delete an alias, then reconfigure. Dry-run by default; a live run needs `confirm: true`.                                    |
| `filter-rule-set`    | Add or update a filter rule and apply it. Dry-run by default; uses the savepoint/rollback flow where the release offers it. |
| `filter-rule-delete` | Delete a filter rule through the same savepoint/rollback flow. Dry-run by default; a live run needs `confirm: true`.        |

All four write methods default to `dryRun: true`, which records the planned API
calls and the current item in a `firewall-change` resource without changing
anything. An add through `filter-rule-set` is refused when a rule with the same
description already exists, so re-running a workflow does not stack duplicate
rules; OPNsense itself rejects duplicate alias names.

A live `filter-rule-set` or `filter-rule-delete` takes a filter savepoint before
touching anything, writes the change, applies with a 60-second rollback timer,
probes the API, and only then cancels the rollback. If the change cuts the
management path, the probe fails and the firewall restores the savepoint on its
own. Only an HTTP 404 from `savepoint` is read as "no rollback API"; a 401/403
(missing privilege) or 5xx aborts before any change. OPNsense 26.7 removed the
savepoint/rollback endpoints from the filter API, so on 26.7 and later a live
run is refused unless you pass `allowWithoutRollback: true`, and nothing reverts
automatically. Aliases have never had a rollback API, so a live `alias-set`
requires `acknowledgeNoRollback: true` and a live `alias-delete` requires
`confirm: true`; the previous item is stored (secrets redacted) in the
`firewall-change` resource for a manual revert.

Every live run that passes argument checks (`acknowledgeNoRollback`/`confirm`,
the duplicate-description guard) records a `firewall-change` with an `outcome`
and a `note`, including refusals, savepoint failures and writes OPNsense
rejects, and raises an error for anything but `applied` and `absent`:

- `applied` (`applied: true`): the change is in force and, on 26.1, the rollback
  was cancelled.
- `reverting` (`applied: null`): the probe failed, or 50 seconds passed before
  the cancel could start, so the rollback timer is expected to restore the
  savepoint. `applied` stays null because the timer may never have armed (see
  below); verify after 60 seconds.
- `unknown` (`applied: null`): the method cannot tell. Apply did not confirm,
  the cancel hung, dropped or failed, or a write call was lost in transit (the
  change may be saved but not applied). Check `filter-rules-list` after 60
  seconds.
- `failed` (`applied: false`): refused or rejected before anything was applied.
- `absent` (`applied: false`): a delete whose target was already gone; nothing
  to do, and the method succeeds.

The cancel test follows the 26.1 configd source. `cancelRollback` is a
`script_output` action whose script (`rollback_cancel.php`) prints nothing and
exits 0 when it removes the timer's lock, or exits 1 when there is no lock.
configd appends `"\n\n"` to every result, and `Backend::configdRun` turns
`"Execute error"`, a configd timeout or a disconnect into an empty string. So a
successful cancel answers HTTP 200 `{"status":"\n\n"}`, and a failed one answers
`{"status":""}`; `"Execute error"` never reaches the API. Only the first counts
as success. An exact empty status is recorded as `unknown`, because it has three
possible causes: the timer already fired and reverted the change, no timer was
armed, or configd failed. No timer is armed when `rollback_timer` runs under
`flock -n -E 0` on a single global lock, so an apply while a previous timer
still holds the lock arms nothing and the change stays live. Apply, write and
cancel calls carry curl timeouts, so a hung call cannot outlast the window.

**One change at a time.** Because that lock is global, a second live rule change
inside an earlier run's window would not arm its own timer, and the earlier
timer would later restore the earlier savepoint, silently undoing the second
change too. The extension therefore records every apply in a `rollback-window`
resource (instance `rollback-window-filter`), written before apply is sent. It
refuses a live `filter-rule-set` or `filter-rule-delete` for 115 seconds after a
run that ended `reverting` or `unknown`, or that never finished, such as a
crashed run still marked `in-progress`. The 115 seconds cover up to 25 s for the
apply call, the 60 s timer, and 30 s for the restore and reload it runs while
holding the lock. It also refuses for 5 seconds after any run ends, `applied`
included, because a cancelled timer still holds the lock briefly. A record
timestamped in the future (clock skew) blocks rather than being ignored. If the
record cannot be read (no `readResource` in the runtime) or written before
apply, the run is refused; in the second case the change is saved on the
appliance but not applied, and is recorded `unknown`. **The guard is per model
instance and per datastore.** Two model instances, or two hosts with separate
datastores, pointed at one appliance are not coordinated, and neither are
changes made outside this extension (the web UI, another tool). Keep one
automation path per appliance, or serialize the runs yourself.

**API key privileges.** The post-apply probe and the `appliance-reachable`
pre-flight read `core/firmware/running` and `core/firmware/status`, so the API
user needs the firmware/status privilege as well as the firewall privileges.
With a firewall-only least-privilege key every probe fails, every rule change
ends `reverting`, and the pre-flight fails.

On 26.1 the filter API only manages the rules on the Automation page, not the
legacy GUI rules. On 26.7 the rules page itself is MVC-based, and rules migrated
with the migration assistant are visible to `filter-rules-list`.

### Firmware Changelog, Audit & Config Backup

These methods cover change tracking: release notes, a package vulnerability
audit, and redacted config.xml snapshots whose version history doubles as a
drift record.

| Method               | Description                                                                                                                                                                                   |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `firmware-changelog` | Release notes for one version (HTML and plain text). Read-only.                                                                                                                               |
| `firmware-audit`     | Run `pkg audit -F` through the firmware API and parse vulnerable packages, advisories and CVEs. Refuses to start while another firmware job runs. Never upgrades.                             |
| `backup-list`        | Backup providers and the stored config.xml revisions. Read-only.                                                                                                                              |
| `backup-download`    | Download a config.xml revision (newest by default), redact secret-bearing elements, and store it as a versioned `config-xml` file with SHA-256 hashes. Read-only; there is no restore method. |

`firmware-audit` stores `completed: false` when the findings are not from a
finished audit. When no log from this run was seen at all
(`logFromThisRun: false`), the findings fields are left empty (`null`/`[]`)
rather than repeating the previous firmware job's. Telling a new log from an old
one relies on the `Currently running … at <date>` header that OPNsense writes at
the top of each firmware job's log.

`backup-download` never stores the unredacted XML. Leaf elements whose names
indicate a secret (passwords and hashes, keys, private keys, pre-shared keys,
the legacy OpenVPN static key in `<tls>`, user API key lists, Kerberos keytabs,
OTP seeds, SNMP communities, bind passwords, the firmware subscription key) are
replaced with `[REDACTED]`, and the resource records how many values and which
element names were redacted. The redaction errs toward over-redacting. Each run
adds a version under the same data name, so the version history is the
config-drift history, and `redactedSha256` changes whenever anything non-secret
changes.

### DNS

DNS analytics come from the Unbound resolver.

| Method | Description                                                                     |
| ------ | ------------------------------------------------------------------------------- |
| `dns`  | Unbound resolver statistics: query counts, cache hit rate, prefetches, timeouts |

### Tunables

Tunables can be listed, changed or added, covering both runtime sysctls and
boot-time loader values.

| Method        | Description                                              |
| ------------- | -------------------------------------------------------- |
| `tunables`    | List all system tunables with current and default values |
| `set-tunable` | Modify an existing tunable and reconfigure               |
| `add-tunable` | Add a new runtime sysctl or boot-time loader tunable     |

### Tailscale VPN

Tailscale on OPNsense comes from the `os-tailscale` plugin, which
`firmware-install` can install (see the example under Setup).

| Method              | Description                                                                                                                                    |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `tailscale-get`     | Get Tailscale configuration (`tailscale/settings/get`; the pre-auth key and other secret fields are stored as `[REDACTED]`) and service status |
| `tailscale-set`     | Update Tailscale settings (`tailscale/settings/set`) and reconfigure                                                                           |
| `tailscale-service` | Start, stop, restart, or check Tailscale service status                                                                                        |

### WireGuard

The one WireGuard method reports tunnel and peer status.

| Method             | Description                      |
| ------------------ | -------------------------------- |
| `wireguard-status` | WireGuard tunnel and peer status |

All method outputs are written to swamp resources with automatic garbage
collection, making them available to workflows and CEL expressions. Instance
names are prefixed so specs never share a name, because storage is keyed by
instance name: `status-system`, `firmware-system`, `dns-unbound`,
`service-<id>`, `config-xml-<host>`, `config-backup-<host>`, `arp-<ip>-<mac>`
(arp-entry), `dhcp-<address>` (dhcp-lease), `change-alias-…`/`change-rule-…`
(firewall-change), `rollback-window-filter`, and `api-…` for raw responses
(`api-reboot`, `api-call-<path>`), among others.

## Installation

The extension installs from the swamp registry.

```bash
swamp extension pull @dougschaefer/opnsense-firewall
```

## Setup

Getting from a fresh appliance to a working model takes four steps: create an
API key in OPNsense, store it in a swamp vault, create a model instance that
points at the appliance, and run methods against it.

### 1. Create an OPNsense API key

In the OPNsense web UI, navigate to **System > Access > Users**, edit your admin
user, and click **+** under API keys. Save the downloaded key and secret.

### 2. Create a vault and store credentials

Store the key and secret in a vault so the model definition only ever holds
references to them.

```bash
swamp vault create local_encryption opnsense
swamp vault put opnsense api-key      # prompts for the key
swamp vault put opnsense api-secret   # prompts for the secret
```

### 3. Create a model instance

The instance ties the vault references to the appliance's address.

```bash
swamp model create @dougschaefer/opnsense-firewall my-firewall \
  --global-arg 'apiKey=${{ vault.get(opnsense, api-key) }}' \
  --global-arg 'apiSecret=${{ vault.get(opnsense, api-secret) }}' \
  --global-arg 'baseUrl=https://192.0.2.1'
```

`baseUrl` is required and has no default, and may not contain `user:password@`
(that would put credentials on curl's command line; use `apiKey`/`apiSecret`).
Earlier builds fell back to the factory-default LAN address when it was unset,
which meant the API key and secret could be sent, with TLS verification off, to
whatever device answered at that address; a definition that relied on the
default must now set `baseUrl` explicitly.

### 4. Run methods

These examples cover a read, the raw passthrough in both directions, a planned
filter-rule change, a config snapshot, a plugin install, a boot tunable and
Tailscale service control.

```bash
# System overview
swamp model method run my-firewall status --json

# Hit any API endpoint directly
swamp model method run my-firewall api --json \
  --input '{"path": "tailscale/status/status"}'

# POST with body
swamp model method run my-firewall api --json \
  --input '{"path": "core/system/reboot", "method": "POST", "body": {}}'

# Plan a filter rule change (dry-run is the default)
swamp model method run my-firewall filter-rule-set --json \
  --input '{"rule": {"enabled": "1", "action": "pass", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "TCP", "source_net": "lan", "destination_net": "any", "destination_port": "443", "description": "lan https"}}'

# Store a redacted config.xml snapshot for drift history
swamp model method run my-firewall backup-download --json

# Install a plugin
swamp model method run my-firewall firmware-install --json \
  --input '{"package": "os-tailscale"}'

# Add a boot tunable
swamp model method run my-firewall add-tunable --json \
  --input '{"tunable": "if_re_load", "value": "YES", "type": "t", "description": "Load Realtek kmod driver"}'

# Tailscale service control
swamp model method run my-firewall tailscale-service --json \
  --input '{"action": "status"}'
```

## Raw API Passthrough

The `api` method is the escape hatch that makes every OPNsense API endpoint
accessible without needing a dedicated method. OPNsense exposes ~1,850 endpoints
across 105+ modules. Common examples:

```bash
# Firmware info
swamp model method run my-firewall api --json \
  --input '{"path": "core/firmware/info"}'

# Unbound DNS config
swamp model method run my-firewall api --json \
  --input '{"path": "unbound/settings/get"}'

# Firewall aliases
swamp model method run my-firewall api --json \
  --input '{"path": "firewall/alias/searchItem"}'

# IDS/Suricata settings
swamp model method run my-firewall api --json \
  --input '{"path": "ids/settings/get"}'
```

Paths are relative to `/api/`. Use `GET` for reads and `POST` for
writes/actions; a `GET` with a body is rejected (curl would silently send it as
a POST). The method fails on any HTTP status outside 2xx, logs the status, and
stores the response with secret-looking fields (keys, passwords, tokens)
replaced by `[REDACTED]`, as every stored response in this extension is. The
full OPNsense API reference is at
[docs.opnsense.org/development/api.html](https://docs.opnsense.org/development/api.html).

## API Compatibility

I tested the original methods live against OPNsense 26.1.5 on FreeBSD 14.3. For
the 26.7 series I checked every API path this extension calls against the 26.7
source tree and the published API reference; the alias, filter-rule, changelog,
audit and backup methods have not yet been run against a live appliance. The
`status` method sets `seriesTested: false` when the appliance reports a firmware
series outside 26.1 and 26.7, so a workflow can flag an untested upgrade.

The main 26.7 API change that affects this extension is the removal of the
filter `savepoint`, `revert` and `cancelRollback` actions (and the rollback
argument to `apply`). `filter-rule-set` detects this and refuses a live run
unless you opt out of the safety net, as described above.

The extension uses a `curl` subprocess for HTTPS requests rather than Deno's
native `fetch`, because OPNsense ships with self-signed certificates issued to a
hostname while the appliance is typically accessed by IP. Deno's TLS stack
cannot skip hostname verification in that scenario, so curl with `--insecure` is
the reliable path. Set `verifySsl: true` if you have proper CA-signed
certificates, or `caBundle` to a PEM file of the CA that signed the appliance
certificate (curl `--cacert`; this turns verification on). `pinnedPublicKey`
(`sha256//<base64>`, curl `--pinnedpubkey`) pins the appliance's public key and
is checked even with verification off, which is the practical way to
authenticate a self-signed appliance. A plain `http://` `baseUrl` sends the key
and secret unencrypted; every method logs a warning when you use one. Every
request carries `--connect-timeout 10` and a default `--max-time 60`. Any API
answer outside HTTP 2xx is an error, including OPNsense's JSON 401
"Authentication Failed" and 403 bodies, and a curl failure reports curl's exit
code and message. Credentials and request bodies go to curl on stdin (its
`--config -` file), never on the command line, so neither the API secret nor a
body that carries one (a Tailscale pre-auth key, a passthrough payload) shows in
`ps`.

GET requests must not include a `Content-Type` header or the OPNsense API
returns HTTP 400. The client strips that header automatically on GET, and always
sends POST as POST even when the body is empty.

Tunables use the `/api/core/tunables/*` endpoints, and the `setItem` call
requires the full sysctl object (tunable name, value, description, and type)
rather than just the changed field.

## Testing

`firewall_test.ts` uses the real 26.1 response shapes (`cancelRollback`
`{"status":"\n\n"}` for success and `{"status":""}` for failure, the JSON
401/403 bodies) and covers the dry-run defaults, the planned savepoint flow, the
refusal paths and argument validation without touching an appliance, plus each
fail-closed case of the live flow against a fake curl: apply not ok or timed
out, cancelRollback not ok, cancel deadline passed, savepoint 401/403/500 versus
404, alias reconfigure and probe failures, Tailscale key redaction and request
bodies kept off argv, every unknown/reverting outcome, both delete methods, HTTP
401 on each mutating method, the pre-flight check, tunable/Tailscale reconfigure
checks, GET-with-body rejection, timeouts, curl exit codes, TLS options,
instance naming, entry logs, the rollback-window guard, idempotent deletes,
plugin 404 tolerance and userinfo-free URL logging. `_helpers_test.ts` covers
the config.xml redaction, the `pkg audit` parser, the changelog text conversion
and the series check (`deno test`).

## License

MIT
