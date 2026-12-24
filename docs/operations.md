# NOCsmith Operations Reference

This is the detailed configuration and deployment reference for the tracked
local and Pinode environments. Start with the product-facing
[README](../README.md) if you are evaluating or setting up the connector for
the first time.

Private MCP access to UniFi Network on pinode, with stdio and stateless Streamable HTTP transports plus optional read-only UniFi Site Manager fleet enrichment. The connector uses the local official Integration API as the authority for detailed state and every write. Site Manager stable-v1 reads add fleet host/site/device inventory, firmware/update state, and historical ISP metrics. Narrowly projected, opt-in private local reads remain available for switch-port configuration, client traffic and diagnostics, client groups, and System Log events unavailable from the official schema. The local data plane uses the active UniFi OS Server through the Tailscale HTTPS name:

`https://unifi.nutria-newton.ts.net/proxy/network/integration`

It does not use the stopped `/srv/unifi` Docker rollback stack, controller database access, an Internet-facing listener, or insecure TLS bypasses. The Pinode HTTP origin is loopback-only and is exposed privately by Tailscale Serve. Private controller access, when explicitly enabled, permits only fixed legacy device and port-profile GETs, one fixed v2 active-client GET, one fixed bounded v2 client-history GET, one fixed v2 client-group GET, and one fixed read-only System Logs query, and never returns their raw responses.

## Security model

See [`SECURITY.md`](../SECURITY.md) for the security policy and
[`threat-model.md`](threat-model.md) for the repository-scoped threat model,
trust boundaries, attacker capabilities, security invariants, and severity
calibration used during security reviews.

- Local authentication is an official Network Integration API key sent only to the configured local HTTPS endpoint as `X-API-Key`. Optional Site Manager authentication uses a separate read-only API key sent only to `https://api.ui.com`.
- The local stdio API key stays in a 1Password Environment exposed through a locally mounted `.env` file. 1Password supplies those contents on demand without storing plaintext values on the Mac.
- The unattended Pinode container uses a separately protected `0600` environment file under `/srv/unifi-mcp/secrets`. This is an explicit at-rest secret handoff on Pinode; it is excluded from Git and Docker build context, and Compose never publishes its contents.
- The connector parses the mounted file itself when launched with `--env-file`. It imports only its supported `UNIFI_*` variables, does not execute the file as shell code, and does not override variables explicitly inherited from the parent process.
- Neither transport stores the API key in the repository or Codex configuration. The connector never reads macOS Keychain directly.
- Streamable HTTP defaults to bearer authentication. The Pinode profile trusts `Tailscale-User-Login` only on a Unix socket inside a `0700` directory owned by the non-root container user. Tailscale Serve runs as root, injects the authenticated tailnet identity, and can connect to that socket; unprivileged local host processes cannot. Tailscale 1.98.9 or newer is required because it restricts Unix-socket Serve targets to root.
- HTTP requests must use the configured public `Host`; a supplied `Origin` must match the same HTTPS authority. MCP responses are marked `Cache-Control: no-store`.
- HTTPS uses the platform/.NET trust store plus hostname validation. Local stdio uses `unifi.nutria-newton.ts.net`; the Pinode container uses the LAN certificate name `unifi.webbman.nyc` and mounts Pinode's trusted CA bundle read-only. There is no certificate-validation override and no direct-IP fallback.
- Every normal API operation must exist in the loaded OpenAPI contract. Optional private access is separately constrained to GET `stat/device`, GET `rest/portconf`, GET `v2/api/site/{site}/clients/active?includeTrafficUsage=true&includeUnifiDevices=true`, GET `v2/api/site/{site}/clients/history?onlyNonBlocked=true&includeUnifiDevices=true&withinHours={bounded-value}`, GET `v2/api/site/{site}/network-members-groups`, and an empty-body query-style POST to `v2/api/site/{site}/system-log/all`. The System Logs POST is a read operation used by Network 10.5.67 and accepts no caller-supplied body. The history GET accepts only the six time-bounded values used by the authenticated Network 10.5.67 UI. Arbitrary private URLs, methods, query keys, and writes are rejected.
- Official and private controller API read responses are capped at 16 MiB before JSON parsing. The separately loaded controller OpenAPI document retains its tighter 2 MiB cap.
- Site Manager permits only stable `/v1` host, site, device, and ISP-metric reads. Early Access, SD-WAN, Cloud Connector proxying, arbitrary URLs, and Site Manager writes are rejected.
- Responses, exceptions, snapshots, and previews are recursively redacted. Wi-Fi credentials, API keys, tokens, passwords, pre-shared keys, and hotspot voucher codes are never returned.
- Read operations retry 429, transient HTTP failures, and timeouts, including the fixed query-style System Logs POST. Mutations are sent exactly once and are never automatically retried.
- Site Manager requests share a process-local rolling ceiling of 9,000 requests per 60 seconds, 100-request rate-limit and concurrency queues, and four concurrent request slots. Discovery pages use the provider maximum of 500 records and are cached/coalesced for five minutes in a 16-entry least-recently-used cache; expired entries are removed before reuse or insertion. A `429` establishes a process-wide cooldown from delta-seconds or HTTP-date `Retry-After`; cooldown waits occur without occupying a dispatch slot, and the permit is rechecked after a slot is acquired so no newly dispatched request bypasses the provider wait. Waits beyond five minutes return structured `rateLimited` metadata.

## Prerequisites

- .NET SDK 11.0.100 or a compatible 11.0 patch release
- 1Password for Mac with an Environment and local `.env` destination
- Docker Engine with Compose for the optional Pinode deployment
- A UniFi Network Integration API key created in **Network > Settings > Control Plane > Integrations**
- Optional: a read-only Site Manager stable-v1 API key created at **unifi.ui.com > Settings > API Keys**
- Tailscale access to `unifi.nutria-newton.ts.net`

## Configure 1Password

In 1Password, create an Environment for the connector and add these variables:

```text
UNIFI_API_KEY=<Network Integration API key>
UNIFI_BASE_URL=https://unifi.nutria-newton.ts.net/proxy/network/integration
UNIFI_ENABLE_LEGACY_READ_ENRICHMENT=false
UNIFI_ENABLE_CLIENT_JOURNAL=false
# UNIFI_CLIENT_JOURNAL_DB_PATH=/absolute/private/path/client-journal.db
# UNIFI_CLIENT_JOURNAL_RETENTION_DAYS=90
# UNIFI_CLIENT_JOURNAL_MAX_MIB=256
UNIFI_ENABLE_SCHEDULED_COLLECTION=false
# UNIFI_SCHEDULED_COLLECTION_INTERVAL_MINUTES=60
# UNIFI_SCHEDULED_COLLECTION_SITE_ID=
# UNIFI_SCHEDULED_COLLECTION_HISTORY_HOURS=24
# UNIFI_MCP_HTTP_AUTH_MODE=bearer
# UNIFI_MCP_HTTP_BEARER_TOKEN=<32-or-more-character-token>
# UNIFI_MCP_TAILSCALE_ALLOWED_USERS=clint@example.com
# UNIFI_MCP_HTTP_PUBLIC_URL=https://unifi-mcp.example.com/mcp
# UNIFI_MCP_HTTP_LISTEN_URL=http://0.0.0.0:8080
# UNIFI_MCP_TAILSCALE_SOCKET_PATH=/absolute/private/directory/unifi-mcp.sock
UNIFI_SITE_API_KEY=<optional Site Manager API key>
UNIFI_SITE_MANAGER_LOCAL_HOST_ID=<optional explicit host ID>
```

`UNIFI_SITE_API_KEY` enables fleet tools and ISP history. `UNIFI_SITE_MANAGER_LOCAL_HOST_ID` is required only to enrich this local controller's device responses; obtain the opaque ID with `unifi_site_manager` action `hosts`. No hostname or name-based heuristic is used. Capabilities and doctor verify the configured ID against paginated Site Manager hosts and report `mapped`, `notFound`, or `notConfigured` without returning the ID. The other optional variables are `UNIFI_DEFAULT_SITE_ID` and `UNIFI_TIMEOUT_SECONDS`. The tracked `.env.example` records the supported names only and must never contain resolved secrets.

From the Environment's **Destinations** tab, configure a local `.env` file at the persistent source checkout:

```text
/Users/cbeilman/source/personal/unifi-mcp/.env
```

The path is ignored by Git. 1Password mounts it as an in-memory FIFO and prompts for authorization when the connector reads it. Do not leave the mounted file open in an editor because local Environment files are not designed for concurrent readers. There is intentionally no service-account or plaintext fallback.

Set `UNIFI_ENABLE_LEGACY_READ_ENRICHMENT=true` only when port labels, STP-related state/configuration fields, switch-port VLAN/profile/PoE detail, current client traffic, device/client notes and comments, bounded client history, client-group membership, current Wi-Fi diagnostics, or System Log events are needed. The legacy-named variable is retained for configuration compatibility and gates all six private resource patterns. The same `X-API-Key` is used; no administrator username/password session or browser cookie is introduced. The enrichment adapter reads devices from the fixed legacy `/proxy/network/api/s/{site}/stat/device` resource, port profiles from fixed `/proxy/network/api/s/{site}/rest/portconf`, and active clients from the fixed private `/proxy/network/v2/api/site/{site}/clients/active?includeTrafficUsage=true&includeUnifiDevices=true` resource. It returns only:

- device/client IDs and MAC addresses needed to identify projected records;
- port index, custom label, controller-native STP-related state and configuration fields, uplink flag, and selected STP mode fields;
- configured PoE mode and live `poe_power` watts when valid;
- native and allowed-tagged networks resolved to redacted official names and VLAN IDs through an at-most-200-network inventory;
- applied port-profile name resolved through an at-most-500-profile fixed response; and
- `note`, `notes`, `comment`, and `comments` free text.

Device enrichment processes at most 1,000 private devices and 256 ports or overrides per device. Private network/profile identifiers are internal join keys and are never returned. Missing network/profile joins are `unresolved`; unsupported fields are null or `unavailable`. Official link speed/state and PoE enabled/standard/state remain visibly separate from private configured state and live watt telemetry. Voltage/current are not projected because their unit semantics have not been verified, and the normalized UniFi UI Edge/Participant STP role remains unavailable rather than inferred.

Raw private responses, authentication material, device keys, unrelated port fields, and all other fields are discarded before tool output is built. Selected free text is passed through the connector's secret redactor, including inline password, token, API-key, PSK, and private-key patterns. An unavailable or malformed optional port-profile or official network-inventory response leaves existing device enrichment intact and reports only the dependent fields and source as unavailable. Core enrichment failures are reported under `_connector.legacyReadEnrichment` without failing the official read. Device overview pages do not claim device-details port provenance; official per-port operational data is available only when the official device-details response supplies it.

### Current client traffic

`unifi_client_traffic` joins the complete bounded official connected-client
inventory to the fixed active-client private response by normalized MAC address.
It returns at most 200 clients (default 25), optionally filters one MAC, and
ranks by `receivedBytes`, `transmittedBytes`, or `combinedBytes`. Official pagination
is capped at 2,000 clients; the private source is capped at 5,000 records.
Private-only records never create a connected client. An unavailable,
unsupported, malformed, or internally contradictory private response preserves
the official client inventory with null traffic values and explicit unavailable
source metadata.

`receivedBytes`/`rx_bytes` and `transmittedBytes`/`tx_bytes` preserve the
controller's source-relative direction at observation time. The observation
perspective, reset, rollover, and accounting window are undocumented, so the
connector does not label these counters client upload/download. The private
`rx_bytes-r` and `tx_bytes-r` values are suppressed because their perspective,
unit, and sampling window have not been verified; normalized rate fields remain
null and the connector never derives a rate. Packet counters use the same
source-relative received/transmitted naming when valid. Zero remains zero,
while missing, malformed, negative, or out-of-range fields are null.
`combinedBytes` is derived only when both directional counters are available,
and null sort values rank after available values. Every response includes its
observation timestamp, limits, source authority, provenance, and counter/rate
semantics.

`unifi_clients` action `history` is a separate, opt-in read and does not change
the `list` or `get` actions. Network `10.5.67`'s authenticated client UI was
verified to issue the fixed GET:

```text
/proxy/network/v2/api/site/{site}/clients/history?onlyNonBlocked=true&includeUnifiDevices=true&withinHours={hours}
```

The action accepts only the UI's bounded `historyHours` values: `24`, `72`,
`168`, `336`, `720`, or `4320`; it deliberately rejects the UI's all-time
value. `offset` and `limit` provide connector-side pagination independently
over each returned classification, with a maximum limit of 200. The controller
history response itself is capped at 10,000 records. Absence classifications
additionally require a complete single-page envelope with `offset=0`, `count`
matching `data`, a positive `limit`, `totalCount=count`, `hasMore=false`, and
no continuation token. Network `11.2.51` returned an unwrapped history array.
The journal reports `historyCompletenessUnknown` for that form and retains
validated observations. An empty array provides no evidence of client absence.
Unwrapped arrays, missing completeness metadata, and
partial or contradictory pagination remain positive evidence only for journal
collection; the interactive history action returns `status: notSupported`
with empty classifications. Official current-client pages must also match
their declared count, offset, limit, and total count.

Network `10.5.67` may include a `TELEPORT` pseudo-client without a MAC address
in the bounded history response. Because history reconciliation and the journal
use MAC addresses as their only client join key, the connector counts and
suppresses exactly those MAC-less `TELEPORT` records. Any other missing,
malformed, or duplicate MAC still fails the history source closed. Tool,
collection, and doctor metadata report the suppression count.

The response keeps three data grains visibly separate:

- `currentlyConnectedClients` comes from the official
  `getConnectedClientOverviewPage` operation and is authoritative for current
  name, MAC address, IP address, state, and connection time when present.
- `offlineClientsWithinWindow` contains non-blocked private history records
  absent from the current official feed. It may include historical name, MAC,
  IP, and `last_seen` evidence, but never overwrites a current record.
- `groupMembersWithoutHistory` contains configured client-group MAC members
  absent from both the current official feed and the complete bounded history
  response. Group membership alone supplies no name, IP address, last-seen
  evidence, or online state.

All three classifications can include projected group IDs and redacted names
from the fixed client-group resource. Total configured memberships are capped
at 10,000, and one response page can project at most 5,000 group references.
Per-field provenance identifies the source, authority, and availability of
every projected data field, including derived and unavailable values. Metadata
reports requested and effective windows, source collections,
per-classification pagination, truncation, safety limits, online/offline
counts, suppressed MAC-less `TELEPORT` records, missing-field counts, exact
audit scope, and limitations. A missing
endpoint or unrecognized history, current-client, or group response returns
`status: notSupported` with empty client arrays and identifies the exact
failing source; raw private records are never returned.

`unifi_client_groups` separately sends a fixed GET to
`/proxy/network/v2/api/site/{site}/network-members-groups`. The group reader
and journal accept the UUIDs observed on Network `11.2.51` and legacy
24-character hexadecimal IDs. Network `10.5.67`
was live-verified to accept the existing Integration API key and return 14
configured groups with group ID, name, type, and member MAC addresses. The
`list` action returns projected group definitions and can optionally include
the member MAC addresses. The `audit` action joins those memberships to the
official connected-client list and reports connected clients with no group
assignment. Because the official contract exposes connected clients rather
than complete offline history, the audit explicitly does not claim to identify
ungrouped offline clients. No client-group create, update, reorder, or delete
operation is exposed.

### Current Wi-Fi diagnostics

`unifi_wifi_diagnostics` reads only the fixed active-client and `stat/device`
resources named above. It returns at most 200 clients and 100 AP-radio records
(defaults: 100 and 50), with an optional exact client-MAC filter. The response
is a fresh current-state projection; it does not read or extend the client
journal. Wired and transport-unknown active records are excluded before the
client limit is applied. Source processing fails closed above 5,000 client
records, 1,000 device records, 16 entries in either radio array on one device,
or 2,000 projected radios.

The explicit client allowlist covers controller-reported AP/radio association,
band, channel and width, RSSI, noise floor, SNR, signal quality and Signal
Balance classification, PHY rates, MCS/NSS/MIMO, Wi-Fi standard, bounded
retry/error counters or rates, association/roam evidence, power-save state,
and DHCP lease/failure/APIPA state. The AP-radio allowlist combines configured
`radio_table` fields with effective and operational `radio_table_stats` fields,
including transmit power, channel/width, utilization, interference, noise,
station count, and retry/error telemetry. This lets one response correlate an
associated client's signal with its AP and compare current conditions across
AP radios.

`association.associatedAt` accepts only an explicit controller association
timestamp; the controller's broader `first_seen` value is not relabelled as a
current association. `association.associationDurationSeconds` is derived from
that validated epoch relative to the response's `_connector.observedAt`; an
absent, non-epoch, or future association value produces `null`, and a raw epoch
or duration-like controller value is never passed through as elapsed time.
Radio configuration and statistics are correlated only by a recognized radio
identifier. Anonymous records remain separate rather than being paired by
array position.

Every supported field is present with `null` when the controller or firmware
does not expose a recognized version-specific alias. Direct SNR takes
precedence; otherwise SNR is derived only when both RSSI and noise are present.
APIPA is derived from a validated `169.254.0.0/16` IPv4 address only when the
controller provides no direct APIPA field. `_connector` identifies both fixed
sources, configured-versus-operational radio provenance, derivations, limits,
redaction, and version-drift behavior. Unknown fields and raw private responses
are discarded.

This deployment currently has no adopted UniFi gateway or UniFi access points.
Clients seen through eero and the managed switch may therefore lack direct
UniFi Wi-Fi/AP association, gateway-derived network context, or other
connection telemetry. The connector reports those fields as unavailable and
does not infer a direct cable, radio, VLAN, or physical path through eero.

### Optional client observation journal

The client journal is a separate, opt-in local data grain. It does not change
`unifi_clients list`, `unifi_clients history`, or `unifi_client_groups audit`.
It is disabled by default and creates nothing at process startup unless
scheduled collection is separately enabled. Enable the journal with both:

```text
UNIFI_ENABLE_CLIENT_JOURNAL=true
UNIFI_CLIENT_JOURNAL_DB_PATH=/absolute/private/path/client-journal.db
```

`UNIFI_CLIENT_JOURNAL_RETENTION_DAYS` defaults to 90 and accepts 1–3650.
`UNIFI_CLIENT_JOURNAL_MAX_MIB` defaults to 256 and accepts 16–4096. Explicit
collection also requires `UNIFI_ENABLE_LEGACY_READ_ENRICHMENT=true`; health
and journal queries need only the journal gate and path.

The parent directory must be local, non-symlinked, and private (`0700` or
stricter). The connector creates a missing parent as `0700` and maintains the
database, WAL, and SHM files as `0600`. The journal is not encrypted: it stores
projected household metadata such as normalized lowercase MAC addresses,
normalized IP addresses, bounded redacted names, timestamps, group IDs/names,
and field provenance in cleartext. It never stores controller responses,
request bodies, credentials, tokens, controller-internal IDs, traffic
counters, arbitrary JSON, or unrelated fields.

`unifi_collect_client_observations` and `journal collect` use the same
collection service. It
fetches controller data before opening the journal transaction, records
official connected state, bounded UI history, and configured group membership
as independent sources, and atomically persists the normalized result. Each
source is `complete`, `partial`, or `failed`; records validated before a source
became partial are positive evidence, but absence from an incomplete source is
never interpreted as disconnected, offline, no longer configured, or removed.
The collection result contains identifiers, timestamps, safe per-source
status/count/error metadata, and no client rows.

The journal query tools are:

- `unifi_client_changes`: source-specific complete baselines, with matching
  windows for UI-history comparisons. Omit `sinceTimestamp` for the previous
  successful source snapshot. Results use `connectedObserved`,
  `noLongerConnected`, `enteredHistoryWindow`, `leftHistoryWindow`,
  `fieldChanged`, `groupRenamed`, `membershipAdded`, and
  `membershipNoLongerConfigured`; the term “removed” is not used. Offline
  evidence is derived only when official-current and UI-history sources are
  both complete in the same collection.
- `unifi_client_observation_history`: chronological source-grained evidence
  for one normalized MAC, including source completeness and field provenance.
  Gaps carry no inferred state.
- `unifi_client_journal_health`: a filesystem-nonmutating inspection that
  returns `disabled`, `notInitialized`, `healthy`, `migrationRequired`,
  `newerSchemaNotSupported`, `unsafePath`, `corrupt`, or `oversized`, plus schema/WAL,
  size/retention, collection success, and quarantine metadata without client
  rows.
- `unifi_recover_client_journal`: the only recovery path. It requires and
  rechecks the corruption fingerprint from health, quarantines the active
  DB/WAL/SHM set, initializes a fresh migrated journal, and restores the old
  set if initialization fails. Recovery is never automatic.

All query operations use stable ordering and bounded pagination (default 100,
maximum 200) with total, returned, offset, truncation, and next-offset
metadata. Ordered checksummed migrations run transactionally only during
explicit collection or recovery. Read-only tools never create or migrate a
database and fail closed on unknown newer schemas. SQLite runs in WAL mode
with foreign keys, `synchronous=FULL`, incremental auto-vacuum, a bounded busy
timeout, separate pooled connections, and a process-local write semaphore.
Retention and size pruning delete whole collections; the configured active
DB/WAL/SHM cap takes precedence. Before deleting a collection for size, the
store requires a successful truncating WAL checkpoint and fully reclaims
already-free pages. If an active reader pins an oversized WAL, collection
fails closed without deleting another historical collection.

The locked dependency graph uses `Microsoft.Data.Sqlite` 11.0.0 and explicitly
pins its compatible `SQLitePCLRaw.bundle_e_sqlite3` 3.0.5 dependency.
Vulnerability warnings remain errors and are not suppressed.

#### Scheduled collection

The proposal is implemented as two explicit entrypoints:

```sh
dotnet unifi-mcp.dll --env-file=/absolute/path/.env \
  journal collect [--site-id UUID] [--history-hours HOURS]

dotnet unifi-mcp.dll --env-file=/absolute/path/.env serve-http
```

`journal collect` emits one compact, client-free JSON result. Exit code `0`
means complete, `3` means partial, `4` means all sources failed, `2` means
invalid configuration or arguments, and `1` means another operational failure.

The long-running HTTP host performs scheduled collection only when all three
gates are true:

```text
UNIFI_ENABLE_LEGACY_READ_ENRICHMENT=true
UNIFI_ENABLE_CLIENT_JOURNAL=true
UNIFI_ENABLE_SCHEDULED_COLLECTION=true
```

The interval defaults to 60 minutes and accepts 5–1440.
`UNIFI_SCHEDULED_COLLECTION_HISTORY_HOURS` accepts `24`, `72`, `168`, `336`,
`720`, or `4320`; an optional site ID must be a UUID. Startup examines the last
completed persisted collection and delays only until the next due time, so a
restart or sleep does not cause duplicate catch-up runs. A private sibling
lock file serializes CLI, tool, and scheduled collectors across processes.
Overlap is skipped safely, all operational errors are redacted, and the next
normal interval remains scheduled. Retention and size enforcement use the same
transactional journal rules described above.

`unifi_alerts` separately sends `{}` to `/proxy/network/v2/api/site/{site}/system-log/all`. Although the endpoint uses POST, it is a read-only collection query: callers cannot supply a body, path, or method. Network 10.5.67 was live-verified to accept the existing Integration API key and return up to 50 records with pagination metadata. The projection preserves controller-supplied event/key, raw description/title, severity, status, category/subcategory, type, target, timestamp, and a small allowlist from `parameters`, including IP address, affected clients, learn-more reference, object, console, count, platform, section, and administrator identifiers. Raw parameter objects and unrelated fields are discarded.

The projected STP values are controller-native evidence, not a normalized UniFi UI role. Live verification found no reliable direct field for the UI's **Edge** versus **Participant** column, and `stpState`, `isUplink`, `stpPortMode`, and `settingPreference` are not individually or collectively treated as a safe mapping. The enrichment therefore reports `normalizedUiStpRole.status` as `unavailable` and does not emit `uiStpRole`.

## Build and verify

```sh
dotnet restore --locked-mode
dotnet build UnifiMcp.slnx --configuration Release --no-restore
dotnet test UnifiMcp.slnx --configuration Release --no-restore
```

Run the live diagnostic without printing secrets:

```sh
/usr/local/share/dotnet/dotnet \
  src/UnifiMcp/bin/Release/net11.0/unifi-mcp.dll \
  --env-file=/Users/cbeilman/source/personal/unifi-mcp/.env \
  doctor
```

`--env-file /absolute/path/.env` is also accepted. The diagnostic checks configuration, successful secret injection, normal TLS validation, `/v1/info`, contract selection, site discovery, private enrichment, the fixed one-day client-history classification, the fixed client-group audit, the fixed System Logs query, non-mutating client-journal health, and—when configured—read-only Site Manager fleet access plus explicit local-host mapping. A configured host ID that is not visible to the Site Manager account makes Site Manager doctor status `degraded`.

## Pinode container deployment

The tracked Compose profile builds a multi-stage ARM64-compatible image from
digest-pinned .NET 11 SDK and ASP.NET runtime images. The runtime is non-root,
read-only, drops every Linux capability, enables `no-new-privileges`, and uses
a private Unix socket for the Tailscale Serve backend. It does not publish a
Docker port to the LAN. The container reaches UniFi
through `https://unifi.webbman.nyc` on the LAN and mounts Pinode's existing
system CA bundle read-only so normal certificate and hostname validation remain
enabled.

Prepare the state and secret paths on Pinode:

```sh
cd /srv/unifi-mcp
sudo install -d -m 0700 -o 1654 -g 1654 data
sudo install -d -m 0700 -o 1654 -g 1654 run
sudo install -d -m 0700 -o admin -g admin secrets
sudo install -m 0600 -o admin -g admin /dev/null \
  secrets/unifi-mcp.env
```

The secret file contains only values that must remain private:

```text
UNIFI_API_KEY=<Network Integration API key>
# UNIFI_SITE_API_KEY=<optional Site Manager API key>
```

All non-secret production settings are visible in `docker-compose.yml`.
Validate and deploy without printing the resolved environment:

```sh
sudo docker compose config --quiet
sudo docker compose build --pull
sudo docker compose up -d
```

The dedicated Tailscale Service is `svc:unifi-mcp`. Its policy grants
`group:network-admins` TCP 443 access and permits only `tag:pinode` to advertise
it. Pinode terminates HTTPS and proxies the Service to the private Unix socket.
Use Tailscale 1.98.9 or newer, and configure Serve as root:

```sh
sudo tailscale serve --yes --service=svc:unifi-mcp --https=443 \
  unix:/srv/unifi-mcp/run/mcp.sock
```

The production MCP URL is:

```text
https://unifi-mcp.nutria-newton.ts.net/mcp
```

The Compose profile accepts only `clint@webbman.nyc` as the authenticated
Tailscale identity. Add another identity deliberately to
`UNIFI_MCP_TAILSCALE_ALLOWED_USERS`; do not replace the allowlist with a
wildcard.

Verify the container, socket boundary, MCP handshake, scheduled journal, and
Service readiness:

```sh
sudo docker inspect unifi-mcp \
  --format 'running={{.State.Running}} status={{.State.Status}}'
sudo stat -c '%a %u:%g %F' run
sudo test -S run/mcp.sock
sudo docker compose logs --since 10m unifi-mcp
sudo tailscale serve status --json
sudo docker exec unifi-mcp \
  dotnet /app/unifi-mcp.dll journal collect --history-hours 24
```

The final command is an explicit extra collection and is therefore optional
during routine checks. Successful HTTPS MCP initialization from an allowlisted
tailnet user is the end-to-end acceptance test. A local TCP request cannot
reach the application because it has no TCP listener; a request without an
injected Tailscale identity returns `401`, and a mismatched `Host` or `Origin`
returns `403`.

Codex uses the Streamable HTTP endpoint directly:

```toml
[mcp_servers.unifi]
url = "https://unifi-mcp.nutria-newton.ts.net/mcp"
```

No API key or bearer token belongs in Codex configuration. Keep the old stdio
registration until the HTTP endpoint has passed a live initialize and tool
call, then remove the stdio command and restart Codex.

Rollback is failure-domain specific:

- Disable only remote MCP access with
  `sudo tailscale serve --service=svc:unifi-mcp --https=443 off`.
- Stop collection and HTTP together with
  `sudo docker compose down`; the journal and secret file remain.
- Restore the prior image/source bundle and run
  `sudo docker compose up -d` to roll back application code without replacing
  the journal.
- Do not copy a newer journal into older code unless that version explicitly
  supports the journal schema. Retain a pre-change DB/WAL/SHM backup when
  crossing schema versions.

## MCP tools

The server exposes 37 tools:

- Discovery, snapshots, and fleet data: `unifi_get_capabilities`, `unifi_get_site_snapshot`, `unifi_site_manager`, `unifi_isp_metrics`
- Grouped reads: `unifi_sites`, `unifi_devices`, `unifi_clients`, `unifi_client_traffic`, `unifi_client_groups`, `unifi_wifi_diagnostics`, `unifi_alerts`, `unifi_networks`, `unifi_wifi`, `unifi_hotspot`, `unifi_firewall`, `unifi_acl`, `unifi_switching`, `unifi_dns`, `unifi_traffic_lists`, `unifi_supporting_resources`
- Contract-defined read escape hatch: `unifi_read_operation`
- Client journal: `unifi_collect_client_observations`, `unifi_client_changes`, `unifi_client_observation_history`, `unifi_client_journal_health`, `unifi_recover_client_journal`
- Domain previews: `unifi_preview_device_change`, `unifi_preview_client_change`, `unifi_preview_network_change`, `unifi_preview_wifi_change`, `unifi_preview_hotspot_change`, `unifi_preview_firewall_change`, `unifi_preview_acl_change`, `unifi_preview_dns_change`, `unifi_preview_traffic_list_change`
- Contract-defined write preview: `unifi_preview_operation`
- Confirmed apply: `unifi_apply_change`

Official read tools support the contract's offset, limit, and filter parameters. Page responses include `_connector.truncated`; when true, request another page. `unifi_clients` actions `list` and `get` retain the official connected-client semantics; action `history` is the distinct bounded private classification described above and accepts `historyHours`, `offset`, and `limit`. `unifi_client_traffic` ranks a bounded official/private current-client join by nullable received, transmitted, or combined byte counters; it does not normalize source-relative rx/tx into upload/download or expose unverified rates. `unifi_client_groups` supports `list` and `audit`; `includeMembers=true` includes projected configured member MAC addresses. The group audit remains connected-only and does not silently become a history audit. `unifi_wifi_diagnostics` accepts bounded client/radio limits plus an optional exact client MAC and returns nullable, version-aware RF and DHCP/APIPA projections from fixed private resources. `unifi_alerts` accepts a local 1-50 limit over the first System Logs page and reports only validated, bounded integer page and total counts. Set `includeRead=false` to retain only records whose direct controller status is `NEW`; no meaning is inferred for other status values. Read responses also include observation/source metadata when their response shape can carry it. Device-detail and client responses include `_connector.contract` and `_connector.knownLimitations` when response coverage needs explanation. A site is auto-selected only if exactly one exists or `UNIFI_DEFAULT_SITE_ID` is configured.

`unifi_site_manager` actions are `hosts`, `host`, `sites`, and `devices`. List actions use `pageSize` from 1 to 500 and return an opaque `pagination.continuation`; pass it back as `nextToken` for the next call. `host` requires `hostId`; `devices` optionally filters by host. `unifi_isp_metrics` accepts interval `5m` or `1h`, duration `24h` for 5-minute metrics, duration `7d` or `30d` for hourly metrics, or explicit RFC3339 timestamps. Optional targeted queries accept an array of `{ hostId, siteId, beginTimestamp?, endTimestamp? }`.

Fleet inventory is projected before tool output. Host account profiles, email addresses, permissions, locations, UI assets, and undocumented application internals are discarded. Host identity/health/version, documented site metadata/statistics, and documented device/firmware/update fields are retained and recursively redacted.

When both `UNIFI_SITE_API_KEY` and `UNIFI_SITE_MANAGER_LOCAL_HOST_ID` are configured, local adopted-device reads add `_connector.siteManagerEnrichment`. Records are joined only by normalized MAC address and contain Site Manager cloud status, firmware/update state, note, and provider update time with explicit source/observation metadata. Local fields are never overwritten. Duplicate provider MACs are reported as ambiguous and are not joined; Site Manager failures never fail a successful local read.

Client `type` and `uplinkDeviceId` values are preserved as controller-reported observation data. The connector does not reinterpret them as proof of a direct cable, switch port, or Wi-Fi radio association when a third-party bridge such as eero may be in the path. Client responses include `_connector.topologySemantics` so callers can distinguish reported data from physical-topology inference.

Site-snapshot sections report `status` as `ok`, `notApplicable`, or `failed`, plus the source operation and observation time. The exact UniFi response code `api.firewall.zone-based-firewall-not-configured` is treated as `notApplicable` only for zone-based firewall policy and zone lists; unrelated 400 responses remain failures. The snapshot summary reports succeeded, not-applicable, and failed counts separately, and its root `_connector` object records contract status and known response limitations.

`unifi_read_operation` accepts an exact GET `operationId` plus named parameters. `unifi_preview_operation` accepts only a non-GET operation in the same allowlist. Neither tool accepts a URL or arbitrary HTTP method.

## Write workflow

All configuration changes use the same two-step protocol:

1. A preview tool performs reads only, validates the method/path/query/body, captures live state, checks known references, and returns a redacted before/proposed view with warnings and a random confirmation token.
2. After the user explicitly approves that exact preview, `unifi_apply_change` accepts only its opaque token. It re-reads state, rejects drift, consumes the token, and sends exactly one mutation.

Tokens are process-local, single-use, capped, and expire after five minutes. A failed drift check consumes the token. PUT domain tools treat the supplied body as changes over the current resource: absent fields are preserved, explicit `null` clears a field, nested objects merge, and arrays replace arrays. Network deletes with known references require an explicit preview override. Bulk voucher deletion resolves the exact matching voucher IDs and refuses previews that cannot fit into a single verified page.

The MCP metadata marks reads and previews read-only.
`unifi_collect_client_observations` is a local, non-destructive,
non-idempotent write. `unifi_recover_client_journal` and
`unifi_apply_change` are writable, destructive, and non-idempotent so Codex
can require conservative approval.

## OpenAPI contract

The repository vendors Ubiquiti Network OpenAPI `11.1.47`, retrieved from the controller on 2026-11-13, with 41 GET and 32 write operations. At startup the connector reads `/v1/info` and first probes the authenticated controller document at `/proxy/network/api-docs/integration.json`, followed by older integration-relative contract locations. Controller contract responses are capped at 2 MiB. A controller document is used only when both versions are non-empty and exactly match the live Network application, and then only to supplement response-schema capability detection for the same reviewed operation ID, method, and path. Response-schema graphs are limited to 4,096 reachable schema nodes and 16,384 traversal states per capability query; malformed or excessive graphs fall back to the embedded contract. Operation IDs, methods, paths, parameters, and request schemas always come from the reviewed embedded contract. Request objects reject undeclared properties by default, while annotation-only schema placeholders remain available for discriminator refinement and explicit JSON null values are validated against nullable schema semantics. Capabilities, read-response metadata, snapshots, and `doctor` report the machine-readable contract status.

The `10.5.67` review found the same 73 method/path operations and 379 component schemas as `10.4.57`. Its semantic schema changes correct recursive filter-expression references and add the `SHELLY` classification; it does not add official client history or traffic counters, client groups, System Logs, device/client notes, switch-port VLAN/profile/watt telemetry, custom switch-port labels, STP details, or the RF/DHCP fields used by Wi-Fi diagnostics. Those adapters therefore remain private, opt-in, projected, and provenance-labelled. The connector detects adopted-device label and STP capabilities from response-schema paths instead of hard-coding a version. Missing fields are reported with `source`, `scope`, `resolutionStatus`, `resolvedBy`, and `stillMissing` metadata. Successful legacy enrichment resolves labels and the projected STP-related fields separately under `_connector.legacyReadEnrichment`; the normalized UniFi UI Edge/Participant role remains explicitly unresolved.

Refresh is an explicit review step:

```sh
./scripts/update-openapi.sh 11.1.47 /absolute/path/to/openapi.json
dotnet test UnifiMcp.slnx
git diff -- contracts/unifi-network.openapi.json
```

The second argument can be an HTTPS URL or a local file downloaded from
Network's authenticated Integrations documentation. Omit it only when the
matching `developer.ui.com` versioned download is available. The script
validates the requested version, replaces deployment-specific server metadata
with stable generic UniFi server templates, and preserves existing key order
before vendoring the document. Supply only a reviewed official contract. Do
not silently refresh the embedded contract at runtime.

## GitHub Container Registry

The [container publishing workflow](../.github/workflows/publish-container.yml)
publishes multi-architecture images to
`ghcr.io/clintbnyc/nocsmith`. Deployment is a separate step.

For a manual ARM64 push to the same package, run `./scripts/publish.sh [tag]`.
The script uses `latest` when the tag is omitted.

A published stable GitHub release must use `vMAJOR.MINOR.PATCH` or
`MAJOR.MINOR.PATCH`, match both declared application versions, and point to a
commit on the default branch. A successful release publishes the exact version,
the full source commit as `sha-<40 hexadecimal characters>`, and `latest`.
Manual workflow dispatches publish only the full-commit `sha-*` tag, so a test
build cannot move a release tag. Pre-releases are intentionally skipped.

Every run restores locked dependencies, verifies formatting, runs the full
Release test suite, and checks the Git diff before it signs in to GHCR. The
workflow then builds `linux/amd64` and `linux/arm64`, publishes BuildKit
provenance plus an SBOM with the image, and verifies both platform manifests and
the repository-linking OCI source label by digest. GitHub Actions and the QEMU
and BuildKit helper images are pinned to immutable revisions. The job receives
only `contents: read` and `packages: write`; it authenticates with the
run-scoped `GITHUB_TOKEN`, not a stored registry password.

The first package publication is private. An authorized consumer can create a
classic GitHub personal access token with only `read:packages` and avoid putting
it in Compose, source control, image layers, or shell arguments:

```sh
printf '%s' "${GHCR_TOKEN}" | docker login ghcr.io -u GITHUB_USER --password-stdin
docker pull ghcr.io/clintbnyc/nocsmith:1.3.0
unset GHCR_TOKEN
```

For deployment and rollback, prefer the immutable digest recorded in the
workflow summary:

```sh
docker pull ghcr.io/clintbnyc/nocsmith@sha256:<published-digest>
```

After the first successful publication, verify under the organization's
**Packages** page that the package is linked to this repository, inherits only
the intended repository access, and grants this Actions repository write
access. Protect stable release tags with an appropriate repository ruleset so
only intended release operators can create or update them. Package visibility
is an operator decision in **Package settings**.
Public GHCR images can be pulled anonymously, but changing a package from
private to public is irreversible and exposes the compiled application and its
embedded contract even though the source repository remains private. The
repository currently does not declare a project license, so do not treat public
image availability as a license grant.

The workflow currently uses registry-native BuildKit provenance and an SBOM. It
does not yet publish a separate GitHub-native artifact attestation; add that as
a separate reviewed workflow change if signed GitHub identity attestations are
needed.

## Codex registration

### Stable local publish

A worktree build path disappears when that worktree is removed. Before cleaning up a verified worktree, publish it to the stable local connector directory:

```sh
./scripts/publish-local.sh
```

The script restores locked dependencies, runs the complete Release test suite, publishes into a new versioned directory under `~/source/personal/mcp-connectors/unifi-mcp/releases/`, and atomically switches the `current` symlink only after all prior steps succeed. Symlink activation supports BSD/macOS and GNU `mv` semantics. It never copies `.env` or resolved secrets. Existing releases remain available for manual rollback; the script does not prune them.

An alternate absolute destination may be supplied as the first argument. The default durable entrypoint is:

```text
/Users/cbeilman/source/personal/mcp-connectors/unifi-mcp/current/unifi-mcp
```

Run the published diagnostic with the locally mounted 1Password Environment file:

```sh
/Users/cbeilman/source/personal/mcp-connectors/unifi-mcp/current/unifi-mcp \
  --env-file=/Users/cbeilman/source/personal/unifi-mcp/.env \
  doctor
```

After the published `doctor` succeeds, register the stdio server without putting the key in Codex configuration:

```sh
codex mcp add unifi -- \
  /Users/cbeilman/source/personal/mcp-connectors/unifi-mcp/current/unifi-mcp \
  --env-file=/Users/cbeilman/source/personal/unifi-mcp/.env
```

Equivalent `~/.codex/config.toml` settings are:

```toml
[mcp_servers.unifi]
command = "/Users/cbeilman/source/personal/mcp-connectors/unifi-mcp/current/unifi-mcp"
args = [
  "--env-file=/Users/cbeilman/source/personal/unifi-mcp/.env",
]
cwd = "/Users/cbeilman/source/personal/mcp-connectors/unifi-mcp/current"
startup_timeout_sec = 30
tool_timeout_sec = 90
default_tools_approval_mode = "writes"
```

Restart Codex after registration and approve the 1Password prompt when the connector first reads the mount. The durable Mac configuration and runbook should be updated only after `doctor` and representative MCP calls succeed.

The 11.1.47 contract retains 41 GET and 32 write operations. Changes include
firewall flow reporting and source-domain filters, switch-stack units and LAG
member schemas, WAN references, and wireless radio power modes and 802.11ah.
Private-adapter verification versions remain historical evidence, not claims
of live validation against 11.1.47. Site Manager uses its independent stable-v1
API; Network application version numbers do not version Site Manager.
