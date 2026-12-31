# Changelog

## [Unreleased]

## [0.15.1] - 2026-12-31

- Update the API to Hono 4.13.26 and both services to HiveCommon 0.15.0.

## [0.15.0] - 2026-12-22

- Keep public scripts readable by the non-root container during a Compose
  upgrade under a private umask. Upgrade records and configuration stay private.

- Pin the Prisma CLI dependency mysql2 to 3.25.0 for GHSA-f763-mv98-7rv9.
  The application continues to use PostgreSQL.

- Standalone upgrades recognize digest-pinned HiveXUI Ops images alongside the full
  image. Compose selects HiveXUI Ops 0.31.0 in local mode.

- Internal cleanup: ingest writes each source's state once per batch instead of once per
  event, and unused code and dependencies are removed. No behaviour change.

## [0.14.2] - 2026-12-16

- Update the shared Hive Common dependency in the security API to 0.13.0.

- Update the standalone console to the HiveXUI 0.25.1 suite image from HiveMagnus.

## [0.14.1] - 2026-12-12

- Use the Agent ingress path for HiveMem audit exports. Hold linked polls when
  directory discovery fails and keep external polling available.

- The README says how Hive 4 installs Cindertrace: as an optional Ops component, with
  `./hive.sh add cindertrace`, not through the Hive 3 `full` profile.

## [0.14.0] - 2026-12-11

- Discover audit feeds from approved Hive 4 Agent servers. The collector uses each link's
  certificate authority and scoped audience, and preserves its per-installation checkpoint.

- Rebuilds the suite container images with Node.js 26.15.0.
- Suite audit collection adds ChatterMost and Emberfold (`chattermost` and `emberfold` audit sources; `emberfold` is a new event source) and can pull one product from several installations (suite v4 Agent servers): a source in `SECURITY_COLLECTOR_AUDIT_SOURCES_JSON` may name its `installationId`. Each installation keeps its own checkpoint under `<installationId>:<source>` and takes exactly the audience `<source>@<installationId>`; no two sources may share a URL. The collector stamps the installation on every event it reads, never trusting one a record claims, and a new installation reads from its own checkpoint. To carry a plain checkpoint during an in-place conversion of the same feed, opt in with `carryLegacyCheckpoint: true`. A `410` with `earliest_available_cursor` becomes a `<product>.audit.export_gap` event and collection resumes after the gap. Switching from the older ChatterMost export to the audit export resumes from its numeric checkpoint; use only one of the two. Sources without `installationId` behave exactly as before, and their stored checkpoints keep working. No migration: installation checkpoints are rows of the existing source state table, left out of source lists. Upgrade the API before a collector that uses `installationId`; an older API refuses those checkpoint keys. See [integrations](docs/INTEGRATIONS.md#several-installations-of-one-product).

## [0.13.1] - 2026-12-04

- Retention processes expired events, evidence and cases in bounded batches. Each event batch commits its deletion receipt with the deletion so a retry resumes from remaining rows.

## [0.13.0] - 2026-12-03

### Security

- Local sign-in limits can no longer be used to keep an account out. Before, every sign-in attempt counted against the account before the password was checked: eleven attempts in 15 minutes on a known user name, from anywhere, made the API refuse that account's correct password, and a few slow connections could hold every sign-in place while they waited. Now only failed sign-ins count. A client address is refused after 5 failures for one account or 20 in all, as before; failures from other addresses only add a wait of at most 2 seconds to that account's sign-ins and never refuse them. A waiting sign-in no longer holds a place, one address can have two passwords checked at a time (eight in all), and `POST /api/v1/auth/local/login` has its own limit of 30 requests a minute for each client address, which answers `503` when Redis is unavailable. A request for the authenticator code (password right, no code sent yet) is not a failure. See [failed sign-in limits](docs/BROWSER_AUTH.md#failed-sign-in-limits).
- A refused sign-in client is written to the audit records and the UI security log once when the refusals start and then at most once a minute for each address. Before, every refused request wrote a database audit row and a synced line to `ui-security/events.jsonl`. `/metrics` counts the refusals that were not written as `security_fusion_sign_in_refusals_not_recorded`.
- One unexpected syslog line no longer stops UI sign-in records from being collected. The collector used to stop at a line under a UI application name that came from a host outside `UI_SECURITY_SOURCES_JSON`, or was not a valid record, and tried it again on every poll until Loki's retention removed it; no sign-in record after it was read, so failed sign-ins went unseen. Such a line is now dropped and counted, the source is reported `degraded` with the count for 15 minutes after the last one, and collection goes on. Where every configured host is an IP address, the Loki query also asks only for lines from those hosts (`| syslog_source_ip=~"…"`). See [integrations](docs/INTEGRATIONS.md).
- The ChatterMost case notification sends the case title and summary as literal text. Both come from collected events, and they went into the message as written, so an event could name `@channel` or a person, or add formatting and links that read like part of the notice. Each is now one inline code span on its own line, with line breaks and hidden or text-reordering characters removed, a length limit (200 and 500 characters) and no working mentions or links. The first line and the `Case:` line are unchanged.
- The optional UDP inputs (syslog CEF and NetFlow, off by default) accept datagrams only from allowed senders. Before, with `SECURITY_FUSION_BIND` set beyond loopback, any host that could reach the port could send a datagram that became an alert. The new `SECURITY_FUSION_UDP_SENDERS` lists the IP addresses and CIDR ranges allowed to send; it is required when the bind address is not loopback, and the collector refuses to start without it. Bound to loopback, only loopback senders are accepted, as before. Other datagrams are discarded before parsing and counted in the log. Events from datagrams also have their own queue budget (`SECURITY_FUSION_UDP_QUEUE_MAX_EVENTS`, default a quarter of the queue), so a flood cannot take the places polled sources need. See [integrations](docs/INTEGRATIONS.md).
- The API requires collector secrets of at least 32 characters (`SECURITY_FUSION_COLLECTOR_CREDENTIALS_JSON` and `SECURITY_FUSION_INGEST_SECRET`); it accepted 16. The collector has always required 32, and `npm run init` and the Hive suite installer generate 64, so installations they wrote are unaffected.
- `@hivemagnus/hive-common` 0.12.1 (from 0.11.1) in the API and the collector. The API reads the identity provider's key set (`OATHWEAVE_JWKS_URL`) with a 256 KiB limit and checks that it is a key set before using it. Before, whatever answered at that address could make the API read a body of any size while verifying a token. A larger or malformed answer refuses the token: the API answers `401 UNAUTHORIZED` (`Invalid or unlinked identity session`), as for any identity token it cannot verify. From 0.12.0, a token whose `act` (delegation) claim is malformed is refused the same way; Oathweave never issues one. No setting changes.

### Upgrade notes

- Sign-in limits: no setting changes. Counts from the release before run out within 15 minutes of the upgrade. If you alert on the number of `auth.login_throttled` records, expect at most one a minute for each client address.
- UDP inputs: if `SECURITY_FUSION_UDP_ENABLED=true` and `SECURITY_FUSION_BIND` is not a loopback address, add `SECURITY_FUSION_UDP_SENDERS` with the addresses of your gateway and flow exporters before upgrading, or the collector will not start. Installations with UDP input off (the default) or bound to loopback need no change.
- Collector secrets: if you wrote a collector secret by hand and it is shorter than 32 characters, replace it on both sides before upgrading. With ingestion on, the API does not start with a shorter one.
- Chat notifications: the title and summary lines of a case notification are now wrapped in backticks. Anything that reads those two lines from the channel should strip them.

No database migration is required.

## [0.12.2] - 2026-12-02

### Security

- OpenSSL 4.0.4 in the image (CVE-2026-107494, CVE-2026-124709). No behaviour change.

No database migration and no setting changes are required.

## [0.12.1] - 2026-12-01

### Security

- The image and the package lock ship `cross-spawn` 7.1.2 (from 7.0.6) for GHSA-ghv9-86vm-4v8m (CVE-2026-137199, command injection when spawning batch files on Windows, fixed in 7.1.0). `argon2` pulls it in through `cross-env`, so it is in the runtime image's `/app/node_modules`; the Prisma CLI also uses it. The flaw affects Windows only and the Linux image was not exploitable, but the locked package carried the advisory and image scans reported it as critical. Lock-only change; no dependency ranges change.

No database migration and no setting changes are required.

## [0.12.0] - 2026-11-29

### Added

- Proser as a suite audit source. The collector accepts `proser` in `SECURITY_COLLECTOR_AUDIT_SOURCES_JSON` and pulls Proser Factory's HiveAuditRecord v1 export (`/api/v1/audit/export`, audience `proser`, scope `proser:audit:read`) like the other products; its records become `proser.<action>` events with the shared severity rules. `proser` is a new event source (confidence 0.9) and is in the collector's default `allowedSources` for new installations. Existing installations add `proser` to `allowedSources` in `SECURITY_FUSION_COLLECTOR_CREDENTIALS_JSON` before configuring the source. Needs a Proser release with the audit export.
- Inventory sync status. `GET /api/v1/security-fusion/inventory` (OPERATOR and ADMIN) reports `status` (`unconfigured`, `paused`, `pending`, `healthy`, `degraded` or `error`), a `message` such as `degraded: 2 nodes skipped (agent_tls_required: 2)`, the last attempt and success, counts by reason and the skipped nodes. `/overview` (also VIEWER) and `/summary` carry the same state without node names in a new, optional `inventory` field; existing fields are unchanged. When Magnus skips every node the sync is an `error`, not a success: the last success time does not move, a warning is logged and `security_fusion_inventory_sync_failures` grows. `/metrics` adds `security_fusion_inventory_degraded`, `_targets`, `_skipped_targets`, `_skipped_targets_by_reason{reason}`, `_sync_failures` and `_last_attempt_seconds`. An alert on `security_fusion_inventory_degraded` (or on `security_fusion_inventory_last_success_seconds` going stale) catches the lost agent TLS case.
- Counts, the `message`, the warning log and the `_skipped_targets_by_reason` series group skip reasons as `agent_tls_required`, `invalid_target` and `other` (any reason Magnus may add later), so a Magnus answer cannot create unbounded metric series or messages; the `message` is at most 300 characters. `/inventory` still shows each node's own reason (at most 64 characters). A sync that fails after nodes were skipped keeps reporting them (read back from the database, also after a restart): `message` reads `inventory HTTP 503; last known: degraded: 1 node skipped (agent_tls_required: 1)`, and `/inventory`, `/overview` and `/metrics` agree on the count.
- Embermend security signals. The collector marks an Embermend audit record that names a Magnus node with `embermendSignal`: `vulnerable-host` for a `high` or `critical` finding, and `execution-failed` or `execution-unknown` for an execution or reconciliation whose effect failed or is unknown. It gives each a summary naming the finding or execution and the node. Failed and unknown executions are now `high` (they were `medium`). The API opens or joins a `host-vulnerability` or `remediation-failure` case anchored on the node, in the network and endpoint domain, with investigation steps for each. A repeated `execution-unknown` for an execution already in the case (attribute `executionId`) is stored but not added to the case again. It only moves the case's `lastSeenAt` forward and counts in `security_fusion_evidence_coalesced`, so repeated reports cannot fill the case's evidence limit and crowd out other evidence about the node. See [Embermend security signals](docs/INTEGRATIONS.md#embermend-security-signals).
- Host aliases from the Magnus inventory. A case anchored on a `host` or `ip` entity that matches exactly one current inventory node (node ID, name, host name or agent address) also joins an open case under that node's other names. A node's Embermend, Wazuh, IDS and Magnus evidence therefore lands in one case. Ambiguous or unknown anchors, and removed or skipped nodes, keep only their own key. An alias only finds a case that is open and not archived: a resolved, false-positive or archived case is never joined or reopened through an alias, so a node at a reused address cannot be merged into the previous node's closed case. A closed case is still reopened by evidence under its own key, unless an open alias case exists. See [host aliases](docs/INTEGRATIONS.md#host-aliases-from-the-magnus-inventory).

### Changed

- Embermend records other than the new signals no longer pick a correlation family from keywords in their action name. For example, `embermend.plan.policy_authorized` used to open a `credential-abuse` case because its name contains `auth`. Such a record now opens a case only at `high` or above, as a `security-observation`.
- The built-in correlation rule is recorded as version 2 in `security_fusion_rule_versions`, listing the new families and the inventory aliases. The version 1 row is kept.
- The standalone Compose `ui` service pins HiveXUI 0.17.0 (`ghcr.io/cheftaco/hivexui:0.17.0@sha256:312112a7371fbb789c2f64c857c787bea14e165b03e5dd46f5c7ab8a6e708512`) instead of 0.12.1. Local mode keeps the same `ui/runtime.json` (`mode: "local"`, Cindertrace only). HiveXUI 0.16.0 added `/version.json` and 0.17.0 adds `/theme-boot.js` and a light theme that follows the viewer's system setting (the recovery shell has the theme menu too); the gateway forwards every non-API path to `ui`, so these static files need no gateway change (a gateway test now covers them). The suite has no Cindertrace-side change: Hive pins its own HiveXUI.
- `npm run verify` (and so CI) fails when a document names a version that is no longer current (`npm run check:doc-versions`): Cindertrace image tags, the HiveXUI release `docs/INSTALLATION.md` says the `ui` service pins (must match `compose.yaml`), links into a Hive suite release, and "Hive X.Y.Z pins …" claims, which name no version because the signed suite release manifest is their only source.

### Fixed

- Magnus inventory: a node Magnus leaves out of the export because it cannot safely target it (the new `skipped` list, reason `agent_tls_required` or `invalid_target`) is now recorded as skipped with its reason instead of looking gone, and the sync reports it. Before, `skipped` was dropped, every such node was quietly made ineligible, and the sync still looked fresh and successful, so a Magnus that lost its agent TLS configuration left no node eligible for containment with nothing to show for it. Skipped nodes stay ineligible for new actions (409 `TARGET_NOT_READY`, naming the reason); release of existing containment keeps working, and a node Magnus exports again is eligible on the next sync. A Magnus release without `skipped` works as before. See [inventory sync status](docs/INTEGRATIONS.md#inventory-sync-status).

### Upgrade notes

- Ship Cindertrace 0.12.0 with Magnus 3.7.0 or later, which sends the inventory `skipped[]` list (nodes Magnus cannot safely target, with their reason). An earlier Magnus does not send it, so Cindertrace cannot record or report skipped nodes and the inventory sync behaves as in 0.11.0.
- Proser audit source: existing installations add `proser` to `allowedSources` in `SECURITY_FUSION_COLLECTOR_CREDENTIALS_JSON` before configuring the `proser` source in `SECURITY_COLLECTOR_AUDIT_SOURCES_JSON`. New installations get it in the collector's default `allowedSources`. It needs a Proser release with the HiveAuditRecord v1 audit export.
- `npm run upgrade` moves a Compose installation's `ui` to HiveXUI 0.17.0 with the rest of the release, as for earlier pins (pulled before the downtime; the dry run reports `ui: updated`). A `ui` on an image other than `ghcr.io/cheftaco/hivexui` (a mirror or own build) keeps it (`kept-custom`). A rollback starts `ui` on its previous image.
- This release adds one additive migration, `20261128000000_inventory_skipped_targets` (two nullable columns, `skippedReason` and `skippedAt`, on `security_targets`). `npm run upgrade` applies it. **A Hive suite upgrade to a release that pins this Cindertrace needs `--allow-migrations`**: the suite's preflight runs Cindertrace's `--verify-current`, which fails on any pending migration. The schema profile stays `cindertrace-v2`.
- Rolling back to 0.11.0 code is safe for the running API. 0.11.0 never reads or writes the two columns, and both are nullable. Checked: 0.11.0's core integration suite passes against a database migrated by this release, and its migration command applies nothing there. Three caveats:
  - 0.11.0's `apply-migrations.mjs --verify-current` refuses the extra migration row ("Migration history is incomplete or contains unknown records"). After a Hive code-only rollback (which runs no schema verifier), upgrade forward to a release with this migration, not to another suite release that still pins Cindertrace 0.11.0.
  - Cindertrace's own `npm run upgrade -- rollback` still needs the release's `rollbackCompatible` declaration, and `release.json` declares `false`.
  - 0.11.0 does not clear `skippedReason`. After upgrading again, a node skipped before the rollback stays refused until the first sync, which runs at startup.
- The Embermend signals and host aliases add no migration and no settings. Events already stored keep their severity and cases. The new behaviour applies to events ingested after the upgrade.
- Host aliases take effect where Magnus inventory is configured. An open case can now gain evidence about the same node that arrives under another name. Earlier versions kept such evidence in separate cases.

## [0.11.0] - 2026-11-28

### Changed

- Dependabot now opens one grouped weekly pull request (group `hivemagnus`) for `@hivemagnus/*` package updates, so suite package bumps arrive together. Repository configuration only; nothing to do when upgrading.
- `@hivemagnus/hive-common` 0.11.1 (from 0.7.0) in the API, and now also in the collector. No setting changes. 0.11.0's `redactText()`, which scrubs the API's error messages, also masks a value whose name only ends in a secret word (`NODE_TOKEN=x`, `db_password: x`), so such a value in an error message now reads `[REDACTED]`.
- The collector's Oathweave client-credentials tokens (the Hive `security-exporter` client and the suite audit export clients) come from hive-common's `createServiceTokenProvider()` instead of two local copies. The Hive token is now cached between polls instead of fetched on every poll; a cached token is replaced at 80 % of its lifetime (in the background while it is still valid), one request is shared by concurrent polls, a failed token request is not repeated for 5 seconds, and a Hive audit or Router request answered 401 fetches a new token and retries once, and the Hive token endpoint may no longer redirect (the audit export token request already refused redirects). Error messages for a refused token request are unchanged (`Hive OAuth HTTP <status>`, `Oathweave token endpoint returned <status>`); other token failures use hive-common's fixed messages, which never include the response body. Token URLs stay HTTPS-only (as before, `HIVE_IAM_SECURITY_URL` and `SECURITY_COLLECTOR_AUDIT_OATHWEAVE_URL` must be HTTPS); a `HIVE_IAM_SECURITY_URL` with embedded credentials or a fragment, or a `SECURITY_COLLECTOR_AUDIT_OATHWEAVE_URL` with a query or fragment, now stops the collector at startup instead of producing a broken token URL.
- The API rate limit runs on hive-common's `/rate-limit` (`enforceRateLimit()` over the same Redis sliding window), and the client address behind the gateway or Hive's ingress is decided by its `resolveClientAddress()`. `CINDERTRACE_TRUSTED_PROXIES` keeps its values (addresses, CIDR ranges, host names such as `gateway`, `loopback`, `none`; default `loopback`), Redis keys, limits, the 429 `RATE_LIMITED` body with `Retry-After` and the 503 `RATE_LIMIT_UNAVAILABLE` answer are unchanged. Small differences: a forwarded IPv6 client is written in its canonical lowercase form (one client no longer gets two budgets by changing letter case), a forwarded hop written with a port (`198.51.100.4:51234`) is read as that address instead of ending the walk, and a Redis command error inside the limiter's pipeline now counts as the limiter being unavailable (503 on the sign-in and API routes) instead of letting the request through unnoticed.
- The Redis sliding window itself is now hive-common's `createRedisSlidingWindowStore()` instead of a local copy, with the same keys (`<REDIS_PREFIX><prefix>:<client>`), limits, a `Retry-After` of the whole window, and refused requests still counted. Each key's sorted set now keeps at most the newest `max + 1` entries, so a flood of refused requests no longer grows Redis memory; which requests are allowed or refused is unchanged. A discarded pipeline or an unreadable reply also counts as unavailable (503 on the sign-in and API routes); before, it was read as a count of zero and the request was let through. The `CINDERTRACE_TRUSTED_PROXIES` host-name check before hive-common's trusted-proxy match is unchanged, since hive-common does not resolve host names.

## [0.10.0] - 2026-11-26

### Security

- The API no longer accepts the retired standalone console's HS256 bearer tokens (issuer `cindertrace-console`, signed with `SECURITY_CONSOLE_TOKEN_SECRET`). Anyone who could read `.env` could mint a 60-second ADMIN token with it, and nothing shipped issues them any more. `SECURITY_CONSOLE_TOKEN_SECRET` is no longer required or read. The demo script now signs in as the local administrator; the in-process test suites use a test-only bearer secret (`CINDERTRACE_TEST_BEARER_SECRET`) that the API server refuses at startup.

### Added

- Cursor pagination for `/cases`, `/events`, `/entities`, `/evidence` and `/deletion-receipts`: responses carry `nextCursor`, `?cursor=` continues after the last row served, and `?limit=` (1 to 250) sets the page size. The first page is unchanged, so older cases are now reachable instead of only the newest 100 or 250. See [browser contracts](docs/BROWSER_CONTRACTS.md). Cases and entities are ordered by last activity, so one that gains activity while a client pages moves to the first page; the browser contracts describe it.
- Optional approval safeguards. `SECURITY_APPROVAL_MAX_AUTH_AGE_SECONDS` requires an approver to have signed in recently (401 `REAUTHENTICATION_REQUIRED` otherwise); `SECURITY_APPROVAL_DISTINCT_APPROVER=true` stops the administrator who previewed or requested an action from approving it (403 `DISTINCT_APPROVER_REQUIRED`). Both are off by default. See [approval safeguards](docs/INTEGRATIONS.md#approval-safeguards).
- `/metrics` reports `security_fusion_audit_append_failures`.
- Scheduled encrypted backups for Compose installations: the opt-in `backup` service (`docker compose --profile backup up -d backup`) writes a recovery archive every `CINDERTRACE_BACKUP_INTERVAL_HOURS` (default 24) to `CINDERTRACE_BACKUP_DIR` (default `/state/backups`), verifies it, then keeps the newest `CINDERTRACE_BACKUP_RETAIN` (default 7). With `CINDERTRACE_BACKUP_MAX_AGE_HOURS` set, `/metrics` also reports `security_fusion_backup_max_age_seconds` and `security_fusion_backup_stale`. The upgrade command stops and restarts the service with the application. See [scheduled backups](docs/MIGRATION.md#scheduled-backups).
- `GET /api/v1/audit/export` serves Cindertrace's own audit (approvals, evidence preservation, collector revocation, sign-ins and the rest) as HiveAuditRecord v1, oldest first, with the suite's `after`/`limit` paging; details are flattened and redacted with hive-common's `auditDetails()`. Readable by an ADMIN or by an endpoint-scoped credential (`SECURITY_AUDIT_EXPORT_TOKEN_SHA256`). See [Cindertrace's own audit](docs/INTEGRATIONS.md#cindertraces-own-audit).
- `/sources` reports each suite audit source's last poll: `lastPollAt`, `lastPollRecords` and `lastPollPages`, next to its checkpoint and last error. The collector sends them with its source status.
- More local accounts for standalone installations: `CINDERTRACE_LOCAL_ACCOUNTS_JSON` (or `_B64`) lists accounts with an Argon2id password hash, a role (`ADMIN`, `OPERATOR` or `VIEWER`) and an optional user ID, beside the administrator. Sessions carry the account's role, read live from the configuration; changing an account ends its sessions.
- Optional TOTP (RFC 6238) per local account (`totpSecret`) and for the administrator (`CINDERTRACE_ADMIN_TOTP_SECRET`). Sign-in takes the code as `totp`; without it the API answers 401 with `totpRequired: true`. Each code works once. See [more local accounts](docs/BROWSER_AUTH.md#more-local-accounts-roles-and-totp).
- Embermend findings collected from its audit export take their event severity from the finding (`details.severity`), and Embermend's `subject.nodeId` attaches a `host` entity, so findings and executions correlate with the host's other events.

### Changed

- Fresh Compose installations run HiveXUI 0.12.1, up from 0.12.0. `compose.yaml` names the version next to the digest.
- `npm run upgrade` now moves the `ui` service to the HiveXUI image the release pins. It pulls the image before the downtime, writes it to `.env` as `CINDERTRACE_UI_IMAGE`, restarts `ui` with the API and gateway and waits for it to be healthy; a rollback restores the previous `ui` image. An installation that runs another `ui` image (a mirror or its own build) keeps it. See [the HiveXUI ui image](docs/UPGRADING.md#the-hivexui-ui-image).
- Console-era setting names have Cindertrace names: `CINDERTRACE_PUBLIC_ORIGIN`, `CINDERTRACE_ADMIN_USERNAME`, `CINDERTRACE_ADMIN_PASSWORD_HASH`, `CINDERTRACE_ADMIN_PASSWORD`, `CINDERTRACE_ADMIN_ACCOUNT_ID` (each also as `_B64` where it had one) and `SECURITY_APPROVAL_MODE=local`. The `DASHBOARD_*` names and `SECURITY_APPROVAL_MODE=console` keep working; the API refuses to start when both spellings of a setting disagree, or when `SECURITY_APPROVAL_MODE` is not `local`, `console` or `external`. `npm run init` writes the new names and no longer generates `SECURITY_CONSOLE_TOKEN_SECRET`. See [setting names](docs/INSTALLATION.md#setting-names), which also lists the console-era wire values that stay frozen.
- New browser sessions carry issuer `cindertrace` and audience `cindertrace-browser` (unless `SESSION_ISSUER`/`SESSION_AUDIENCE` are set). Sessions issued with the old `cindertrace-console` values stay valid until they expire.
- The VIEWER role (an Oathweave `cindertrace:view` link or a VIEWER local account) can now read the summary: `/overview` (severity counts and source health; its `openCases` list stays empty for VIEWER), `/sources` and `/policies`. Before, every route answered 403. Cases, events, entities and the inbox feed still need OPERATOR.
- The read automation credential is no longer offered `GET /evidence`, which its OPERATOR role was always refused with 403.
- `@hivemagnus/hive-common` 0.7.0 (from 0.5.0), which also fixes quadratic regular expressions in its `/health` and `/errors` helpers (Cindertrace's routes are fixed paths, so this is maintenance). Error messages are scrubbed with its `redactText()` instead of a local copy.
- The image's build stage uses Node 26.13.1, the runtime's Node line (it used Node 24).
- CI runs the Compose and lab jobs on Node 24 and 26, and a new `npm run test:gateway` signs in and calls the API through the published gateway, then checks that sign-in throttling applies per client and ignores a caller's own `X-Forwarded-For`.
- The OpenAPI document's `info.version` is the API contract version (`1`) instead of a stale product version (`0.2.1`), and a test fails when the README's example image tag differs from the product version.

### Fixed

- A failed audit append after a committed request, approval, rejection, cancellation, expiry, evidence preservation or collector revocation no longer turns the reply into a 500. The change had already happened, so the client's retry was refused as `APPROVAL_ALREADY_USED`. The failure is now logged and counted in `security_fusion_audit_append_failures` instead.
- Releasing an isolation waits (up to ten seconds) for the dispatcher before answering, so the reply and the case activity carry the Magnus command ID instead of almost always `null` and `release_pending`.
- A malformed `SECURITY_PLUGIN_READ_DIGESTS_JSON` (it must map names to lowercase-hex SHA-256 digests) or `CINDERTRACE_OATHWEAVE_IDENTITIES_JSON` now stops the API at startup instead of failing every request with a 500. Both are parsed once per value instead of on every request.

### Upgrade notes

- The managed upgrade now restarts `ui` when the release pins a different HiveXUI image, and writes `CINDERTRACE_UI_IMAGE` to `.env`. A `compose.override.yaml` that sets the `ui` image itself stops the upgrade; set `CINDERTRACE_UI_IMAGE` there instead.
- Remove `SECURITY_CONSOLE_TOKEN_SECRET` from `.env` when convenient; it is ignored. Any script of your own that minted console tokens with it must sign in instead (local sign-in or Oathweave).
- This release adds one additive migration, `20261126000000_source_poll_stats` (three nullable columns on `security_fusion_source_state`). Run the upgrade with migrations allowed; a Hive suite upgrade that pins this release needs `--allow-migrations`. The schema profile stays `cindertrace-v2`. Older application code ignores the new columns, but no down migration is applied and `release.json` still declares `rollbackCompatible=false`, so moving back to 0.9.x means a verified restore of a pre-upgrade backup. Upgrade the collector and the API together to see poll counts; either works with the other's older version.
- Alert on `security_fusion_audit_append_failures` increasing: an audit append failure no longer fails the request.
- Startup now fails on invalid configuration instead of failing requests later. Check `.env` before upgrading: the API stops on an invalid `SECURITY_PLUGIN_READ_DIGESTS_JSON`, `CINDERTRACE_OATHWEAVE_IDENTITIES_JSON`, `CINDERTRACE_BACKUP_MAX_AGE_HOURS`, `SECURITY_APPROVAL_MAX_AUTH_AGE_SECONDS`, `SECURITY_APPROVAL_DISTINCT_APPROVER` or `CINDERTRACE_LOCAL_ACCOUNTS_JSON`; on a `SECURITY_APPROVAL_MODE` other than `local`, `console` or `external`; when a `DASHBOARD_*` setting and its `CINDERTRACE_*` name are both set to different values; and when `CINDERTRACE_TEST_BEARER_SECRET` is set.
- The `backup` service is in the new `compose.yaml`. An installation's own `compose.yaml` is kept by `npm run upgrade`; take the new one from the release (keeping your changes) to use it.
- Nothing changes for installations without extra local accounts or TOTP: the administrator signs in as before and keeps its sessions. Setting `CINDERTRACE_ADMIN_TOTP_SECRET` ends the administrator's current sessions. HiveXUI needs a code field before TOTP accounts can sign in through it.

## [0.9.0] - 2026-11-26

### Security

- Sign-in throttling and the API rate limits are keyed on the browser's address again instead of the gateway's. Every browser request reaches the API from the gateway (or Hive's ingress), so the per-source sign-in limit and the 120-per-minute API limit were one bucket shared by everyone: repeated failed sign-ins from anywhere could block all sign-ins. The gateway now appends the address it received each API request from to `X-Forwarded-For` and sets `X-Forwarded-Proto`; the API reads `X-Forwarded-For` only when the connection comes from a proxy listed in the new `CINDERTRACE_TRUSTED_PROXIES` (addresses, CIDR ranges, host names, `loopback`, `none`; default `loopback`), from the right, so a forwarding header written by the caller is never used. Compose sets it to `gateway`, and the managed upgrade adds `CINDERTRACE_TRUSTED_PROXIES=gateway` to `.env` when it is not set. In a Hive suite, set it to the ingress address. An invalid entry stops the API at startup. See [client addresses](docs/BROWSER_AUTH.md#client-addresses-behind-the-gateway-or-ingress).
- Successful sign-ins no longer count toward a source's sign-in limit; failed attempts still do.

### Fixed

- Approvals are refused with 503 `DISPATCH_DISABLED` while `SECURITY_DISPATCH_ENABLED` is not `true`, and action details report `responseAvailable: false`. Before, an approval succeeded and the action stayed in `dispatch_pending` for good, which also blocked `npm run upgrade`.
- Previews and approval requests not decided within ten minutes are cancelled by a sweep that runs every minute while security writes are enabled. The case gets a `containment.expired` activity, the approval row becomes `expired`, and the audit log records `security_fusion.action.expire`. They used to stay open and block `npm run upgrade`.
- Cancelling an action updates the action and its approval in one transaction and writes a `containment.cancelled` case activity and a `security_fusion.action.cancel` audit entry.
- The managed upgrade records the candidate's version from `package.json`. `release.json` no longer carries its own (stale) `version`.

### Changed

- Fresh Compose installations run HiveXUI 0.12.0 (the digest Hive 3.14.3 pins), up from 0.10.0. The managed upgrade still keeps the installation's `ui` image; set `CINDERTRACE_UI_IMAGE` to move an existing installation.

### Upgrade notes

- New setting `CINDERTRACE_TRUSTED_PROXIES` (default `loopback`). Compose sets it to `gateway` and the managed upgrade adds `CINDERTRACE_TRUSTED_PROXIES=gateway` to `.env` when it is not set. If another reverse proxy sits in front of the gateway, add it to `CINDERTRACE_TRUSTED_PROXIES`; in a Hive suite, set it to the ingress address. An invalid entry stops the API at startup.
- Approvals now fail with 503 `DISPATCH_DISABLED` while `SECURITY_DISPATCH_ENABLED` is not `true`, and undecided previews and approval requests expire after ten minutes.

No database migration is required.

## [0.8.2] - 2026-11-24

### Security

- The runtime image ships Zstandard 1.6.0 (`libzstd1` 1.5.7-r14 to 1.6.0-r0) for CVE-2026-124851, which affects zstd 1.5.1 to 1.5.7. The PostgreSQL clients pull in `libzstd1`; the runtime stage now requires `libzstd1>=1.6.0` and the image build fails if the installed `libzstd1` is older than 1.6.0.
- Override `effect` to 3.22.1 for CVE-2026-121707 (GHSA-7589-6fvf-x4pw). The Prisma CLI pulls it in through `@prisma/config`; it is used by `npm ci` checkouts and the image build stage, not shipped in the runtime image.

No database migration is required.

## [0.8.1] - 2026-11-18

### Added

- The collector reads IPFIX and NetFlow v9 flows from Loki. UniFi Network 11 no longer logs firewall hits as syslog lines with `SRC=`/`DST=`/`PROTO=`, so the `netflow` and `unifi_dns` sources went silent; a gateway's IPFIX export decoded by goflow2 (`-format json`) and shipped to Loki now feeds them. Each flow becomes a `netflow` observation of the same kind as before (`unifi.firewall.flow.summary`, `derivedFrom: loki-ipfix`, `ruleSet` `ipfix-outbound`, `ipfix-inbound`, `ipfix-internal` or `ipfix-transit`), plus `unifi_dns` network activity when either port is 53. MAC addresses are not kept.
- Sampled flow volumes. `sampledBytes` and `sampledPackets` are what the exporter recorded; `estimatedBytes`, `estimatedPackets` and `estimatedFlowCount` multiply them by the sampling rate, taken from the record's `sampling_rate`, else from the stream's `sampling_rate` label, else 1 (`samplingRateSource` says which). Five-minute summaries sum them and state the estimate and the rate in their summary.
- UniFi Network CEF lines (Activity Logging to a SIEM server) on the Loki path. Threat management, intrusion prevention and honeypot events become `unifi_ids` alerts (`unifi.ids.alert`), firewall events `unifi_ids` firewall alerts (`unifi.firewall.alert`), DNS filtering `unifi_dns` activity; each is ingested on its own, not aggregated, at UniFi's reported UTC time. Audit, monitoring, client, device and system events are skipped, so that an administrator signing in to UniFi Network does not correlate with Wazuh as an endpoint intrusion. CEF was only read by the UDP listener before.
- Quiet source signal. A source whose polls succeed but that has had no event for `SECURITY_FUSION_QUIET_AFTER_HOURS` hours (default 6, `0` turns it off) reports `degraded` with `no events for more than N hours`. `SECURITY_FUSION_QUIET_SOURCES` lists the watched sources (default `netflow`). After a restart the collector's start time is the baseline.

### Fixed

- Five-minute flow and firewall summaries no longer lose the rows of later polls. A summary's ID covered only its window and dimensions, so the second and later polls (every minute) of the same window produced the same ID, which the queue and ingest dropped as a duplicate; about four fifths of the rows of a busy window were not counted. The ID now also covers the rows a summary counts: later polls become further summaries, a replay of the same rows stays a duplicate. Summaries keep the `derivedFrom` of their rows.

### Changed

- `LOKI_QUERY` should select every stream of the gateway (syslog and flows), for example by a shared `exporter` label; see `docs/INTEGRATIONS.md`.

No database migration is required.

## [0.8.0] - 2026-11-17

### Removed

- The standalone console (`apps/security-console`, the Next.js app) and everything that only served it: its workspace, image build stage and runtime files, the bundled JetBrains Mono font, its CI staging steps and the console-only `CINDERTRACE_API_BROWSER_AUTH` setting. HiveXUI is Cindertrace's only UI. The console's own Oathweave sign-in (`docs/OATHWEAVE_CONSOLE.md`) is gone; in a Hive suite, HiveXUI signs in through Oathweave.
- Native systemd installations: the upgrade backend (`scripts/upgrade-native.mjs`, `--install`, `--archive`, `--sha256`), its runtime archive tooling (`npm run release:bundle`, `scripts/upgrade-artifacts.mjs`) and `examples/native-installation.json`. The upgrade command now upgrades Compose installations only.

### Changed

- Standalone and lab Compose installations serve HiveXUI in local mode at the same address (`https://localhost:3444`, lab `3445`). Two services replace `console`: `ui`, the HiveXUI 0.10.0 image pinned by digest (static files, internal only, read-only, its own unprivileged account), and `gateway`, `scripts/ui-gateway.mjs` from the Cindertrace image (read-only, no capabilities, no product secrets). The gateway terminates TLS, forwards `/api/cindertrace/*` to the API's `/api/v1/*` over verified HTTPS with only the `cindertrace_session` cookie, answers 404 for every other `/api/*` path, and serves everything else from HiveXUI. `npm run init` writes HiveXUI's `ui/runtime.json`, enables the API's local sign-in (`CINDERTRACE_BROWSER_AUTH_ENABLED=true`) for standalone installations too, and names the published port `CINDERTRACE_UI_PORT`.
- The release layout is now 2. The upgrade command refuses an installation that still has the `console` service; move a 0.7.x installation by the steps in `docs/UPGRADING.md`. Local sessions created by the 0.7.x console stay valid.
- The lab browser test (`npm run test:lab:browser`, CI `lab` job) drives HiveXUI through the gateway: wrong-password refusal, API sign-in and cookie, every Cindertrace page, all three lab stages, sign-out, and no request outside `/api/cindertrace/`. The upgrade rehearsal signs in through the gateway.

No database migration is required.

## [0.7.2] - 2026-11-17

### Security

- Update `next` to 16.4.6 for GHSA-mfr8-8qww-v76h. The standalone console is built with Next.js and is part of the runtime image.

No database migration is required.

## [0.7.1] - 2026-11-15

### Changed

- Update `@hivemagnus/hive-common` to 0.5.0. The API now uses its shared helpers where they give the same results as Cindertrace's own copies: the SHA-256 checks of static service, metrics and summary credentials and the local administrator login comparison (`/secrets`), the `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` headers on every response (`securityHeaders()`), and the `(occurredAt, id)` order of the HiveEvent feed. A comparison of strings of different length now takes about as long as one of equal length. Responses, status codes and feed cursors are unchanged.

No database migration is required.

## [0.7.0] - 2026-11-13

### Fixed

- The collector no longer retries a refused batch forever. The ingest API refuses a whole batch when one event breaks the event schema, is larger than 32,768 bytes or is nested deeper than 8 levels, and the collector put the refused batch back at the front of its queue, so one such event (for example a CEF datagram with an empty name, or an export row with a `kind` longer than 160 characters) stopped all later events and checkpoints. The collector now checks each event against the same limits before queueing it, drops one that can never be accepted, and logs the source and the failing field names, never the content.
- Deleting an archived case after its grace period now also deletes the case's assurance packets, which were left behind. The case deletion receipt counts them in `childCounts.assurancePackets`.
- A signed ingest request that fails because nonce storage is unavailable is answered 500 `INTERNAL_ERROR`. It was answered 409 `INGEST_REPLAY`, which is now kept for a nonce that has been used.
- An ingest nonce is kept until its signed timestamp can no longer pass the five minute skew check. A request stamped ahead of the API clock could outlive its nonce record by up to five minutes.
- `PATCH /api/v1/security-fusion/cases/:id` validates its body. A body that is not JSON, an `assignedTo` that is not a string or null, and an unknown `status` are answered 400 `VALIDATION_ERROR`; an unknown case is answered 404 `NOT_FOUND`. These were 500s, apart from the unknown status. Only `status` and `assignedTo` are recorded in case activity; the whole request body was recorded before.
- A request body that is not JSON is answered 400 `VALIDATION_ERROR` instead of 500 on the assurance, investigation, action preview and approval decision routes.
- `GET /api/v1/security-fusion/events?limit=` uses the default of 100 when `limit` is not a number, instead of answering 500.
- Stored event attributes and audit details redact sensitive keys whatever their letter case (`AccessToken`, `APIKEY`, `PrivateKey` and similar were kept), and keep nested arrays as arrays instead of turning them into objects.

No database migration is required.

## [0.6.1] - 2026-11-13

### Fixed

- Ingest no longer fails a whole batch with a 500 when one event carries a zero or out-of-range `observedAt`. The 15-minute correlation window subtracted from a zero time such as `0001-01-01T00:00:00Z` underflowed the database date range (SQLSTATE 22008). `POST /api/v1/security-fusion/ingest/events` now rejects each event whose `observedAt` is before `2000-01-01T00:00:00Z` or more than 60 minutes after receipt, stores the rest of the batch, and still answers 202. The response `data` gains `rejected`: one `{index, eventId, status: 400, code: "INGEST_TIMESTAMP_OUT_OF_RANGE", message}` per rejected event. The API logs each rejection's index, code, source and kind, and counts them in the `security_fusion_ingest_events_rejected` metric.
- The collector stamps Tailscale, Hive and ChatterMost events at receive time when the upstream timestamp is a zero time, the Unix epoch or unparsable. `tailscale status --json` reports `LastSeen` as the zero time for peers that are online, which produced these events. Event IDs are unchanged, so replays still deduplicate.

### Security

- Update `@hono/node-server` to 2.1.8 for GHSA-qv5m-9pm6-hqp3 and GHSA-jpvv-r467-5p4w.

No database migration is required.

## [0.6.0] - 2026-11-12

### Added

- Add the Security Fusion sources `hivemem`, `hiveskills`, `ardentstudio` and `embermend`, and a collector that pulls HiveAuditRecord v1 from each product's `GET <api>/v1/audit/export?after=&limit=` with an Oathweave client-credentials token. Configure it with `SECURITY_COLLECTOR_AUDIT_SOURCES_JSON` (`[{source, url, audience, scope}]`), `SECURITY_COLLECTOR_AUDIT_OATHWEAVE_URL`, `SECURITY_COLLECTOR_AUDIT_CLIENT_ID` and `SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET` or `_FILE`; each source may name its own client. Tokens are cached until shortly before expiry and refreshed once on 401. Sources poll independently and resume from their stored cursor checkpoint. Records map to `<product>.<action>` events whose severity follows the action (credential and permission changes high, deletes medium, reads info, failures one step higher), with `agent` entities from the record subject. See `docs/INTEGRATIONS.md`.
- Add `hiveAuditRecordSchema` to the contracts.

### Changed

- `npm run init` admits the four new sources for the generated collector. Existing collector credentials must add them to `allowedSources` before the audit collector is configured.

No database migration is required: sources are stored as text.

## [0.5.0] - 2026-11-12

### Added

- Add `GET /api/v1/hive/events`, a HiveEvent v1 feed for the HiveXUI inbox. It derives events from records Cindertrace already stores: case activity (`case.opened`, `case.reopened`, `case.severity.raised`, `case.closed`, containment approvals and rejections, containment results and isolation releases) and containment approval requests (`containment.approval.requested`). Case severity maps to `info` (info, low), `warning` (medium, high) or `critical`; failed and unknown containment outcomes are `critical`. Links point to HiveXUI's `/security-fusion/cases/<id>`, and a case's single agent entity sets `subject.actorId`, `agentRef` and `nodeId`. Pages are oldest first by `(occurredAt, id)` with an opaque cursor, cover the last 14 days, and are validated with `@hivemagnus/hive-common` before they are served. Authentication and roles match case reads: ADMIN and OPERATOR, 403 for VIEWER and for endpoint-scoped service credentials.
- Publish the feed's route and `hiveEventSchema` in the browser contracts and OpenAPI.

### Changed

- Require `@hivemagnus/hive-common` ^0.4.0 in the API.

No database migration is required.

## [0.4.0] - 2026-11-12

### Added

- Add the `agent` entity type. Its canonical value is `actor:<actorId>` (HiveMem agent ID), with `agent-ref:<nodeId>~<profile>` and `magnus-node:<nodeId>` recorded as aliases. Agent entities join cases without changing how existing cases are grouped.
- Add `entityType` and `entity` query parameters to `GET /api/v1/security-fusion/cases` to list the cases linked to one entity. The unfiltered response, limits and roles are unchanged; an invalid filter returns 400 `INVALID_ENTITY_FILTER`.
- Attach an `agent` entity to `magnus` events whose attributes carry `actorId`, or `nodeId` with `profile`. Current Magnus service health events carry only `nodeId`, so they gain no agent entity; `docs/INTEGRATIONS.md` describes what Magnus would need to send.

No database migration is required: entity types are stored as text and the filter uses the existing case entity index.

## [0.3.0] - 2026-11-12

### Changed

- Verify Oathweave resource tokens with the shared `@hivemagnus/hive-common` verifier and run its conformance vectors in the API tests. Cindertrace keeps its rules: user tokens only, exact `cindertrace` audience, required `clientId` and `roles` claims, no clock skew tolerance, an online session check on every use, and refusal responses unchanged (401). Identity links that name a `service:` or `system` account are now refused.
- Add `GET /health/live` and `GET /health/ready`. `/health` and `/ready` are unchanged.
- Read or generate a request ID (`x-request-id`, also `x-hive-request-id` and `x-correlation-id`) and W3C trace context for every API request, echo `x-request-id` on responses, and include it in API error log lines. Error response bodies are unchanged.

## [0.2.3] - 2026-11-11

### Security

- Require patched Node.js 24.22.3 or 26.13.1 for supported runtime lines and update container and CI pins.
- Upgrade Hono to 4.13.18 to include the tiny-chunk request-body memory exhaustion fix (GHSA-39q9-qp46-w8xg).

### Fixed

- Keep native release code readable by the application account when the upgrade runs under a restrictive umask. Verified upload snapshots and recovery records retain their private permissions; archive extraction still rejects escaping links.

## [0.2.2] - 2026-11-10

### Security

- Run containers on the pinned, patched Node 26 runtime with maintained system libraries.
- Use the maintained PostgreSQL 18 client pair for backup and restore. Restore archives with the matching or newer `pg_restore`; older clients may reject the archive header.

## 0.2.1 - 2026-11-05

### Security

- Remove npm, npx, corepack and yarn from the runtime image, and purge apt and libapt-pkg6.0 (dpkg and its package database stay). The API, console, collector, migration CLI (`node scripts/apply-migrations.mjs`, also with `--verify-current`) and password-hash CLI run on node alone. This removes the image's fixable HIGH findings: npm's bundled brace-expansion 5.0.9 (CVE-2026-102276, CVE-2026-102278) and undici 6.28.0 (CVE-2026-19534, CVE-2026-87018, CVE-2026-109383, CVE-2026-109869), and apt 2.6.1 (CVE-2026-109518).
- Compose's `migrate` service keeps its `npm run db:migrate` command, which managed upgrades require to stay unchanged. `/usr/local/bin/npm` in the image is a small script that runs only that migration with node and rejects every other npm command.
- The PostgreSQL 18.6 client tools copied into the image (pg_dump, pg_restore, psql and libpq) have no HIGH or CRITICAL findings. gosu is not copied.
- Trivy 0.70.0 reports no fixable HIGH or CRITICAL findings in the image. These Debian 12 findings have no fix available yet and remain: zlib1g CVE-2023-45853 (CRITICAL) and CVE-2026-76844, libldap-2.5-0 CVE-2023-2953, ncurses CVE-2025-69720, libsystemd0/libudev1 CVE-2026-16742, gzip CVE-2026-41992, util-linux CVE-2026-53613, CVE-2026-53615 and CVE-2026-78410, libacl1 CVE-2026-54369, and perl CVE-2026-9538.

## 0.2.0 - 2026-11-05

- Publish `ghcr.io/cheftaco/cindertrace` from version tags as a multi-architecture image built on
  native amd64 and arm64 runners, gated on CI, with provenance attestation and refusal to overwrite
  an existing version. Make the Dockerfile's PostgreSQL client library copy work on arm64.

- Add `RELAX_AUTH_LIMITS` for testing. Sign-in throttles rise to 10000 attempts per window with no retry delay, at runtime only. The API prints a warning at startup and `GET /health` reports `authLimitsRelaxed`. Behaviour without the setting is unchanged.

- Support an optional same-origin post-OAuth console landing path, rejecting unsafe
  redirect configuration before authorization code exchange.

- Add Oathweave OIDC/PKCE sign-in to the retained console with nonce and exact
  identity validation, API-owned encrypted resource sessions, live revocation,
  explicit product links and native recovery authentication. Keep shared identity
  outside legacy host administration and support verified private backchannels.

- Export immutable browser-safe request/response contracts, document consumed
  responses in OpenAPI, and verify real API wire records without changing
  authorization, approval or storage behavior.

- Add an isolated PostgreSQL/API and signed HTTPS dispatcher drill for exact-plan
  expiry, concurrent one-use approval, lost replies, invalid receipts and expired
  dispatch claims, without executing host operations.
- Move optional native browser sign-in, durable sessions, revocation, throttling and
  compatible authentication events into the API, preserving legacy Redis/signing
  state and explicit console delegation.
- Add a protected idempotent Argon2id initializer and read-only exact migration
  verification. Fence restored rehearsals from dispatch, collection, state writes
  and retention.
- Retain resource verifier transport/header exports in the packaged JWT runtime.
