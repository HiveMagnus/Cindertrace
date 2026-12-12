import { collectHiveSecurity, hiveTokenProvider } from "./hive.js";
import {
  readUiSecurityPage,
  UiDropLedger,
  uiSecurityQuery,
  uiWindowStart,
  uiApplications,
  type UiSources,
} from "./ui-security.js";
import { createHmac, randomBytes } from "node:crypto";
import { execFile } from "node:child_process";
import {
  createReadStream,
  existsSync,
  mkdirSync,
  statSync,
  readFileSync,
  writeFileSync,
  renameSync,
} from "node:fs";
import { createInterface } from "node:readline";
import { promisify } from "node:util";
import { join } from "node:path";
import type {
  SecurityFusionEvent,
  SecurityFusionEventBatch,
  SecurityFusionSource,
  SecurityFusionSourceReport,
  SecurityFusionSourceStatus,
} from "@cindertrace/contracts";
import { securityFusionSourceSchema } from "@cindertrace/contracts";
import { createCaFetch } from "@hivemagnus/hive-common/registry";
import {
  aggregateUnifiLokiEvents,
  externalEvent,
  parseCef,
  parseDnsmasq,
  parseFlowDatagram,
  parseUdmLokiEntry,
} from "./parsers.js";
import { quietSourceError, readQuietSourcePolicy } from "./source-quiet.js";
import {
  BoundedSecurityEventQueue,
  boundedFetch,
  parseBoundedJson,
  readSecurityCollectorRuntimeConfig,
  singleFlight,
  checkpointedPoll,
  ingestRejection,
} from "./runtime-security.js";
import { fetchCompleteLokiWindow } from "./loki-query.js";
import { listenUdp, readUdpListenerConfig } from "./udp-listener.js";
import {
  OathweaveTokenCache,
  configuredAuditSources,
  pollAuditProduct,
  readAuditExportConfig,
  type AuditSourceConfig,
} from "./audit-export.js";
import { linkedAuditDiscovery, pollDirectory } from "./linked-audit-sources.js";

const runtimeConfig = readSecurityCollectorRuntimeConfig();
const udpConfig = readUdpListenerConfig(process.env, runtimeConfig.maxQueueEvents);
const collectorStartedAt = new Date();
const quietPolicy = readQuietSourcePolicy(
  process.env,
  securityFusionSourceSchema.options,
);
const auditSources = readAuditExportConfig() ?? [];
const listConfiguredAuditSources = configuredAuditSources(auditSources);
const linkedAudit = linkedAuditDiscovery(auditSources);
const staticAuditProducts = new Set<SecurityFusionSource>(auditSources.map(({ source }) => source));
if (process.env["CHATTERMOST_SECURITY_EXPORT_URL"]) staticAuditProducts.add("chattermost");
const controlUrl = (
  process.env["CINDERTRACE_API_URL"] ??
  process.env["CONTROL_API_URL"] ??
  ""
).replace(/\/$/, "");
if (!controlUrl || new URL(controlUrl).protocol !== "https:")
  throw new Error("CINDERTRACE_API_URL must be HTTPS");
const ingestSecret = runtimeConfig.ingestSecret;
const collectorId =
  process.env["SECURITY_FUSION_COLLECTOR_ID"] ?? "cindertrace-collector";
const queue = new BoundedSecurityEventQueue(runtimeConfig.maxQueueEvents);
const cursors = new Map<string, string>();
const committedCursors = new Map<string, string>();
mkdirSync(process.env["SECURITY_FUSION_STATE_DIR"] ?? "state", {
  recursive: true,
  mode: 0o700,
});
const boundaryFile = join(
  process.env["SECURITY_FUSION_STATE_DIR"] ?? "state",
  "loki-boundary.json",
);
let boundary: { timestamp: string; fingerprints: string[] } | null = null;
const execFileAsync = promisify(execFile);
const sourceHealth = new Map<
  SecurityFusionSource,
  {
    status: SecurityFusionSourceStatus;
    lastEventAt?: string;
    error?: string;
  }
>();
let admittedSources: Set<SecurityFusionSource> | null = null;

function setSourceStatus(
  source: SecurityFusionSource,
  status: SecurityFusionSourceStatus,
  error?: string,
): void {
  const current = sourceHealth.get(source);
  sourceHealth.set(source, {
    ...current,
    status,
    ...(error ? { error: error.slice(0, 500) } : { error: undefined }),
  });
}

function enqueue(
  event: SecurityFusionEvent | null,
  datagramBudget?: number,
): boolean {
  if (!event) return true;
  const rejection = ingestRejection(event);
  if (rejection) {
    // Retrying cannot make this event admissible; drop it so its batch is not refused forever.
    console.error(`${event.source} event dropped before ingest: ${rejection}`);
    return true;
  }
  const currentHealth = sourceHealth.get(event.source);
  const latestEventAt =
    !currentHealth?.lastEventAt || event.observedAt > currentHealth.lastEventAt
      ? event.observedAt
      : currentHealth.lastEventAt;
  const result = queue.enqueue(event, datagramBudget);
  if (result === "full") {
    setSourceStatus(
      event.source,
      "error",
      datagramBudget !== undefined && queue.size < runtimeConfig.maxQueueEvents
        ? `UDP input reached its ${datagramBudget} queued event limit; event dropped`
        : `collector queue reached its ${runtimeConfig.maxQueueEvents} event limit; event dropped`,
    );
    return false;
  }
  sourceHealth.set(event.source, {
    status: "healthy",
    lastEventAt: latestEventAt,
  });
  return true;
}

function recordDisplacedEvents(events: readonly SecurityFusionEvent[]): void {
  for (const event of events) {
    setSourceStatus(
      event.source,
      "error",
      `collector queue reached its ${runtimeConfig.maxQueueEvents} event limit during retry; newer event dropped`,
    );
  }
}

function request(input: string | URL, init: RequestInit = {}, fetchImpl?: typeof fetch) {
  return boundedFetch(input, init, {
    timeoutMs: runtimeConfig.httpTimeoutMs,
    maxResponseBytes: runtimeConfig.maxResponseBytes,
    ...(fetchImpl ? { fetchImpl } : {}),
  });
}

const auditTokens = new OathweaveTokenCache({
  timeoutMs: runtimeConfig.httpTimeoutMs,
});
// Built at startup, so a token URL that is not HTTPS stops the collector here.
const hiveTokens =
  process.env["HIVE_IAM_SECURITY_URL"] &&
  process.env["HIVE_IAM_SECURITY_CLIENT_SECRET"]
    ? hiveTokenProvider({
        iamUrl: process.env["HIVE_IAM_SECURITY_URL"],
        clientId:
          process.env["HIVE_IAM_SECURITY_CLIENT_ID"] ?? "security-exporter",
        secret: process.env["HIVE_IAM_SECURITY_CLIENT_SECRET"],
        timeoutMs: runtimeConfig.httpTimeoutMs,
      })
    : null;

function signedHeaders(raw: string): Record<string, string> {
  const timestamp = new Date().toISOString();
  const nonce = randomBytes(18).toString("base64url");
  const signature = createHmac("sha256", ingestSecret)
    .update(`${collectorId}.${timestamp}.${nonce}.${raw}`)
    .digest("hex");
  return {
    "x-security-timestamp": timestamp,
    "x-security-nonce": nonce,
    "x-security-signature": signature,
    "x-security-collector-id": collectorId,
  };
}

async function flush(): Promise<void> {
  if (queue.size === 0) return;
  const pendingCheckpoints = Object.fromEntries(cursors);
  const savedCheckpoints = Object.fromEntries(committedCursors);
  const envelope = {
    schemaVersion: "1.0" as const,
    collectorId,
    sentAt: new Date().toISOString(),
    events: [],
  };
  const overhead = Math.max(
    ...[pendingCheckpoints, savedCheckpoints].map((checkpoints) =>
      Buffer.byteLength(JSON.stringify({ ...envelope, checkpoints })),
    ),
  );
  const events = queue.take(100, 262_144 - overhead + 2);
  if (!events.length)
    throw new Error(
      "Queued event exceeds the signed ingestion byte budget; checkpoint held",
    );
  const batch: SecurityFusionEventBatch = {
    ...envelope,
    events,
    checkpoints: queue.size === 0 ? pendingCheckpoints : savedCheckpoints,
  };
  const raw = JSON.stringify(batch);
  try {
    const { response } = await request(
      `${controlUrl}/api/v1/security-fusion/ingest/events`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...signedHeaders(raw),
        },
        body: raw,
      },
    );
    if (!response.ok) throw new Error(`ingest returned ${response.status}`);
    if (queue.size === 0 && batch.checkpoints) {
      for (const [source, cursor] of Object.entries(batch.checkpoints))
        committedCursors.set(source, cursor);
      if (boundary && boundary.timestamp === batch.checkpoints["unifi_ids"]) {
        const temporary = `${boundaryFile}.tmp`;
        writeFileSync(temporary, JSON.stringify(boundary), { mode: 0o600 });
        renameSync(temporary, boundaryFile);
      }
    }
  } catch (error) {
    recordDisplacedEvents(queue.requeueFront(events));
    console.error(error instanceof Error ? error.message : String(error));
  }
}

/** What the latest poll of each suite audit source read, reported with its status. */
const pollStats = new Map<SecurityFusionSource, { records: number; pages: number }>();
async function reportSourceStatus(): Promise<void> {
  if (sourceHealth.size === 0) return;
  const admitted = [...sourceHealth.entries()].filter(
    ([source]) => !admittedSources || admittedSources.has(source),
  );
  if (!admitted.length) return;
  const report: SecurityFusionSourceReport = {
    schemaVersion: "1.0",
    collectorId,
    sentAt: new Date().toISOString(),
    sources: admitted.map(([source, state]) => ({
      source,
      status: state.status,
      ...(state.lastEventAt ? { lastEventAt: state.lastEventAt } : {}),
      ...(committedCursors.get(source)
        ? { checkpoint: committedCursors.get(source)! }
        : {}),
      ...(state.error ? { error: state.error } : {}),
      ...(pollStats.get(source) ? { poll: pollStats.get(source)! } : {}),
    })),
  };
  const raw = JSON.stringify(report);
  const { response } = await request(
    `${controlUrl}/api/v1/security-fusion/ingest/source-status`,
    {
      method: "POST",
      headers: { "content-type": "application/json", ...signedHeaders(raw) },
      body: raw,
    },
  );
  if (!response.ok)
    throw new Error(`source status returned ${response.status}`);
}

async function hydrateCheckpoints(): Promise<void> {
  const { response, body: rawBody } = await request(
    `${controlUrl}/api/v1/security-fusion/ingest/checkpoints`,
    {
      headers: signedHeaders(""),
    },
  );
  if (!response.ok)
    throw new Error(`checkpoint hydration returned ${response.status}`);
  const body = parseBoundedJson<{
    data?: Record<string, string | null>;
    allowedSources?: unknown;
  }>(rawBody, "checkpoint hydration");
  if (linkedAudit && body.allowedSources === undefined)
    throw new Error("Linked audit discovery requires Cindertrace source admission");
  if (body.allowedSources !== undefined) {
    admittedSources = new Set(
      securityFusionSourceSchema.array().min(1).parse(body.allowedSources),
    );
    for (const [source, state] of sourceHealth)
      if (state.status !== "unconfigured" && !admittedSources.has(source))
        throw new Error(
          `Configured source is outside this collector's admission: ${source}`,
        );
    for (const source of linkedAudit?.products ?? []) {
      if (!admittedSources.has(source))
        throw new Error(`Linked audit product is outside this collector's admission: ${source}`);
    }
  }
  for (const [source, checkpoint] of Object.entries(body.data ?? {})) {
    if (checkpoint) {
      cursors.set(source, checkpoint);
      committedCursors.set(source, checkpoint);
    }
  }
  try {
    const parsed: unknown = JSON.parse(readFileSync(boundaryFile, "utf8"));
    if (
      parsed &&
      typeof parsed === "object" &&
      typeof (parsed as { timestamp?: unknown }).timestamp === "string" &&
      Array.isArray((parsed as { fingerprints?: unknown }).fingerprints) &&
      (parsed as { timestamp: string }).timestamp ===
        committedCursors.get("unifi_ids")
    ) {
      boundary = parsed as typeof boundary;
    }
  } catch {
    /* Missing local boundary means safe inclusive replay. */
  }
}

function udp(
  port: number,
  parser: (buffer: Buffer, address: string) => SecurityFusionEvent | null,
): void {
  listenUdp({
    port,
    config: udpConfig,
    // Datagram events have a queue budget of their own, so a flood of them cannot
    // take the places polled sources need.
    onDatagram: (message, address) =>
      enqueue(parser(message, address), udpConfig.maxQueuedEvents),
    onRefused: (total) =>
      console.error(
        `UDP port ${port}: ${total} datagram${total === 1 ? "" : "s"} discarded from senders outside SECURITY_FUSION_UDP_SENDERS`,
      ),
  });
}

async function pollJson(
  source: "hive" | "chattermost",
  url: string | undefined,
  token: string | undefined,
  allowCursorRecovery = true,
): Promise<void> {
  if (!url || !token) return;
  const requestUrl = new URL(url);
  requestUrl.searchParams.set("limit", "500");
  const cursor = cursors.get(source);
  if (cursor) requestUrl.searchParams.set("cursor", cursor);
  const { response, body: rawBody } = await request(requestUrl, {
    headers: { authorization: `Bearer ${token}`, accept: "application/json" },
  });
  if (response.status === 410 && allowCursorRecovery) {
    const expired = parseBoundedJson<{
      earliest_available_cursor?: string | null;
      earliest_available_sequence?: number | null;
    }>(rawBody, `${source} cursor recovery`);
    const recoveryCursor =
      expired.earliest_available_cursor ??
      (expired.earliest_available_sequence === null ||
      expired.earliest_available_sequence === undefined
        ? null
        : String(expired.earliest_available_sequence - 1));
    if (!recoveryCursor)
      throw new Error(
        `${source} export cursor expired without a recovery cursor`,
      );
    cursors.set(source, recoveryCursor);
    return pollJson(source, url, token, false);
  }
  if (!response.ok)
    throw new Error(`${source} export returned ${response.status}`);
  const body = parseBoundedJson<{
    events?: Record<string, unknown>[];
    data?: Record<string, unknown>[];
    nextCursor?: string | null;
  }>(rawBody, `${source} export`);
  for (const row of body.events ?? body.data ?? [])
    if (!enqueue(externalEvent(source, row)))
      throw new Error(`${source} queue full; checkpoint held`);
  if (body.nextCursor) cursors.set(source, body.nextCursor);
}

async function pollHiveIam(): Promise<void> {
  if (!hiveTokens) return;
  const next = await collectHiveSecurity({
    iamUrl: process.env["HIVE_IAM_SECURITY_URL"]!,
    tokens: hiveTokens,
    routerUrl: process.env["HIVE_SECURITY_EXPORT_URL"],
    checkpoint: cursors.get("hive"),
    request,
    enqueue,
  });
  cursors.set("hive", next);
}

async function pollTailscale(): Promise<void> {
  const token = process.env["TAILSCALE_SECURITY_TOKEN"];
  const tailnet = process.env["TAILSCALE_TAILNET"];
  if (token && tailnet) {
    const end = new Date();
    const start = new Date(end.getTime() - 2 * 60_000);
    for (const logType of ["configuration", "network"]) {
      const url = `https://api.tailscale.com/api/v2/tailnet/${encodeURIComponent(tailnet)}/logging/${logType}?start=${encodeURIComponent(start.toISOString())}&end=${encodeURIComponent(end.toISOString())}`;
      const { response, body: rawBody } = await request(url, {
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json",
        },
      });
      if (!response.ok)
        throw new Error(
          `Tailscale ${logType} logging returned ${response.status}`,
        );
      const body = parseBoundedJson<{ logs?: Record<string, unknown>[] }>(
        rawBody,
        `Tailscale ${logType} logging`,
      );
      for (const row of body.logs ?? [])
        enqueue(
          externalEvent("tailscale", {
            ...row,
            eventType: `tailscale.${logType}`,
          }),
        );
    }
    return;
  }
  const { stdout } = await execFileAsync("tailscale", ["status", "--json"], {
    timeout: 15_000,
    maxBuffer: 4 * 1024 * 1024,
  });
  const body = JSON.parse(stdout) as {
    Self?: Record<string, unknown>;
    Peer?: Record<string, Record<string, unknown>>;
  };
  for (const peer of [body.Self, ...Object.values(body.Peer ?? {})]) {
    if (!peer) continue;
    const stableId = String(
      peer["ID"] ??
        peer["PublicKey"] ??
        peer["DNSName"] ??
        peer["HostName"] ??
        "",
    );
    if (!stableId) continue;
    const online = Boolean(peer["Online"]);
    const ip = Array.isArray(peer["TailscaleIPs"])
      ? peer["TailscaleIPs"][0]
      : undefined;
    enqueue(
      externalEvent("tailscale", {
        id: `${stableId}:${online}:${String(peer["LastSeen"] ?? "")}`,
        timestamp: peer["LastSeen"] ?? new Date().toISOString(),
        eventType: online ? "tailscale.peer.online" : "tailscale.peer.offline",
        title: `${String(peer["HostName"] ?? peer["DNSName"] ?? stableId)} is ${online ? "online" : "offline"} on the tailnet`,
        hostName: peer["HostName"] ?? peer["DNSName"],
        ipAddress: ip,
        online,
      }),
    );
  }
}

function lokiEnvironment(name: "URL" | "QUERY" | "LIMIT"): string | undefined {
  return process.env[`LOKI_${name}`];
}

async function pollLoki(): Promise<void> {
  const baseUrl = lokiEnvironment("URL")?.replace(/\/$/u, "");
  if (!baseUrl) return;
  const credential = process.env["LOKI_READ_TOKEN"];
  if (!baseUrl.startsWith("https://") || !credential || credential.length < 40)
    throw Error("Loki requires verified HTTPS and a dedicated read credential");
  const endNs = BigInt(Date.now()) * 1_000_000n;
  const checkpoint = cursors.get("unifi_ids");
  const parsedCheckpoint =
    checkpoint && /^\d+$/u.test(checkpoint) ? BigInt(checkpoint) : null;
  const startNs =
    parsedCheckpoint === null
      ? endNs - 3n * 60n * 1_000_000_000n
      : parsedCheckpoint + 1n;
  const initialLimit = Number(lokiEnvironment("LIMIT") ?? "1000");
  const query = lokiEnvironment("QUERY");
  if (!query)
    throw new Error(
      "LOKI_QUERY must explicitly select the configured source stream",
    );
  const fetchPage = async (requestUrl: URL) => {
    const { response, body: rawBody } = await request(requestUrl, {
      headers: {
        accept: "application/json",
        authorization: `Bearer ${credential}`,
      },
    });
    if (!response.ok) throw new Error(`Loki returned ${response.status}`);
    return parseBoundedJson(rawBody, "Loki");
  };
  const boundaryEntries =
    parsedCheckpoint === null
      ? []
      : await fetchCompleteLokiWindow(
          baseUrl,
          query,
          parsedCheckpoint,
          parsedCheckpoint,
          initialLimit,
          fetchPage,
        );
  const forwardEntries = await fetchCompleteLokiWindow(
    baseUrl,
    query,
    startNs,
    endNs,
    initialLimit,
    fetchPage,
  );
  const entries = [...boundaryEntries, ...forwardEntries];
  let latestNs = parsedCheckpoint ?? startNs - 1n;
  const activeBoundary = boundary;
  const known =
    activeBoundary && activeBoundary.timestamp === checkpoint
      ? new Set(activeBoundary.fingerprints)
      : new Set<string>();
  const parsedEvents: SecurityFusionEvent[] = [];
  const alertEvents: SecurityFusionEvent[] = [];
  for (const entry of entries) {
    if (entry.timestampNs > latestNs) latestNs = entry.timestampNs;
    if (entry.timestampNs === parsedCheckpoint && known.has(entry.fingerprint))
      continue;
    const observedAt = new Date(Number(entry.timestampNs / 1_000_000n));
    const parsed = parseUdmLokiEntry(entry.line, entry.labels, observedAt);
    parsedEvents.push(...parsed.observations);
    alertEvents.push(...parsed.alerts);
  }
  let full = false;
  for (const event of [
    ...alertEvents,
    ...aggregateUnifiLokiEvents(parsedEvents),
  ])
    if (!enqueue(event)) full = true;
  if (full)
    throw Error("Loki events exceeded collector queue; checkpoint held");
  if (entries.length > 0) {
    boundary = {
      timestamp: latestNs.toString(),
      fingerprints: entries
        .filter((entry) => entry.timestampNs === latestNs)
        .map((entry) => entry.fingerprint),
    };
    for (const source of ["unifi_dns", "unifi_ids", "netflow"] as const) {
      cursors.set(source, latestNs.toString());
    }
  }
}

const uiSources: UiSources = JSON.parse(
  process.env["UI_SECURITY_SOURCES_JSON"] ?? "{}",
) as UiSources;
const enabledUiSources = [...new Set(Object.values(uiApplications))].filter(
  (source) => Array.isArray(uiSources[source]) && uiSources[source]!.length > 0,
);
const uiQuery = uiSecurityQuery(uiSources);
const uiDrops = new UiDropLedger();
let uiDropsAtBoundary: ReadonlySet<string> = new Set();
async function pollUiSecurity(): Promise<PollNotes> {
  const base = lokiEnvironment("URL")?.replace(/\/$/u, "");
  const credential = process.env["LOKI_READ_TOKEN"];
  if (!base?.startsWith("https://") || !credential)
    throw Error("UI audit requires the authenticated Loki read boundary");
  const end = BigInt(Date.now()) * 1_000_000n;
  const start = uiWindowStart(
    enabledUiSources.map((source) => cursors.get(source)),
    end,
  );
  // Inclusive replay keeps same-timestamp boundaries complete; event UUIDs deduplicate.
  const entries = await fetchCompleteLokiWindow(
    base,
    uiQuery,
    start,
    end,
    1000,
    async (url) => {
      const { response, body } = await request(url, {
        headers: {
          authorization: `Bearer ${credential}`,
          accept: "application/json",
        },
      });
      if (!response.ok) throw Error(`UI audit Loki HTTP ${response.status}`);
      return parseBoundedJson(body, "UI audit Loki");
    },
  );
  // Parse the whole page before enqueueing. A line that is not an acceptable record is
  // dropped and counted and the cursor moves past it: holding the cursor on it would
  // stop every later sign-in record from being read for as long as Loki keeps the line.
  const page = readUiSecurityPage(entries, uiSources, uiDropsAtBoundary);
  if (entries.length) uiDropsAtBoundary = page.boundaryDropped;
  const droppedNow = Object.values(page.dropped).reduce((sum, count) => sum + count, 0);
  if (droppedNow > 0) {
    uiDrops.record(page.dropped);
    console.error(
      `UI audit: dropped ${droppedNow} line${droppedNow === 1 ? "" : "s"} from an unexpected sender or with an invalid record`,
    );
  }
  for (const event of page.events)
    if (!enqueue(event)) throw Error("UI audit queue full; checkpoint held");
  if (entries.length)
    for (const source of enabledUiSources)
      cursors.set(source, entries.at(-1)!.timestampNs.toString());
  const notes: PollNotes = {};
  for (const source of enabledUiSources) {
    const note = uiDrops.note(source);
    if (note) notes[source] = note;
  }
  return notes;
}

function followDnsLog(path: string): void {
  if (!existsSync(path)) return;
  let offset = statSync(path).size;
  setInterval(() => {
    if (!existsSync(path)) return;
    const size = statSync(path).size;
    if (size < offset) offset = 0;
    if (size === offset) return;
    const stream = createReadStream(path, { start: offset, end: size - 1 });
    offset = size;
    const lines = createInterface({ input: stream });
    lines.on("line", (line) => enqueue(parseDnsmasq(line)));
  }, 5_000).unref();
}

// Loki polling needs no UDP listener when syslog terminates at an external collector.
if (udpConfig.enabled) {
  udp(Number(process.env["UNIFI_CEF_PORT"] ?? 5514), (buffer) =>
    parseCef(buffer.toString("utf8")),
  );
  udp(Number(process.env["NETFLOW_PORT"] ?? 2055), parseFlowDatagram);
}
if (process.env["UNIFI_DNS_LOG_PATH"])
  followDnsLog(process.env["UNIFI_DNS_LOG_PATH"]);
const flushSingleFlight = singleFlight(flush);
setInterval(() => {
  void flushSingleFlight().catch((error: unknown) => {
    console.error(
      `collector flush failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  });
}, 2_000);
/** A poll that worked may still name sources that are degraded, with the reason. */
type PollNotes = Partial<Record<SecurityFusionSource, string>> | void;
function runPoll(
  label: string,
  sources: SecurityFusionSource[],
  poll: () => Promise<PollNotes>,
): Promise<void> {
  return poll()
    .then((notes) => {
      const now = new Date();
      for (const source of sources) {
        const quiet = quietSourceError(
          source,
          sourceHealth.get(source)?.lastEventAt,
          collectorStartedAt,
          now,
          quietPolicy,
        );
        const degraded = notes?.[source] ?? quiet;
        if (degraded) setSourceStatus(source, "degraded", degraded);
        else setSourceStatus(source, "healthy");
      }
    })
    .catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      for (const source of sources) setSourceStatus(source, "error", message);
      console.error(`${label}: ${message}`);
    });
}

for (const source of enabledUiSources) setSourceStatus(source, "configured");
setSourceStatus(
  "unifi_ids",
  process.env["SECURITY_FUSION_UDP_ENABLED"] === "true" ||
    runtimeConfig.lokiSourcesEnabled
    ? "configured"
    : "unconfigured",
);
setSourceStatus(
  "netflow",
  process.env["SECURITY_FUSION_UDP_ENABLED"] === "true" ||
    runtimeConfig.lokiSourcesEnabled
    ? "configured"
    : "unconfigured",
);
setSourceStatus(
  "unifi_dns",
  process.env["UNIFI_DNS_LOG_PATH"] || runtimeConfig.lokiSourcesEnabled
    ? "configured"
    : "unconfigured",
);
setSourceStatus(
  "tailscale",
  process.env["TAILSCALE_SECURITY_TOKEN"] ||
    process.env["TAILSCALE_LOCAL_ENABLED"] === "true"
    ? "configured"
    : "unconfigured",
);
setSourceStatus(
  "hive",
  process.env["HIVE_IAM_SECURITY_URL"] ||
    process.env["HIVE_SECURITY_EXPORT_URL"]
    ? "configured"
    : "unconfigured",
);
setSourceStatus(
  "chattermost",
  process.env["CHATTERMOST_SECURITY_EXPORT_URL"]
    ? "configured"
    : "unconfigured",
);
for (const { source } of auditSources)
  setSourceStatus(source, "configured");

async function pollSources(): Promise<void> {
  const work: Promise<void>[] = [];
  if (
    process.env["TAILSCALE_SECURITY_TOKEN"] ||
    process.env["TAILSCALE_LOCAL_ENABLED"] === "true"
  )
    work.push(runPoll("tailscale poll failed", ["tailscale"], pollTailscale));
  if (runtimeConfig.lokiSourcesEnabled) {
    work.push(
      runPoll(
        "Loki poll failed",
        ["unifi_dns", "unifi_ids", "netflow"],
        pollLoki,
      ),
    );
  }
  if (enabledUiSources.length)
    work.push(
      runPoll("UI audit poll failed", enabledUiSources, pollUiSecurity),
    );
  const hivePolls: Array<() => Promise<void>> = [];
  if (hiveTokens) hivePolls.push(pollHiveIam);
  if (process.env["HIVE_SECURITY_EXPORT_TOKEN"])
    throw new Error(
      "Hive static export credentials are retired; configure OAuth client credentials",
    );
  if (hivePolls.length > 0) {
    work.push(
      runPoll("Hive security poll failed", ["hive"], async () => {
        await Promise.all(hivePolls.map((poll) => poll()));
      }),
    );
  }
  if (
    process.env["CHATTERMOST_SECURITY_EXPORT_URL"] &&
    process.env["CHATTERMOST_SECURITY_EXPORT_TOKEN"]
  ) {
    work.push(
      runPoll("ChatterMost export poll failed", ["chattermost"], () =>
        pollJson(
          "chattermost",
          process.env["CHATTERMOST_SECURITY_EXPORT_URL"],
          process.env["CHATTERMOST_SECURITY_EXPORT_TOKEN"],
        ),
      ),
    );
  }
  // Each product polls independently; one failing source never holds the others. The
  // installations of one product (one source each) are polled together, each from its own cursor.
  const discovered = await pollDirectory(linkedAudit);
  if (discovered === null) console.error("Agent server audit discovery failed; linked polls are held");
  for (const source of linkedAudit?.products ?? []) {
    if (staticAuditProducts.has(source) || discovered?.some((config) => config.source === source)) continue;
    pollStats.delete(source);
    if (discovered !== null) setSourceStatus(source, "unconfigured");
  }
  const products = new Map<SecurityFusionSource, AuditSourceConfig[]>();
  const configured = [...await listConfiguredAuditSources(), ...(discovered ?? [])];
  auditTokens.retain(configured);
  for (const config of configured) {
    if (!sourceHealth.has(config.source)) setSourceStatus(config.source, "configured");
    const configs = products.get(config.source);
    if (configs) configs.push(config);
    else products.set(config.source, [config]);
  }
  for (const [source, configs] of products) {
    const stats = { records: 0, pages: 0 };
    pollStats.set(source, stats);
    work.push(
      runPoll(`${source} audit export poll failed`, [source], () =>
        pollAuditProduct({
          configs,
          tokens: auditTokens,
          cursors,
          request,
          linkedRequest: (ca) => {
            const fetchImpl = createCaFetch({ ca, timeoutMs: 0 });
            return (url, init) => request(url, init, fetchImpl);
          },
          enqueue,
          stats,
        }),
      ),
    );
  }
  await Promise.all(work);
  if (discovered === null) {
    for (const source of linkedAudit?.products ?? []) {
      setSourceStatus(source, "error", "Agent server audit discovery failed");
    }
  }
  await reportSourceStatus().catch((error: unknown) => {
    console.error(
      `source status report failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  });
}

const pollSourcesSingleFlight = singleFlight(
  checkpointedPoll(hydrateCheckpoints, pollSources),
);
setInterval(() => {
  void pollSourcesSingleFlight().catch((error: unknown) => {
    console.error(
      `collector poll failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  });
}, 60_000);
console.log("cindertrace-collector started");
void pollSourcesSingleFlight().catch((error: unknown) =>
  console.error(error instanceof Error ? error.message : String(error)),
);
