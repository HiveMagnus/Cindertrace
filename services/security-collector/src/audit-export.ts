import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { encodeAuditCursor } from "@hivemagnus/hive-common/audit";
import {
  AUDIT_INSTALLATION_ID_PATTERN,
  agentActorIdSchema,
  agentEntityValue,
  agentRefSchema,
  checkpointKey,
  hiveAuditExportPageSchema,
  hiveAuditProductSchema,
  hiveAuditRecordSchema,
  magnusNodeIdSchema,
  type HiveAuditProduct,
  type HiveAuditRecord,
  type SecurityFusionEntityRef,
  type SecurityFusionEvent,
  type SecurityFusionSeverity,
} from "@cindertrace/contracts";
import { eventId } from "./parsers.js";
import { collectorTokenProvider, type ServiceTokenProvider } from "./service-tokens.js";
import {
  parseBoundedJson,
  type BoundedFetchResult,
} from "./runtime-security.js";

/**
 * Pull collection of HiveAuditRecord v1 from suite products'
 * `GET <api>/v1/audit/export?after=<cursor>&limit=<n>`, authenticated with an
 * Oathweave client-credentials token. Errors name sources, statuses and field
 * paths only: record contents and credentials never reach a log line.
 */

export type Request = (
  url: string | URL,
  init?: RequestInit,
) => Promise<BoundedFetchResult>;

export interface ClientCredentials {
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
}

export interface AuditSourceConfig {
  source: HiveAuditProduct;
  /**
   * The installation this source belongs to (a suite v4 Agent server), from the collector's own
   * source list. The collector stamps it on every event it reads from the source; a record never
   * sets it. Absent for a source configured without one, which behaves exactly as before.
   */
  installationId?: string;
  /** The operator confirmed that this is the same feed that used the plain product checkpoint. */
  carryLegacyCheckpoint?: true;
  /** The checkpoint and deduplication key: `<installationId>:<source>`, or the source alone. */
  key: string;
  url: string;
  audience: string;
  scope: string;
  credentials: ClientCredentials;
  /** CA recorded with the approved link. Configured legacy sources use normal system trust. */
  ca?: string;
}

/** How logs and errors name a source: the product, and its installation when it has one. */
export const auditSourceLabel = (config: Pick<AuditSourceConfig, "source" | "installationId">): string =>
  config.installationId ? `${config.source} (installation ${config.installationId})` : config.source;

export const AUDIT_EXPORT_PAGE_LIMIT = 200;
export const AUDIT_EXPORT_MAX_PAGES_PER_POLL = 25;

const ENV = {
  legacyChatterMost: "CHATTERMOST_SECURITY_EXPORT_URL",
  sources: "SECURITY_COLLECTOR_AUDIT_SOURCES_JSON",
  linkedProducts: "SECURITY_COLLECTOR_AUDIT_LINKED_PRODUCTS",
  oathweaveUrl: "SECURITY_COLLECTOR_AUDIT_OATHWEAVE_URL",
  clientId: "SECURITY_COLLECTOR_AUDIT_CLIENT_ID",
  clientSecret: "SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET",
  clientSecretFile: "SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET_FILE",
} as const;

function httpsUrl(name: string, value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be an HTTPS URL`);
  }
  if (url.protocol !== "https:" || url.username || url.password)
    throw new Error(`${name} must be an HTTPS URL without embedded credentials`);
  return url;
}

function text(value: unknown, name: string, max = 512): string {
  if (typeof value !== "string" || !value.trim() || value.length > max)
    throw new Error(`${name} must be a non-empty string`);
  return value.trim();
}

/** `<oathweave>/api/v1/oauth/token`, accepting a base that already ends in `/api/v1`. */
export function oathweaveTokenUrl(base: string): string {
  const url = httpsUrl(ENV.oathweaveUrl, base);
  if (url.hash || url.search)
    throw new Error(`${ENV.oathweaveUrl} must not contain a query or fragment`);
  const trimmed = url.href.replace(/\/+$/, "");
  return `${trimmed.endsWith("/api/v1") ? trimmed : `${trimmed}/api/v1`}/oauth/token`;
}

function auditClientSecret(file: string | undefined, inline: string | undefined, label: string, readFile: (path: string) => string): string {
  if (file && inline)
    throw new Error(`${label}: set the client secret or its file, not both`);
  const secret = file ? readFile(file).trim() : inline?.trim();
  if (!secret) throw new Error(`${label}: the Oathweave client secret is missing`);
  return secret;
}

export function readSharedAuditCredentials(
  env: NodeJS.ProcessEnv,
  readFile: (path: string) => string = (path) => readFileSync(path, "utf8"),
): ClientCredentials {
  const base = env[ENV.oathweaveUrl];
  if (!base) throw new Error(`${ENV.oathweaveUrl} is required for audit export`);
  return {
    tokenUrl: oathweaveTokenUrl(base),
    clientId: text(env[ENV.clientId], ENV.clientId, 200),
    clientSecret: auditClientSecret(env[ENV.clientSecretFile], env[ENV.clientSecret], ENV.clientId, readFile),
  };
}

/**
 * Read `SECURITY_COLLECTOR_AUDIT_SOURCES_JSON` and the Oathweave client
 * settings. Returns null when no audit source is configured. Each source may
 * name its own `clientId` and `clientSecretFile`, because an Oathweave machine
 * client issues tokens for one audience. A source may name its `installationId`
 * (a suite v4 Agent server), so one product can be pulled from several
 * installations; each `installationId` and source pair is configured once.
 */
export function readAuditExportConfig(
  env: NodeJS.ProcessEnv = process.env,
  readFile: (path: string) => string = (path) => readFileSync(path, "utf8"),
): AuditSourceConfig[] | null {
  const raw = env[ENV.sources]?.trim();
  if (!raw) {
    if (!env[ENV.linkedProducts] && (env[ENV.clientSecret] || env[ENV.clientSecretFile]))
      throw new Error(`Audit export credentials require ${ENV.sources}`);
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${ENV.sources} must be a JSON array`);
  }
  if (!Array.isArray(parsed) || parsed.length === 0)
    throw new Error(`${ENV.sources} must be a non-empty JSON array`);
  let shared: ClientCredentials | null = null;
  const sharedCredentials = (): ClientCredentials => shared ??= readSharedAuditCredentials(env, readFile);
  const seen = new Set<string>();
  const urls = new Set<string>();
  const sources = parsed.map((entry, index): AuditSourceConfig => {
    const label = `${ENV.sources}[${index}]`;
    if (!entry || typeof entry !== "object" || Array.isArray(entry))
      throw new Error(`${label} must be an object`);
    const item = entry as Record<string, unknown>;
    const source = hiveAuditProductSchema.safeParse(item["source"]);
    if (!source.success)
      throw new Error(`${label}.source must be one of ${hiveAuditProductSchema.options.join(", ")}`);
    let installationId: string | undefined;
    if (item["installationId"] !== undefined) {
      if (typeof item["installationId"] !== "string" || !AUDIT_INSTALLATION_ID_PATTERN.test(item["installationId"]))
        throw new Error(`${label}.installationId must be 1-64 lowercase letters, digits or hyphens, starting with a letter or digit`);
      installationId = item["installationId"];
    }
    const key = checkpointKey(source.data, installationId);
    if (seen.has(key))
      throw new Error(
        installationId
          ? `${label}: ${source.data} is configured twice for installation ${installationId}`
          : `${label}.source is configured twice`,
      );
    seen.add(key);
    // The older ChatterMost export keeps its cursor under `chattermost`: an audit source of the
    // same key would share it. One of the two, or give the audit source its installation.
    if (item["carryLegacyCheckpoint"] !== undefined && typeof item["carryLegacyCheckpoint"] !== "boolean")
      throw new Error(`${label}.carryLegacyCheckpoint must be a boolean`);
    const carryLegacyCheckpoint = item["carryLegacyCheckpoint"] === true;
    if (carryLegacyCheckpoint && !installationId)
      throw new Error(`${label}.carryLegacyCheckpoint requires installationId`);
    if (key === "chattermost" && env[ENV.legacyChatterMost])
      throw new Error(`${label}: a chattermost source without installationId conflicts with ${ENV.legacyChatterMost}`);
    if (source.data === "chattermost" && env[ENV.legacyChatterMost] && carryLegacyCheckpoint)
      throw new Error(`${label}: the plain chattermost checkpoint is in use by ${ENV.legacyChatterMost}`);
    const url = httpsUrl(`${label}.url`, text(item["url"], `${label}.url`, 2000));
    // One export read under two sources would ingest its records twice, or under the wrong installation.
    if (urls.has(url.href)) throw new Error(`${label}.url is configured for another source`);
    urls.add(url.href);
    const audience = text(item["audience"], `${label}.audience`, 200);
    // A token for one Agent server must never be good on another: an installation's source
    // takes exactly that installation's audience.
    if (installationId && audience !== `${source.data}@${installationId}`)
      throw new Error(`${label}.audience must be ${source.data}@${installationId} for installation ${installationId}`);
    const scope =
      item["scope"] === undefined
        ? `${source.data}:audit:read`
        : text(item["scope"], `${label}.scope`, 1000);
    let credentials: ClientCredentials;
    if (item["clientId"] !== undefined || item["clientSecretFile"] !== undefined) {
      const base = env[ENV.oathweaveUrl];
      if (!base) throw new Error(`${ENV.oathweaveUrl} is required for audit export`);
      credentials = {
        tokenUrl: oathweaveTokenUrl(base),
        clientId: text(item["clientId"], `${label}.clientId`, 200),
        clientSecret: auditClientSecret(
          text(item["clientSecretFile"], `${label}.clientSecretFile`, 1000),
          undefined,
          label,
          readFile,
        ),
      };
    } else credentials = sharedCredentials();
    return {
      source: source.data,
      ...(installationId ? { installationId } : {}),
      ...(carryLegacyCheckpoint ? { carryLegacyCheckpoint } : {}),
      key, url: url.href, audience, scope, credentials,
    };
  });
  for (const source of sources) {
    if (source.carryLegacyCheckpoint && sources.some((other) => other !== source && other.source === source.source))
      throw new Error(`${ENV.sources}: carryLegacyCheckpoint requires exactly one ${source.source} source`);
  }
  return sources;
}

/**
 * The audit sources to poll. Every poll asks this one function, so the list can change while the
 * collector runs: today it is the configuration read at start, later Oathweave's list of linked
 * installations.
 */
export type AuditSourceList = () => Promise<readonly AuditSourceConfig[]>;
export function configuredAuditSources(sources: readonly AuditSourceConfig[] | null): AuditSourceList {
  const list = Object.freeze([...(sources ?? [])]);
  return async () => list;
}

/**
 * Client-credentials tokens per client, audience and scope (an Oathweave
 * machine client issues tokens for one audience), each from hive-common's
 * `createServiceTokenProvider()`: cached, replaced before expiry, and an
 * issued JWT for another audience refused.
 */
export class OathweaveTokenCache {
  readonly #providers = new Map<string, ServiceTokenProvider>();

  public constructor(
    private readonly options: {
      fetch?: typeof fetch;
      now?: () => number;
      timeoutMs?: number;
      /** Tests only: allow an `http:` loopback token URL. */
      allowInsecureLoopback?: boolean;
    } = {},
  ) {}

  #key(credentials: ClientCredentials, audience: string, scope: string): string {
    return JSON.stringify([credentials.tokenUrl, credentials.clientId, audience, scope]);
  }

  #provider(credentials: ClientCredentials, audience: string, scope: string): ServiceTokenProvider {
    const key = this.#key(credentials, audience, scope);
    let provider = this.#providers.get(key);
    if (!provider) {
      provider = collectorTokenProvider(
        {
          tokenUrl: credentials.tokenUrl,
          clientId: credentials.clientId,
          clientSecret: credentials.clientSecret,
          audience,
          scope,
          ...this.options,
        },
        (status) => `Oathweave token endpoint returned ${status}`,
      );
      this.#providers.set(key, provider);
    }
    return provider;
  }

  public async token(credentials: ClientCredentials, audience: string, scope: string): Promise<string> {
    return this.#provider(credentials, audience, scope).token();
  }

  public invalidate(credentials: ClientCredentials, audience: string, scope: string): void {
    this.#provider(credentials, audience, scope).invalidate();
  }

  public retain(sources: readonly AuditSourceConfig[]): void {
    const retained = new Set(sources.map(({ credentials, audience, scope }) => this.#key(credentials, audience, scope)));
    for (const key of this.#providers.keys()) if (!retained.has(key)) this.#providers.delete(key);
  }
}

// --- Mapping ---

const productLabel: Record<HiveAuditProduct, string> = {
  hivemem: "HiveMem",
  hiveskills: "HiveSkills",
  ardentstudio: "ArdentStudio",
  embermend: "Embermend",
  proser: "Proser",
  chattermost: "ChatterMost",
  emberfold: "Emberfold",
};

const CREDENTIAL_TERMS = new Set([
  "credential", "credentials", "secret", "secrets", "token", "tokens", "key", "keys",
  "apikey", "password", "passwords", "passkey", "mfa", "totp", "certificate", "cert",
]);
const PERMISSION_TERMS = new Set([
  "permission", "permissions", "role", "roles", "grant", "grants", "acl", "policy",
  "policies", "scope", "scopes", "access", "share", "member", "members", "membership",
  "privilege", "privileges", "admin", "owner", "ownership",
]);
const DELETE_TERMS = new Set([
  "delete", "deleted", "remove", "removed", "purge", "purged", "destroy", "destroyed",
  "erase", "wipe", "revoke", "revoked", "forget", "unshare",
]);
const READ_TERMS = new Set([
  "read", "list", "get", "view", "search", "query", "fetch", "download", "export",
  "recall", "lookup", "login", "signin",
]);

const severityOrder: SecurityFusionSeverity[] = ["info", "low", "medium", "high", "critical"];

/**
 * Severity from the action and outcome (documented in docs/INTEGRATIONS.md):
 * credential or permission changes are high, deletes medium, reads info and
 * other changes low. A failure raises severity one step, to at least medium.
 */
export function auditSeverity(action: string, outcome: HiveAuditRecord["outcome"]): SecurityFusionSeverity {
  const terms = action.split(/[._-]/);
  const has = (set: Set<string>) => terms.some((term) => set.has(term));
  let base: SecurityFusionSeverity;
  if (has(CREDENTIAL_TERMS) || has(PERMISSION_TERMS)) base = "high";
  else if (has(DELETE_TERMS)) base = "medium";
  else if (has(READ_TERMS)) base = "info";
  else base = "low";
  if (outcome !== "failure") return base;
  const raised = severityOrder[Math.min(severityOrder.indexOf(base) + 1, severityOrder.length - 1)]!;
  return severityOrder.indexOf(raised) < 2 ? "medium" : raised;
}

function valid(schema: { safeParse(value: unknown): { success: boolean } }, value: string | undefined) {
  return value !== undefined && schema.safeParse(value).success ? value : undefined;
}

const FINDING_SEVERITIES = new Set<SecurityFusionSeverity>(["critical", "high", "medium", "low"]);
/**
 * An Embermend finding (`finding.observed`, `finding.recurred`) carries the finding's own
 * severity in `details.severity`; it is the event's severity, in place of the action terms.
 * `unknown` or a missing value falls back to the action-based severity.
 */
export function findingSeverity(record: HiveAuditRecord): SecurityFusionSeverity | undefined {
  if (record.product !== "embermend" || !record.action.startsWith("finding.")) return undefined;
  const value = record.details["severity"];
  return typeof value === "string" && FINDING_SEVERITIES.has(value as SecurityFusionSeverity)
    ? (value as SecurityFusionSeverity)
    : undefined;
}

const EMBERMEND_FINDING_ACTIONS = new Set(["finding.observed", "finding.recurred"]);
const EMBERMEND_EXECUTION_ACTIONS = new Set(["execution.receipt", "execution.reconciled"]);
const EXECUTION_ID = /^[A-Za-z0-9._:-]{1,200}$/;

/**
 * The Embermend records Cindertrace treats as security signals on a Magnus node:
 * - `vulnerable-host`: a finding observed or recurring at `high` or `critical`;
 * - `execution-failed` / `execution-unknown`: an execution (or its reconciliation) whose effect
 *   failed or is unknown. Embermend reports both as outcome `failure`; `details.state` tells
 *   them apart. An unknown effect stays unknown until Embermend reconciles it.
 * Undefined for every other record, and for any record that names no valid node.
 */
export type EmbermendSignal = "vulnerable-host" | "execution-failed" | "execution-unknown";
export function embermendSignal(record: HiveAuditRecord): EmbermendSignal | undefined {
  if (record.product !== "embermend" || !valid(magnusNodeIdSchema, record.subject?.nodeId)) return undefined;
  if (EMBERMEND_FINDING_ACTIONS.has(record.action)) {
    const severity = findingSeverity(record);
    return severity === "high" || severity === "critical" ? "vulnerable-host" : undefined;
  }
  if (EMBERMEND_EXECUTION_ACTIONS.has(record.action) && record.outcome === "failure") {
    const state = record.details["state"];
    return state === "failed" ? "execution-failed" : state === "unknown" ? "execution-unknown" : undefined;
  }
  return undefined;
}

function embermendSummary(record: HiveAuditRecord, signal: EmbermendSignal, nodeId: string): string {
  const id = record.target?.id ? ` ${record.target.id}` : "";
  if (signal === "vulnerable-host")
    return `Embermend ${findingSeverity(record)} finding${id} ${record.action === "finding.recurred" ? "recurred" : "observed"} on node ${nodeId}`;
  return signal === "execution-failed"
    ? `Embermend execution${id} on node ${nodeId} failed`
    : `Embermend execution${id} on node ${nodeId} has an unknown effect and needs reconciliation`;
}

/**
 * Map one HiveAuditRecord v1 to a Cindertrace event. `installationId` is the installation of the
 * source the collector read it from, never a value from the record: it scopes the event ID and the
 * source event ID, so the same record ID from two installations stays two events, and it is set as
 * the `installationId` attribute. Without it the event is exactly what it was before installations.
 */
export function auditRecordEvent(record: HiveAuditRecord, installationId?: string): SecurityFusionEvent {
  const source = record.product;
  const subjectActorId = valid(agentActorIdSchema, record.subject?.actorId);
  const subjectAgentRef = valid(agentRefSchema, record.subject?.agentRef);
  const subjectNodeId = valid(magnusNodeIdSchema, record.subject?.nodeId);
  const label = record.actor.displayName?.trim().slice(0, 160) || undefined;
  const entities: SecurityFusionEntityRef[] = [];
  const agentValues = new Set<string>();
  const addAgent = (value: string) => {
    if (agentValues.has(value)) return;
    agentValues.add(value);
    entities.push({ type: "agent", value });
  };
  if (record.actor.type === "user")
    entities.push({ type: "user", value: record.actor.id, ...(label ? { label } : {}) });
  else if (record.actor.type === "service")
    entities.push({ type: "service", value: record.actor.id, ...(label ? { label } : {}) });
  else if (record.actor.type === "agent") {
    if (agentActorIdSchema.safeParse(record.actor.id).success)
      addAgent(agentEntityValue.actor(record.actor.id));
    else entities.push({ type: "account", value: record.actor.id, ...(label ? { label } : {}) });
  }
  // The subject names the agent the action concerns, as other agent entities do.
  if (subjectActorId) addAgent(agentEntityValue.actor(subjectActorId));
  else if (subjectAgentRef) addAgent(agentEntityValue.agentRef(subjectAgentRef));
  // Embermend names the Magnus node a finding was observed on or an execution ran on.
  if (source === "embermend" && subjectNodeId) entities.push({ type: "host", value: subjectNodeId });
  const signal = embermendSignal(record);
  const targetId = record.target?.id;
  const executionId =
    (signal === "execution-failed" || signal === "execution-unknown") && targetId && EXECUTION_ID.test(targetId)
      ? targetId
      : undefined;
  const actorName = label ?? record.actor.id;
  const target =
    record.target?.type || record.target?.id
      ? ` on ${[record.target.type, record.target.id].filter(Boolean).join(" ")}`
      : "";
  const sourceEventId = installationId ? `${installationId}:${record.id}` : record.id;
  const summary = (signal && subjectNodeId
    ? embermendSummary(record, signal, subjectNodeId)
    : `${productLabel[source]} ${record.action} by ${record.actor.type} ${actorName}${target}` +
      (record.outcome === "failure" ? " failed" : "")) + (installationId ? ` (installation ${installationId})` : "");
  return {
    schemaVersion: "1.0",
    eventId: eventId(checkpointKey(source, installationId), record.id),
    source,
    sourceEventId,
    kind: `${source}.${record.action}`.slice(0, 160),
    observedAt: new Date(record.occurredAt).toISOString(),
    // A failed or unknown execution on a managed node is high, like a high finding.
    severity: signal === "execution-failed" || signal === "execution-unknown"
      ? "high"
      : findingSeverity(record) ?? auditSeverity(record.action, record.outcome),
    confidence: 0.9,
    summary,
    entities,
    attributes: {
      auditSchema: "HiveAuditRecord/v1",
      product: source,
      // Set by the collector from its source list; the record's own fields never reach it.
      ...(installationId ? { installationId } : {}),
      action: record.action,
      outcome: record.outcome,
      actor: record.actor,
      ...(record.target ? { target: record.target } : {}),
      // Agent identity attributes read by the API; values are used exactly as sent.
      ...(subjectActorId ? { actorId: subjectActorId } : {}),
      ...(subjectAgentRef ? { agentRef: subjectAgentRef } : {}),
      ...(subjectNodeId ? { nodeId: subjectNodeId } : {}),
      // Read by the API's correlation: these signals open or join a case keyed by the node.
      ...(signal ? { embermendSignal: signal } : {}),
      // The execution an execution signal is about: the API coalesces its repeated unknown reports.
      ...(executionId ? { executionId } : {}),
      details: record.details,
    },
    evidence: [{ sourceLocator: sourceEventId, mediaType: "application/json" }],
  };
}

function issuePaths(error: { issues: Array<{ path: PropertyKey[] }> }): string {
  return [...new Set(error.issues.map((issue) => issue.path.map(String).join(".") || "(record)"))]
    .slice(0, 8)
    .join(", ");
}

/**
 * Read pages strictly after the source's checkpoint until caught up (an empty
 * page with `nextCursor: null`) or the per-poll page budget is spent. A page
 * with records carries its last record's cursor; the last non-null cursor is
 * the checkpoint and is polled again next round. Each page is validated whole before any of it
 * is queued; `setCursor` advances only after its events are queued, so a
 * failure or a full queue holds the checkpoint at the last complete page.
 */
export async function pollAuditSource(options: {
  config: AuditSourceConfig;
  tokens: OathweaveTokenCache;
  cursor: string | undefined;
  setCursor: (cursor: string) => void;
  request: Request;
  enqueue: (event: SecurityFusionEvent) => boolean;
  pageLimit?: number;
  maxPages?: number;
  /** Filled in as the poll goes, so a failed poll still reports how far it got. */
  stats?: { records: number; pages: number };
}): Promise<void> {
  const { config, tokens, request } = options;
  const stats = options.stats ?? { records: 0, pages: 0 };
  // Errors name the product, and its installation when it has one.
  const source = auditSourceLabel(config);
  let cursor = auditStartCursor(config, options.cursor);
  if (cursor !== options.cursor && cursor !== undefined) options.setCursor(cursor);
  let gaps = 0;
  const maxPages = options.maxPages ?? AUDIT_EXPORT_MAX_PAGES_PER_POLL;
  for (let page = 0; page < maxPages; page++) {
    const url = new URL(config.url);
    url.searchParams.set("limit", String(options.pageLimit ?? AUDIT_EXPORT_PAGE_LIMIT));
    if (cursor) url.searchParams.set("after", cursor);
    else url.searchParams.delete("after");
    let result: BoundedFetchResult | undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      const token = await tokens.token(config.credentials, config.audience, config.scope);
      result = await request(url, {
        redirect: "error",
        headers: { authorization: `Bearer ${token}`, accept: "application/json" },
      });
      if (result.response.status !== 401) break;
      // The product refused a cached token: fetch a fresh one and retry once.
      tokens.invalidate(config.credentials, config.audience, config.scope);
    }
    if (result!.response.status === 410 && gaps === 0) {
      // Records before the checkpoint are gone (retention, or a restart of a product that keeps
      // its audit in memory). Record the gap as an event, so it is seen in Cindertrace and not
      // only in the product's log, and resume where the product says, once per poll.
      gaps++;
      const earliest = expiredCursor(result!.body, source);
      if (!options.enqueue(auditGapEvent(config, cursor, earliest.cursor, earliest.reason)))
        throw new Error(`${source} audit queue full; checkpoint held`);
      cursor = earliest.cursor;
      options.setCursor(cursor);
      page--;
      continue;
    }
    if (!result!.response.ok)
      throw new Error(`${source} audit export returned ${result!.response.status}`);
    stats.pages++;
    const body = hiveAuditExportPageSchema.safeParse(
      parseBoundedJson<unknown>(result!.body, `${source} audit export`),
    );
    if (!body.success)
      throw new Error(`${source} audit export page is malformed (${issuePaths(body.error)})`);
    const ids = new Set<string>();
    const events = body.data.data.flatMap((row, index) => {
      const record = hiveAuditRecordSchema.safeParse(row);
      if (!record.success)
        throw new Error(
          `${source} audit export record ${index} is not HiveAuditRecord v1 (${issuePaths(record.error)}); checkpoint held`,
        );
      if (record.data.product !== config.source)
        throw new Error(`${source} audit export record ${index} names another product; checkpoint held`);
      // Safety net: a record repeated within one page is queued once.
      if (ids.has(record.data.id)) return [];
      ids.add(record.data.id);
      return [auditRecordEvent(record.data, config.installationId)];
    });
    for (const event of events)
      if (!options.enqueue(event)) throw new Error(`${source} audit queue full; checkpoint held`);
    stats.records += events.length;
    const next = body.data.nextCursor;
    if (!next || next === cursor || events.length === 0) {
      if (next && next !== cursor) options.setCursor(next);
      return;
    }
    cursor = next;
    options.setCursor(next);
  }
}

/**
 * Poll every installation of one product: each from its own cursor (`config.key`), side by side,
 * so one failing installation never holds another. Stats add up across installations. When any
 * failed, the poll fails after the others finished, naming each failure; a product with one
 * source fails with that source's own error, exactly as before installations.
 */
export async function pollAuditProduct(options: {
  configs: readonly AuditSourceConfig[];
  tokens: OathweaveTokenCache;
  cursors: Map<string, string>;
  request: Request;
  linkedRequest?: (ca: string) => Request;
  enqueue: (event: SecurityFusionEvent) => boolean;
  pageLimit?: number;
  maxPages?: number;
  stats?: { records: number; pages: number };
}): Promise<void> {
  const stats = options.stats ?? { records: 0, pages: 0 };
  carryPlainCheckpoint(options.configs, options.cursors);
  const results = await Promise.allSettled(
    options.configs.map(async (config) => {
      if (config.ca && !options.linkedRequest) throw new Error("Linked audit source requires pinned TLS");
      await pollAuditSource({
        config,
        tokens: options.tokens,
        cursor: options.cursors.get(config.key),
        setCursor: (cursor) => options.cursors.set(config.key, cursor),
        request: config.ca && options.linkedRequest ? options.linkedRequest(config.ca) : options.request,
        enqueue: options.enqueue,
        ...(options.pageLimit !== undefined ? { pageLimit: options.pageLimit } : {}),
        ...(options.maxPages !== undefined ? { maxPages: options.maxPages } : {}),
        stats,
      });
    }),
  );
  const failures = results.flatMap((result) => (result.status === "rejected" ? [result.reason] : []));
  if (failures.length === 1) throw failures[0];
  if (failures.length > 1)
    throw new Error(failures.map((error) => (error instanceof Error ? error.message : String(error))).join("; "));
}

/**
 * The cursor a source starts from. The older ChatterMost export (`CHATTERMOST_SECURITY_EXPORT_URL`)
 * stored a bare sequence number under `chattermost`; ChatterMost's audit export reads the same
 * sequence as its opaque cursor `{ i: <n> }`, so a switch from one export to the other resumes
 * exactly where the older one stopped.
 */
export function auditStartCursor(config: Pick<AuditSourceConfig, "source">, cursor: string | undefined): string | undefined {
  if (config.source === "chattermost" && cursor && /^\d{1,15}$/.test(cursor)) return encodeAuditCursor({ id: Number(cursor) });
  return cursor;
}

/** The cursor to resume from in a 410 answer, and the product's reason when it gives one. */
function expiredCursor(body: Uint8Array, source: string): { cursor: string; reason: string | undefined } {
  const parsed = parseBoundedJson<{ earliest_available_cursor?: unknown; reason?: unknown }>(body, `${source} audit export`);
  const cursor = parsed.earliest_available_cursor;
  if (typeof cursor !== "string" || !/^[A-Za-z0-9._~:-]{1,512}$/.test(cursor))
    throw new Error(`${source} audit export cursor expired without a cursor to resume from; checkpoint held`);
  const reason = typeof parsed.reason === "string" && /^[a-z_]{1,32}$/.test(parsed.reason) ? parsed.reason : undefined;
  return { cursor, reason };
}

/**
 * An event for records a product's audit export lost before the collector read them. One per
 * gap (its ID is derived from the two cursors), `low` when the product says it restarted (records
 * kept in memory), `medium` otherwise.
 */
export function auditGapEvent(
  config: Pick<AuditSourceConfig, "source" | "installationId">,
  from: string | undefined,
  resume: string,
  reason: string | undefined,
  now: Date = new Date(),
): SecurityFusionEvent {
  const key = checkpointKey(config.source, config.installationId);
  const digest = createHash("sha256").update(`${from ?? ""}\n${resume}`).digest("hex").slice(0, 32);
  const sourceEventId = `${key}:audit-gap:${digest}`;
  return {
    schemaVersion: "1.0",
    eventId: eventId(key, `audit-gap:${digest}`),
    source: config.source,
    sourceEventId,
    kind: `${config.source}.audit.export_gap`,
    observedAt: now.toISOString(),
    severity: reason === "restarted" ? "low" : "medium",
    confidence: 1,
    summary: `${productLabel[config.source]} audit records before the collector's checkpoint were lost` +
      `${reason ? ` (${reason})` : ""}; collection resumed after the gap` +
      (config.installationId ? ` (installation ${config.installationId})` : ""),
    entities: [],
    attributes: {
      auditSchema: "HiveAuditRecord/v1",
      product: config.source,
      ...(config.installationId ? { installationId: config.installationId } : {}),
      auditGap: true,
      ...(reason ? { reason } : {}),
    },
    evidence: [{ sourceLocator: sourceEventId, mediaType: "application/json" }],
  };
}

/**
 * When a product's only source moves to an installation (the source gets an `installationId`), its
 * checkpoint moves with it only at the operator's request. Exactly one source of the product
 * must be configured, with an installation and no checkpoint of its own. Returns the key it
 * carried the checkpoint to.
 */
export function carryPlainCheckpoint(configs: readonly AuditSourceConfig[], cursors: Map<string, string>): string | undefined {
  const [only, ...others] = configs;
  if (!only?.installationId || !only.carryLegacyCheckpoint || others.length > 0 || cursors.has(only.key)) return undefined;
  const plain = cursors.get(only.source);
  if (plain === undefined) return undefined;
  cursors.set(only.key, plain);
  return only.key;
}
