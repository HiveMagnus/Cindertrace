import { SOURCE_ROWS } from "../services/source-state.js";
import { approvalMode } from "../config/settings.js";
import { requireRecentAuthentication } from "../config/approval-policy.js";
import { registerLabRoutes } from "./investigation-lab.js";
import { decideAsAdmin } from "../services/approval-decisions.js";
import { dispatchAvailable, responseConfigured } from "../config/runtime.js";
import { ACTION_APPROVAL_TTL_MS, cancelSecurityFusionAction } from "../services/security-fusion-action-expiry.js";
import { inventoryStatus, inventorySummary, validateActionTarget } from "../services/targets.js";
import { createHmac, randomBytes } from "node:crypto";
import { Hono, type Context } from "hono";
import { z } from "zod";
import {
  securityFusionCaseStatusSchema,
  securityFusionCaseEntityFilterSchema,
  securityFusionContainmentPreviewSchema,
  securityFusionEventBatchSchema,
  securityFusionInvestigationDraftSchema,
  securityFusionSourceReportSchema,
  securityFusionSourceSchema,
  checkpointKeyParts,
} from "@cindertrace/contracts";
import type { AppVariables } from "../types/index.js";
import { getDb } from "../db/index.js";
import {
  authMiddleware,
  getUser,
  hasPermission,
  requirePermission,
  requireRole,
  safeEqual,
} from "../middleware/auth.js";
import { HttpError } from "../middleware/error-handler.js";
import { bodyLimitMiddleware } from "../middleware/body-limit.js";
import { queryAuditEvents, auditCommitted } from "../services/audit-service.js";
import {
  ingestSecurityFusionBatch,
  preserveEvidence,
  resolveCaseFilterEntityIds,
  saveInvestigation,
  SECURITY_FUSION_RETENTION_POLICY,
  sha256,
} from "../services/security-fusion-service.js";
import {
  collectorCredentialFingerprint,
  configuredCollectorCredentials,
  validateSecurityFusionBatchEnvelope,
  type CollectorCredential,
} from "../services/security-fusion-ingest.js";
import { dispatchSecurityFusionOutbox } from "../services/security-fusion-outbox.js";
import { securityFusionActionSources } from "../services/security-fusion-actions.js";
import {
  createExposureAssessment,
  previewExposureAssessment,
  createInvestigationPacket,
  createTargetedReview,
  createVerifiedClosure,
  resolveCaseWithVerifiedClosure,
} from "../services/security-fusion-assurance.js";
import {
  createContainmentPlan,
  getContainmentApprovalPlan,
  listContainmentApprovalPlans,
  recordContainmentApproval,
} from "../services/senti-containment-approval.js";
import { incMetric } from "./metrics.js";
import { after, newestFirst, page, readPosition } from "./pagination.js";

export const securityFusionRouter = new Hono<AppVariables>();

const INGEST_SKEW_MS = 5 * 60_000;
const APPROVAL_TTL_MS = ACTION_APPROVAL_TTL_MS;
const SOURCE_STALE_MS = Math.max(
  Number(process.env["SECURITY_FUSION_SOURCE_STALE_MS"]) || 5 * 60_000,
  60_000,
);
export const SECURITY_FUSION_CASE_DETAIL_LIMITS = {
  events: 250,
  entities: 250,
  activity: 250,
  evidence: 100,
  investigations: 25,
  assurancePackets: 25,
  actions: 100,
  relationships: SECURITY_FUSION_RETENTION_POLICY.maxCaseRelationships,
} as const;

function requireSentiBridge(c: Context<AppVariables>) {
  if (getUser(c).userId !== "service:senti-approval-bridge")
    throw new HttpError(403, "FORBIDDEN", "This endpoint is restricted to the configured external approval adapter");
}

export function securityFusionIngestSignature(
  secret: string,
  collectorId: string,
  timestamp: string,
  nonce: string,
  raw: string,
): string {
  return createHmac("sha256", secret)
    .update(`${collectorId}.${timestamp}.${nonce}.${raw}`)
    .digest("hex");
}

function json(value: string): unknown {
  try {
    return JSON.parse(value);
  } catch {
    return {};
  }
}

/** Request JSON, or a 400 for a body that is not JSON. */
async function jsonBody(c: Context<AppVariables>): Promise<unknown> {
  try {
    return await c.req.json();
  } catch {
    throw new HttpError(400, "VALIDATION_ERROR", "Invalid JSON body");
  }
}

/** A whole-number query value within bounds; anything else is the fallback. */
export function boundedQueryInteger(
  raw: string | undefined,
  fallback: number,
  minimum: number,
  maximum: number,
): number {
  const value = raw === undefined || raw.trim() === "" ? fallback : Number(raw);
  if (!Number.isFinite(value)) return fallback;
  return Math.min(Math.max(Math.trunc(value), minimum), maximum);
}

const casePatchSchema = z.object({
  // An empty or null status has always meant "leave the status unchanged".
  status: z.preprocess(
    (value) => (value === null || value === "" ? undefined : value),
    securityFusionCaseStatusSchema.optional(),
  ),
  assignedTo: z.string().max(256).nullable().optional(),
});

function serializeCase(row: Record<string, unknown>): Record<string, unknown> {
  return {
    ...row,
    recommendedInvestigation: json(
      String(row["recommendedInvestigationJson"] ?? "[]"),
    ),
    evidenceSteps: json(String(row["evidenceStepsJson"] ?? "[]")),
    recommendedInvestigationJson: undefined,
    evidenceStepsJson: undefined,
  };
}

function serializeSourceState<
  T extends {
    status: string;
    lastSuccessAt: Date | null;
  },
>(row: T): T & { status: string } {
  if (
    row.status === "healthy" &&
    row.lastSuccessAt &&
    Date.now() - row.lastSuccessAt.getTime() > SOURCE_STALE_MS
  ) {
    return { ...row, status: "stale" };
  }
  return row;
}

export function serializeSecurityFusionEvent(
  row: Record<string, unknown>,
  includeEvidenceAttributes: boolean,
): Record<string, unknown> {
  const attributes = json(String(row["attributesJson"] ?? "{}"));
  return {
    ...row,
    attributes: includeEvidenceAttributes ? attributes : { redacted: true },
    attributesJson: undefined,
  };
}

async function verifyIngest(
  c: Context<AppVariables>,
  raw: string,
): Promise<CollectorCredential> {
  let credentials: Map<string, CollectorCredential>;
  try {
    credentials = configuredCollectorCredentials();
  } catch {
    throw new HttpError(
      503,
      "SECURITY_FUSION_DISABLED",
      "Security Fusion collector credentials are invalid",
    );
  }
  if (credentials.size === 0) {
    throw new HttpError(
      503,
      "SECURITY_FUSION_DISABLED",
      "Security Fusion ingest is not configured",
    );
  }
  const collectorId = c.req.header("x-security-collector-id") ?? "";
  const credential = credentials.get(collectorId);
  if (!credential)
    throw new HttpError(
      401,
      "INVALID_INGEST_SIGNATURE",
      "Invalid signed ingest request",
    );
  const timestamp = c.req.header("x-security-timestamp") ?? "";
  const nonce = c.req.header("x-security-nonce") ?? "";
  const signature = c.req.header("x-security-signature") ?? "";
  const timestampMs = Date.parse(timestamp);
  if (
    !nonce ||
    nonce.length > 160 ||
    !Number.isFinite(timestampMs) ||
    Math.abs(Date.now() - timestampMs) > INGEST_SKEW_MS
  ) {
    throw new HttpError(
      401,
      "INVALID_INGEST_SIGNATURE",
      "Stale or malformed signed ingest request",
    );
  }
  const expected = securityFusionIngestSignature(
    credential.secret,
    collectorId,
    timestamp,
    nonce,
    raw,
  );
  if (!safeEqual(expected, signature))
    throw new HttpError(
      401,
      "INVALID_INGEST_SIGNATURE",
      "Invalid signed ingest request",
    );
  try {
    await getDb().$transaction(async (db) => {
      const existing = await db.securityFusionCollector.findUnique({
        where: { id: collectorId },
      });
      if (existing?.revokedAt || existing?.status === "revoked") {
        throw new HttpError(
          401,
          "COLLECTOR_REVOKED",
          "Collector identity has been revoked",
        );
      }
      await db.securityFusionCollector.upsert({
        where: { id: collectorId },
        create: {
          id: collectorId,
          displayName: credential.displayName,
          credentialFingerprint: collectorCredentialFingerprint(
            credential.secret,
          ),
          allowedSourcesJson: JSON.stringify(credential.allowedSources),
          schemaVersion: credential.schemaVersion,
          dataClassification: credential.dataClassification,
          status: "active",
          lastReceiptAt: new Date(),
        },
        update: {
          displayName: credential.displayName,
          credentialFingerprint: collectorCredentialFingerprint(
            credential.secret,
          ),
          allowedSourcesJson: JSON.stringify(credential.allowedSources),
          schemaVersion: credential.schemaVersion,
          dataClassification: credential.dataClassification,
          lastReceiptAt: new Date(),
        },
      });
      await db.securityFusionNonce.create({
        data: {
          nonce,
          collectorId,
          // Keep the nonce until its signed timestamp can no longer pass the skew check.
          expiresAt: new Date(
            Math.max(Date.now(), timestampMs) + INGEST_SKEW_MS,
          ),
        },
      });
    });
  } catch (error) {
    // Only a duplicate nonce is a replay; a storage failure stays a server error.
    if ((error as { code?: unknown } | null)?.code !== "P2002") throw error;
    throw new HttpError(
      409,
      "INGEST_REPLAY",
      "Ingest nonce has already been used",
    );
  }
  return credential;
}

securityFusionRouter.post("/ingest/events", async (c) => {
  const raw = await c.req.text();
  const credential = await verifyIngest(c, raw);
  try {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(raw);
    } catch {
      throw new HttpError(400, "VALIDATION_ERROR", "Invalid JSON body");
    }
    validateSecurityFusionBatchEnvelope(
      parsedJson,
      Buffer.byteLength(raw, "utf8"),
    );
    const parsed = securityFusionEventBatchSchema.safeParse(parsedJson);
    if (!parsed.success)
      throw new HttpError(
        400,
        "VALIDATION_ERROR",
        parsed.error.issues.map((issue) => issue.message).join("; "),
      );
    if (parsed.data.collectorId !== credential.collectorId) {
      throw new HttpError(
        403,
        "COLLECTOR_IDENTITY_MISMATCH",
        "Signed collector identity does not match the batch",
      );
    }
    const disallowed = parsed.data.events.find(
      (event) => !credential.allowedSources.includes(event.source),
    );
    // A checkpoint key is a source or `<installationId>:<source>`: admission is by its source.
    const checkpointSources = Object.keys(parsed.data.checkpoints ?? {}).map(
      (key) => checkpointKeyParts(key)?.source,
    );
    if (
      disallowed ||
      checkpointSources.some(
        (source) => !source || !credential.allowedSources.includes(source),
      )
    ) {
      throw new HttpError(
        403,
        "COLLECTOR_SOURCE_FORBIDDEN",
        "Collector is not authorized for one or more source types",
      );
    }
    const result = await ingestSecurityFusionBatch(parsed.data);
    if (result.rejected.length > 0)
      console.warn(
        "[WARN] POST /api/v1/security-fusion/ingest/events rejected events",
        JSON.stringify(
          result.rejected.map((item) => ({
            index: item.index,
            code: item.code,
            source: parsed.data.events[item.index]?.source,
            kind: parsed.data.events[item.index]?.kind,
          })),
        ),
      );
    await getDb().securityFusionCollector.update({
      where: { id: credential.collectorId },
      data: { lastSuccessAt: new Date(), lastErrorAt: null, lastError: null },
    });
    return c.json({ success: true, data: result }, 202);
  } catch (error) {
    const message = error instanceof HttpError ? error.code : "INGEST_FAILED";
    await getDb()
      .securityFusionCollector.update({
        where: { id: credential.collectorId },
        data: { lastErrorAt: new Date(), lastError: message },
      })
      .catch(() => undefined);
    throw error;
  }
});

securityFusionRouter.get("/ingest/checkpoints", async (c) => {
  const credential = await verifyIngest(c, "");
  const states = await getDb().securityFusionSourceState.findMany({
    where: {
      checkpoint: { not: null },
      // The admitted sources, and their cursors per installation (`<installationId>:<source>`).
      OR: [
        { source: { in: credential.allowedSources } },
        ...credential.allowedSources.map((source) => ({ source: { endsWith: `:${source}` } })),
      ],
    },
    select: { source: true, checkpoint: true },
  });
  return c.json({
    success: true,
    allowedSources: credential.allowedSources,
    data: Object.fromEntries(
      states
        .filter((state) => {
          const parts = checkpointKeyParts(state.source);
          return parts !== undefined && credential.allowedSources.includes(parts.source);
        })
        .map((state) => [state.source, state.checkpoint]),
    ),
  });
});

securityFusionRouter.post("/ingest/source-status", async (c) => {
  const raw = await c.req.text();
  const credential = await verifyIngest(c, raw);
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(raw);
  } catch {
    throw new HttpError(400, "VALIDATION_ERROR", "Invalid JSON body");
  }
  const parsed = securityFusionSourceReportSchema.safeParse(parsedJson);
  if (!parsed.success) {
    throw new HttpError(
      400,
      "VALIDATION_ERROR",
      parsed.error.issues.map((issue) => issue.message).join("; "),
    );
  }
  if (parsed.data.collectorId !== credential.collectorId) {
    throw new HttpError(
      403,
      "COLLECTOR_IDENTITY_MISMATCH",
      "Signed collector identity does not match the report",
    );
  }
  if (
    parsed.data.sources.some(
      (item) => !credential.allowedSources.includes(item.source),
    )
  ) {
    throw new HttpError(
      403,
      "COLLECTOR_SOURCE_FORBIDDEN",
      "Collector is not authorized for one or more source types",
    );
  }
  const now = new Date();
  await getDb().$transaction(
    parsed.data.sources.map((item) =>
      getDb().securityFusionSourceState.upsert({
        where: { source: item.source },
        create: {
          id: item.source,
          source: item.source,
          status: item.status,
          checkpoint: item.checkpoint,
          lastEventAt: item.lastEventAt ? new Date(item.lastEventAt) : null,
          lastSuccessAt: item.status === "healthy" ? now : null,
          lastErrorAt:
            item.status === "error" || item.status === "degraded" ? now : null,
          lastError: item.error ?? null,
          ...(item.poll ? { lastPollAt: now, lastPollRecords: item.poll.records, lastPollPages: item.poll.pages } : {}),
        },
        update: {
          status: item.status,
          ...(item.checkpoint === undefined
            ? {}
            : { checkpoint: item.checkpoint }),
          ...(item.lastEventAt === undefined
            ? {}
            : { lastEventAt: new Date(item.lastEventAt) }),
          ...(item.status === "healthy"
            ? { lastSuccessAt: now, lastErrorAt: null, lastError: null }
            : {}),
          ...(item.status === "error" || item.status === "degraded"
            ? { lastErrorAt: now, lastError: item.error ?? item.status }
            : {}),
          ...(item.status === "configured" || item.status === "unconfigured"
            ? { lastErrorAt: null, lastError: null }
            : {}),
          ...(item.poll ? { lastPollAt: now, lastPollRecords: item.poll.records, lastPollPages: item.poll.pages } : {}),
        },
      }),
    ),
  );
  const failed = parsed.data.sources.find(
    (item) => item.status === "error" || item.status === "degraded",
  );
  await getDb().securityFusionCollector.update({
    where: { id: credential.collectorId },
    data: failed
      ? {
          lastErrorAt: now,
          lastError: `${failed.source}: ${failed.error ?? failed.status}`,
        }
      : { lastSuccessAt: now, lastErrorAt: null, lastError: null },
  });
  return c.json(
    { success: true, data: { updated: parsed.data.sources.length } },
    202,
  );
});

securityFusionRouter.use("*", authMiddleware);
// VIEWER may read only the summary pages; every other route needs case read access.
const summaryReads = new Set(["/overview", "/sources", "/policies"]);
securityFusionRouter.use("*", (c, next) =>
  requirePermission(
    c.req.method === "GET" && summaryReads.has(c.req.path.replace(/^\/api\/v1\/security-fusion/, ""))
      ? "security-fusion:summary"
      : "security-fusion:read",
  )(c, next),
);
registerLabRoutes(securityFusionRouter);
securityFusionRouter.get("/audit", requireRole("ADMIN"), async (c) => {
  const date = c.req.query("date");
  if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date))
    return c.json({ error: "Invalid date" }, 400);
  const result = await queryAuditEvents({
    date,
    page: Number(c.req.query("page") ?? 1),
    pageSize: 100,
  });
  return c.json({ success: true, data: result });
});

securityFusionRouter.get("/overview", async (c) => {
  const db = getDb();
  // A VIEWER gets the counts and source health, not the case titles and summaries.
  const casesVisible = hasPermission(getUser(c), "security-fusion:read");
  const [openCases, sources, bySeverity] = await Promise.all([
    casesVisible ? db.securityFusionCase.findMany({
      where: {
        archivedAt: null,
        status: { notIn: ["resolved", "false_positive"] },
      },
      orderBy: { lastSeenAt: "desc" },
      take: 12,
    }) : Promise.resolve([]),
    db.securityFusionSourceState.findMany({ where: SOURCE_ROWS, orderBy: { source: "asc" } }),
    db.securityFusionCase.groupBy({
      by: ["severity"],
      where: {
        archivedAt: null,
        status: { notIn: ["resolved", "false_positive"] },
      },
      _count: { id: true },
    }),
  ]);
  return c.json({
    success: true,
    data: {
      generatedAt: new Date().toISOString(),
      openCases: openCases.map((row) =>
        serializeCase(row as unknown as Record<string, unknown>),
      ),
      sources: sources.map(serializeSourceState),
      bySeverity,
      // Counts only: skipped node names are on /inventory, which needs case read access.
      inventory: inventorySummary(),
    },
  });
});

securityFusionRouter.get("/sources", async (c) => {
  const rows = await getDb().securityFusionSourceState.findMany({
    where: SOURCE_ROWS,
    orderBy: { source: "asc" },
  });
  const known = new Map(rows.map((row) => [row.source, row]));
  return c.json({
    success: true,
    data: securityFusionSourceSchema.options.map((source) => {
      const state = known.get(source);
      return state
        ? serializeSourceState(state)
        : { id: source, source, status: "unconfigured" };
    }),
  });
});

// Magnus inventory sync: degraded or failed syncs and the nodes Magnus skipped.
securityFusionRouter.get("/inventory", (c) =>
  c.json({ success: true, data: inventoryStatus() }),
);

securityFusionRouter.get("/source-registry", async (c) => {
  const collectors = await getDb().securityFusionCollector.findMany({
    orderBy: { displayName: "asc" },
  });
  return c.json({
    success: true,
    data: collectors.map((collector) => ({
      ...collector,
      allowedSources: json(collector.allowedSourcesJson),
      allowedSourcesJson: undefined,
      credentialFingerprint: undefined,
      cursorHealth: collector.lastErrorAt
        ? "error"
        : collector.lastSuccessAt
          ? "healthy"
          : "pending",
    })),
  });
});

securityFusionRouter.post(
  "/source-registry/:id/revoke",
  requireRole("ADMIN"),
  async (c) => {
    const collectorId = c.req.param("id")!;
    const revokedAt = new Date();
    const result = await getDb().securityFusionCollector.updateMany({
      where: { id: collectorId, status: { not: "revoked" }, revokedAt: null },
      data: { status: "revoked", revokedAt },
    });
    if (result.count !== 1) {
      throw new HttpError(
        409,
        "INVALID_COLLECTOR_STATE",
        "Collector is missing or already revoked",
      );
    }
    await auditCommitted({
      action: "security_fusion.collector.revoke",
      actorId: getUser(c).userId,
      targetType: "security-fusion-collector",
      targetId: collectorId,
      details: { revokedAt: revokedAt.toISOString() },
    });
    return c.json({
      success: true,
      data: { id: collectorId, status: "revoked", revokedAt },
    });
  },
);

securityFusionRouter.get("/events", async (c) => {
  const source = c.req.query("source");
  const kind = c.req.query("kind");
  const limit = boundedQueryInteger(c.req.query("limit"), 100, 1, 250);
  const position = readPosition(c.req.query("cursor"), "time");
  const { rows, nextCursor } = page(
    await getDb().securityFusionEvent.findMany({
      where: {
        ...(source ? { source } : {}),
        ...(kind ? { kind: { contains: kind } } : {}),
        ...after("observedAt", position),
      },
      orderBy: newestFirst("observedAt"),
      take: limit + 1,
    }),
    limit,
    (row) => row.observedAt,
  );
  const includeEvidenceAttributes = hasPermission(
    getUser(c),
    "security-fusion:evidence:read",
  );
  return c.json({
    success: true,
    data: rows.map((row) =>
      serializeSecurityFusionEvent(
        row as unknown as Record<string, unknown>,
        includeEvidenceAttributes,
      ),
    ),
    nextCursor,
  });
});

securityFusionRouter.get("/entities", async (c) => {
  const type = c.req.query("type");
  const limit = boundedQueryInteger(c.req.query("limit"), 100, 1, 250);
  const position = readPosition(c.req.query("cursor"), "time");
  const { rows, nextCursor } = page(
    await getDb().securityFusionEntity.findMany({
      where: { ...(type ? { type } : {}), ...after("lastSeenAt", position) },
      orderBy: newestFirst("lastSeenAt"),
      take: limit + 1,
    }),
    limit,
    (row) => row.lastSeenAt,
  );
  return c.json({
    success: true,
    data: rows.map((row) => ({
      ...row,
      aliases: json(row.aliasesJson),
      aliasesJson: undefined,
    })),
    nextCursor,
  });
});

securityFusionRouter.get("/entities/:id", async (c) => {
  const entity = await getDb().securityFusionEntity.findUnique({
    where: { id: c.req.param("id") },
  });
  if (!entity)
    throw new HttpError(404, "NOT_FOUND", "Security entity not found");
  const links = await getDb().securityFusionCaseEntity.findMany({
    where: { entityId: entity.id },
    orderBy: { id: "desc" },
    take: SECURITY_FUSION_RETENTION_POLICY.maxCaseRelationships + 1,
  });
  const relationshipsTruncated =
    links.length > SECURITY_FUSION_RETENTION_POLICY.maxCaseRelationships;
  if (relationshipsTruncated) incMetric("securityFusionRelationshipTruncated");
  const cases = await getDb().securityFusionCase.findMany({
    where: {
      archivedAt: null,
      id: {
        in: links
          .slice(0, SECURITY_FUSION_RETENTION_POLICY.maxCaseRelationships)
          .map((link) => link.caseId),
      },
    },
    orderBy: { lastSeenAt: "desc" },
  });
  return c.json({
    success: true,
    data: {
      ...entity,
      aliases: json(entity.aliasesJson),
      cases: cases.map((row) =>
        serializeCase(row as unknown as Record<string, unknown>),
      ),
      relationshipsTruncated,
      relationshipLimit: SECURITY_FUSION_RETENTION_POLICY.maxCaseRelationships,
    },
  });
});

securityFusionRouter.get("/cases", async (c) => {
  const status = c.req.query("status");
  const archived = c.req.query("archived") === "true";
  const entityType = c.req.query("entityType");
  const entity = c.req.query("entity");
  const limit = boundedQueryInteger(c.req.query("limit"), 100, 1, 250);
  const position = readPosition(c.req.query("cursor"), "time");
  let caseIds: string[] | undefined;
  if (entityType !== undefined || entity !== undefined) {
    const filter = securityFusionCaseEntityFilterSchema.safeParse({ entityType, entity });
    if (!filter.success)
      throw new HttpError(
        400,
        "INVALID_ENTITY_FILTER",
        "entityType and entity must be given together and name a supported entity",
      );
    const entityIds = await resolveCaseFilterEntityIds(
      filter.data.entityType,
      filter.data.entity,
    );
    if (entityIds.length === 0) return c.json({ success: true, data: [], nextCursor: null });
    // Join through case entity links in the database so each page of newest cases is exact.
    const cursorAt = position ? (position.at as Date).toISOString() : null, cursorId = position?.id ?? null;
    const linked = await getDb().$queryRaw<Array<{ id: string }>>`
      SELECT c."id" FROM "security_fusion_cases" c
      WHERE (${status || null}::text IS NULL OR c."status" = ${status || null}::text)
        AND (CASE WHEN ${archived}::boolean THEN c."archivedAt" IS NOT NULL ELSE c."archivedAt" IS NULL END)
        AND EXISTS (
          SELECT 1 FROM "security_fusion_case_entities" ce
          WHERE ce."caseId" = c."id" AND ce."entityId" = ANY(${entityIds}::text[])
        )
        AND (${cursorAt}::timestamp(3) IS NULL OR c."lastSeenAt" < ${cursorAt}::timestamp(3)
          OR (c."lastSeenAt" = ${cursorAt}::timestamp(3) AND c."id" < ${cursorId}::text))
      ORDER BY c."lastSeenAt" DESC, c."id" DESC
      LIMIT ${limit + 1}`;
    caseIds = linked.map((row) => row.id);
    if (caseIds.length === 0) return c.json({ success: true, data: [], nextCursor: null });
  }
  const { rows, nextCursor } = page(
    await getDb().securityFusionCase.findMany({
      where: {
        ...(status ? { status } : {}),
        archivedAt: archived ? { not: null } : null,
        ...(caseIds ? { id: { in: caseIds } } : {}),
        ...after("lastSeenAt", position),
      },
      orderBy: newestFirst("lastSeenAt"),
      take: limit + 1,
    }),
    limit,
    (row) => row.lastSeenAt,
  );
  return c.json({
    success: true,
    data: rows.map((row) =>
      serializeCase(row as unknown as Record<string, unknown>),
    ),
    nextCursor,
  });
});

export async function loadSecurityFusionCaseDetail(
  caseId: string,
  includeEvidence: boolean,
) {
  const caseRow = await getDb().securityFusionCase.findUnique({
    where: { id: caseId },
  });
  if (!caseRow)
    throw new HttpError(404, "NOT_FOUND", "Security case not found");
  const [
    caseEvents,
    caseEntities,
    activity,
    evidence,
    investigations,
    assurancePackets,
    actions,
    relationshipRows,
  ] = await Promise.all([
    getDb().securityFusionCaseEvent.findMany({
      where: { caseId },
      orderBy: { id: "desc" },
      take: SECURITY_FUSION_CASE_DETAIL_LIMITS.events,
    }),
    getDb().securityFusionCaseEntity.findMany({
      where: { caseId },
      orderBy: { id: "desc" },
      take: SECURITY_FUSION_CASE_DETAIL_LIMITS.entities,
    }),
    getDb().securityFusionCaseActivity.findMany({
      where: { caseId },
      orderBy: { createdAt: "desc" },
      take: SECURITY_FUSION_CASE_DETAIL_LIMITS.activity,
    }),
    getDb().securityFusionEvidence.findMany({
      where: { caseId },
      orderBy: { preservedAt: "desc" },
      take: SECURITY_FUSION_CASE_DETAIL_LIMITS.evidence,
    }),
    getDb().securityFusionInvestigation.findMany({
      where: { caseId },
      orderBy: { revision: "desc" },
      take: SECURITY_FUSION_CASE_DETAIL_LIMITS.investigations,
    }),
    getDb().securityFusionAssurancePacket.findMany({
      where: { caseId },
      orderBy: { createdAt: "desc" },
      take: SECURITY_FUSION_CASE_DETAIL_LIMITS.assurancePackets,
    }),
    getDb().securityFusionAction.findMany({
      where: { caseId },
      orderBy: { createdAt: "desc" },
      take: SECURITY_FUSION_CASE_DETAIL_LIMITS.actions,
    }),
    getDb().securityFusionCaseRelationship.findMany({
      where: { OR: [{ fromCaseId: caseId }, { toCaseId: caseId }] },
      orderBy: { createdAt: "desc" },
      take: SECURITY_FUSION_CASE_DETAIL_LIMITS.relationships + 1,
    }),
  ]);
  const relationshipsTruncated =
    relationshipRows.length > SECURITY_FUSION_CASE_DETAIL_LIMITS.relationships;
  if (relationshipsTruncated) incMetric("securityFusionRelationshipTruncated");
  const relationships = relationshipRows.slice(
    0,
    SECURITY_FUSION_CASE_DETAIL_LIMITS.relationships,
  );
  const relatedCaseIds = [
    ...new Set(
      relationships.map((row) =>
        row.fromCaseId === caseId ? row.toCaseId : row.fromCaseId,
      ),
    ),
  ];
  const [events, entities, relatedCases] = await Promise.all([
    getDb().securityFusionEvent.findMany({
      where: { id: { in: caseEvents.map((row) => row.eventId) } },
      orderBy: { observedAt: "asc" },
    }),
    getDb().securityFusionEntity.findMany({
      where: { id: { in: caseEntities.map((row) => row.entityId) } },
      orderBy: { type: "asc" },
    }),
    getDb().securityFusionCase.findMany({
      where: { id: { in: relatedCaseIds } },
      orderBy: { lastSeenAt: "desc" },
    }),
  ]);
  const contributions = new Map(
    caseEvents.map((row) => [
      row.eventId,
      {
        ruleId: row.ruleId,
        confidenceContribution: row.confidenceContribution,
      },
    ]),
  );
  return {
    case: serializeCase(caseRow as unknown as Record<string, unknown>),
    events: events.map((row) => ({
      ...serializeSecurityFusionEvent(
        row as unknown as Record<string, unknown>,
        includeEvidence,
      ),
      ...contributions.get(row.id),
    })),
    entities,
    activity: activity.reverse().map((row) => ({
      ...row,
      detail: json(row.detailJson),
      detailJson: undefined,
    })),
    evidence: includeEvidence
      ? evidence
      : evidence.map((row) => ({
          id: row.id,
          caseId: row.caseId,
          eventId: row.eventId,
          mediaType: row.mediaType,
          sha256: row.sha256,
          preservedAt: row.preservedAt,
          expiresAt: row.expiresAt,
          restricted: true,
        })),
    labRunId: (await getDb().securityFusionLabRun.findUnique({ where: { caseId }, select: { id: true } }))?.id ?? null,
    investigations: investigations.map((row) => ({
      ...row,
      draft: json(row.draftJson),
      draftJson: undefined,
    })),
    assurancePackets: assurancePackets.map((row) => ({
      ...row,
      packet: json(row.packetJson),
      packetJson: undefined,
    })),
    actions: actions.map((row) => ({
      ...row,
      preview: json(row.previewJson),
      result: row.resultJson ? json(row.resultJson) : null,
      approvalTokenHash: undefined,
    })),
    relationships: relationships.map((row) => ({
      ...row,
      rationale: json(row.rationaleJson),
      rationaleJson: undefined,
    })),
    relatedCases: relatedCases.map((row) =>
      serializeCase(row as unknown as Record<string, unknown>),
    ),
    relationshipsTruncated,
    limits: SECURITY_FUSION_CASE_DETAIL_LIMITS,
  };
}

securityFusionRouter.get("/cases/:id", async (c) => {
  const detail = await loadSecurityFusionCaseDetail(
    c.req.param("id"),
    hasPermission(getUser(c), "security-fusion:evidence:read"),
  );
  return c.json({ success: true, data: { ...detail, responseAvailable: dispatchAvailable(), canApprove: getUser(c).role === "ADMIN", approvalMode: approvalMode() === "external" ? "external" : "console" } });
});

securityFusionRouter.patch(
  "/cases/:id",
  requireRole("ADMIN", "OPERATOR"),
  async (c) => {
    const parsed = casePatchSchema.safeParse(await jsonBody(c));
    if (!parsed.success)
      throw new HttpError(
        400,
        "VALIDATION_ERROR",
        parsed.error.issues.some((issue) => issue.path[0] === "status")
          ? "Invalid case status"
          : "Invalid case update",
      );
    // Only the validated fields are applied and recorded in case activity.
    const body = parsed.data;
    const user = getUser(c);
    if (body.status === "resolved") {
      const row = await resolveCaseWithVerifiedClosure(
        c.req.param("id")!, user.userId, body.assignedTo,
      );
      return c.json({ success: true, data: serializeCase(row as unknown as Record<string, unknown>) });
    }
    const row = await getDb()
      .securityFusionCase.update({
        where: { id: c.req.param("id") },
        data: {
          ...(body.status
            ? {
                status: body.status,
                resolvedAt: body.status === "false_positive" ? new Date() : null,
              }
            : {}),
          ...(body.assignedTo !== undefined
            ? { assignedTo: body.assignedTo }
            : {}),
        },
      })
      .catch((error: unknown) => {
        if ((error as { code?: unknown } | null)?.code === "P2025")
          throw new HttpError(404, "NOT_FOUND", "Security case not found");
        throw error;
      });
    await getDb().securityFusionCaseActivity.create({
      data: {
        caseId: row.id,
        kind: "case.updated",
        actorId: user.userId,
        detailJson: JSON.stringify(body),
      },
    });
    return c.json({
      success: true,
      data: serializeCase(row as unknown as Record<string, unknown>),
    });
  },
);

securityFusionRouter.post('/cases/:id/assurance/exposure/preview', bodyLimitMiddleware(65_536), async (c) => c.json({
  success: true, data: await previewExposureAssessment(c.req.param('id')!, await jsonBody(c)),
}));

for (const [path, create] of [
  ["exposure", createExposureAssessment],
  ["investigation", createInvestigationPacket],
  ["review", createTargetedReview],
  ["closure", createVerifiedClosure],
] as const) {
  securityFusionRouter.post(
    `/cases/:id/assurance/${path}`,
    requireRole("ADMIN", "OPERATOR"),
    async (c) => c.json({ success: true, data: await create(
      c.req.param("id")!, getUser(c).userId, await jsonBody(c),
    ) }, 201),
  );
}

securityFusionRouter.post(
  "/cases/:id/investigations",
  requireRole("ADMIN", "OPERATOR"),
  async (c) => {
    const parsed = securityFusionInvestigationDraftSchema.safeParse(
      await jsonBody(c),
    );
    if (!parsed.success)
      throw new HttpError(
        400,
        "VALIDATION_ERROR",
        parsed.error.issues.map((issue) => issue.message).join("; "),
      );
    const row = await saveInvestigation(
      c.req.param("id")!,
      getUser(c).userId,
      parsed.data,
    );
    return c.json(
      {
        success: true,
        data: { ...row, draft: parsed.data, draftJson: undefined },
      },
      201,
    );
  },
);

securityFusionRouter.post(
  "/cases/:id/evidence/:eventId/preserve",
  requireRole("ADMIN", "OPERATOR"),
  async (c) => {
    const caseId = c.req.param("id")!;
    const row = await preserveEvidence(
      caseId,
      c.req.param("eventId")!,
      getUser(c).userId,
    );
    await auditCommitted({
      action: "security_fusion.evidence.preserve",
      actorId: getUser(c).userId,
      targetType: "security-case",
      targetId: caseId,
      details: {
        evidenceId: row.id,
        sha256: row.sha256,
        byteSize: row.byteSize,
      },
    });
    return c.json({ success: true, data: row }, 201);
  },
);

securityFusionRouter.get(
  "/evidence",
  requirePermission("security-fusion:evidence:read"),
  async (c) => {
    const limit = boundedQueryInteger(c.req.query("limit"), 250, 1, 250);
    const position = readPosition(c.req.query("cursor"), "time");
    const { rows, nextCursor } = page(
      await getDb().securityFusionEvidence.findMany({
        where: after("preservedAt", position),
        orderBy: newestFirst("preservedAt"),
        take: limit + 1,
      }),
      limit,
      (row) => row.preservedAt,
    );
    return c.json({ success: true, data: rows, nextCursor });
  },
);

securityFusionRouter.get(
  "/deletion-receipts",
  requirePermission("security-fusion:evidence:read"),
  async (c) => {
    const limit = boundedQueryInteger(c.req.query("limit"), 250, 1, 250);
    const position = readPosition(c.req.query("cursor"), "sequence");
    const [rows, chainHead] = await Promise.all([
      getDb().securityFusionDeletionReceipt.findMany({
        where: after("chainSequence", position),
        orderBy: newestFirst("chainSequence"),
        take: limit + 1,
      }),
      getDb().securityFusionReceiptChainHead.findUnique({
        where: { id: "security-fusion" },
        select: { headSha256: true, chainSequence: true, updatedAt: true },
      }),
    ]);
    const { rows: receipts, nextCursor } = page(rows, limit, (row) => row.chainSequence);
    return c.json({
      success: true,
      data: { receipts, chainHead },
      nextCursor,
    });
  },
);

securityFusionRouter.get("/policies", async (c) =>
  c.json({
    success: true,
    data: {
      eventRetentionDays: SECURITY_FUSION_RETENTION_POLICY.eventDays,
      preservedEvidenceDays: SECURITY_FUSION_RETENTION_POLICY.evidenceDays,
      caseArchiveDays: SECURITY_FUSION_RETENTION_POLICY.caseArchiveDays,
      archiveGraceDays: SECURITY_FUSION_RETENTION_POLICY.archiveGraceDays,
      deletionReceiptDays: SECURITY_FUSION_RETENTION_POLICY.deletionReceiptDays,
      perCaseCeilings: {
        events: SECURITY_FUSION_RETENTION_POLICY.maxCaseEvents,
        entities: SECURITY_FUSION_RETENTION_POLICY.maxCaseEntities,
        relationships: SECURITY_FUSION_RETENTION_POLICY.maxCaseRelationships,
        preservedEvidence:
          SECURITY_FUSION_RETENTION_POLICY.maxPreservedEvidence,
        preservedEvidenceBytes:
          SECURITY_FUSION_RETENTION_POLICY.maxPreservedEvidenceBytes,
      },
      approvalTtlMinutes: 10,
      isolation: {
        defaultMinutes: 15,
        maximumMinutes: 30,
        defaultPolicy: "blocked",
      },
      allowedActions: ["service_restart", "host_isolation"],
      deniedActions: [
        "credential_rotation",
        "network_block",
        "arbitrary_command",
      ],
    },
  }),
);

securityFusionRouter.get("/approval-plans", async (c) => {
  if (getUser(c).role !== "ADMIN") requireSentiBridge(c);
  return c.json({ success: true, data: await listContainmentApprovalPlans() });
});

securityFusionRouter.get("/approval-plans/:id", async (c) => {
  if (getUser(c).role !== "ADMIN") requireSentiBridge(c);
  return c.json({ success: true, data: await getContainmentApprovalPlan(c.req.param("id")) });
});

securityFusionRouter.post("/approval-decisions", async (c) => {
  requireSentiBridge(c);
  const result = await recordContainmentApproval(await jsonBody(c));
  if (result.outbox_id) void dispatchSecurityFusionOutbox().catch(() => undefined);
  await auditCommitted({
    action: `security_fusion.action.external_${result.decision}`,
    actorId: "service:senti-approval-bridge",
    targetType: "security-action",
    targetId: result.proposal_id.replace(/^containment:/, ""),
    details: { proposalId: result.proposal_id, decisionId: result.decision_id,
      executionId: result.execution_id, replay: result.replay, outboxId: result.outbox_id },
  });
  return c.json({ success: true, data: { decision_id: result.decision_id,
    proposal_id: result.proposal_id, decision: result.decision,
    execution_id: result.execution_id, accepted: result.accepted, replay: result.replay } });
});

securityFusionRouter.post(
  "/cases/:id/actions/preview",
  requireRole("ADMIN", "OPERATOR"),
  async (c) => {
    if (!responseConfigured()) throw new HttpError(503, "RESPONSE_UNCONFIGURED", "Magnus response is not configured");
    const parsed = securityFusionContainmentPreviewSchema.safeParse({
      ...((await jsonBody(c)) as object | null),
      caseId: c.req.param("id"),
    });
    if (!parsed.success)
      throw new HttpError(
        400,
        "VALIDATION_ERROR",
        parsed.error.issues.map((issue) => issue.message).join("; "),
      );
    const node = await validateActionTarget({
      nodeId: parsed.data.nodeId,
      kind: parsed.data.kind,
      serviceName: parsed.data.serviceName ?? null,
    });
    const preview = {
      ...parsed.data,
      node: { id: node.id, name: node.name, hostname: node.hostname },
      rollbackPlan:
        parsed.data.kind === "host_isolation"
          ? `Automatic release after ${parsed.data.isolationMinutes ?? 15} minutes; ADMIN may release immediately.`
          : "Verify the service returns active and the node heartbeat remains fresh.",
      expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(),
    };
    const previewJson = JSON.stringify(preview);
    const row = await getDb().securityFusionAction.create({
      data: {
        caseId: parsed.data.caseId,
        nodeId: node.id,
        kind: parsed.data.kind,
        serviceName: parsed.data.serviceName,
        isolationMinutes:
          parsed.data.isolationMinutes ??
          (parsed.data.kind === "host_isolation" ? 15 : null),
        rationale: parsed.data.rationale,
        rollbackPlan: preview.rollbackPlan,
        previewJson,
        previewSha256: sha256(previewJson),
        requestedBy: getUser(c).userId,
      },
    });
    return c.json(
      { success: true, data: { ...row, preview, previewJson: undefined } },
      201,
    );
  },
);

securityFusionRouter.post(
  "/actions/:id/request",
  requireRole("ADMIN", "OPERATOR"),
  async (c) => {
    if (!responseConfigured()) throw new HttpError(503, "RESPONSE_UNCONFIGURED", "Magnus response is not configured");
    const tokenHash = sha256(randomBytes(32).toString("hex"));
    const expiresAt = new Date(Date.now() + APPROVAL_TTL_MS);
    const row = await getDb().$transaction(async (db) => {
      const action = await db.securityFusionAction.findUnique({
        where: { id: c.req.param("id") },
      });
      if (!action)
        throw new HttpError(
          409,
          "INVALID_ACTION_STATE",
          "Action is not previewable",
        );
      const plan = createContainmentPlan(action, expiresAt);
      const { plan_sha256: planSha256, ...planView } = plan;
      const transitioned = await db.securityFusionAction.updateMany({
        where: {
          id: action.id,
          status: { in: securityFusionActionSources("pending_approval") },
        },
        data: {
          status: "pending_approval",
          approvalTokenHash: tokenHash,
          approvalExpiresAt: expiresAt,
        },
      });
      if (transitioned.count !== 1) {
        throw new HttpError(
          409,
          "INVALID_ACTION_STATE",
          "Action is not previewable",
        );
      }
      await db.securityFusionActionApproval.create({
        data: {
          actionId: action.id,
          previewSha256: action.previewSha256,
          planRevision: plan.revision,
          planJson: JSON.stringify(planView),
          planSha256,
          tokenHash,
          requestedBy: getUser(c).userId,
          expiresAt,
        },
      });
      return {
        ...action,
        status: "pending_approval",
        plan,
        approvalExpiresAt: expiresAt,
      };
    });
    await auditCommitted({
      action: "security_fusion.action.request",
      actorId: getUser(c).userId,
      targetType: "security-action",
      targetId: row.id,
      details: { previewSha256: row.previewSha256, expiresAt: row.approvalExpiresAt },
    });
    return c.json({
      success: true,
      data: {
        id: row.id,
        status: row.status,
        previewSha256: row.previewSha256,
        preview: JSON.parse(row.previewJson),
        caseId: row.caseId,
        approvalExpiresAt: row.approvalExpiresAt,
        plan: row.plan,
      },
    });
  },
);

for (const decision of ["approve", "reject"] as const) {
  securityFusionRouter.post(`/actions/:id/${decision}`, requireRole("ADMIN"), async c => {
    if (decision === "approve") requireRecentAuthentication(getUser(c));
    const result = await decideAsAdmin(c.req.param("id")!, getUser(c).userId, decision, await c.req.json().catch(() => null));
    await auditCommitted({ action: `security_fusion.action.admin_${decision}`, actorId: getUser(c).userId, targetType: "security-action", targetId: result.actionId, details: { decisionId: result.id, executionId: result.executionId } });
    return c.json({ success: true, data: result });
  });
}

securityFusionRouter.post(
  "/actions/:id/cancel",
  requireRole("ADMIN", "OPERATOR"),
  async (c) => {
    const actionId = c.req.param("id")!;
    const row = await cancelSecurityFusionAction(actionId, getUser(c).userId);
    if (!row)
      throw new HttpError(
        409,
        "INVALID_ACTION_STATE",
        "Only unexecuted actions may be cancelled",
      );
    return c.json({
      success: true,
      data: { id: actionId, status: "cancelled" },
    });
  },
);

export const RELEASE_DISPATCH_WAIT_MS = 10_000;
/** Wait for `work` (ignoring its outcome) or `ms`, whichever comes first. */
export async function settleWithin(work: Promise<unknown>, ms: number): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  await Promise.race([
    work.catch(() => undefined),
    new Promise((resolve) => { timer = setTimeout(resolve, ms); }),
  ]);
  clearTimeout(timer);
}

securityFusionRouter.post(
  "/actions/:id/release",
  requireRole("ADMIN"),
  async (c) => {
    const user = getUser(c);
    const claimed = await getDb().$transaction(async (db) => {
      const action = await db.securityFusionAction.findUnique({
        where: { id: c.req.param("id") },
      });
      if (!action || action.kind !== "host_isolation") {
        throw new HttpError(
          409,
          "INVALID_ACTION_STATE",
          "Only an executed isolation may be released",
        );
      }
      const transitioned = await db.securityFusionAction.updateMany({
        where: {
          id: action.id,
          status: { in: securityFusionActionSources("release_pending") },
        },
        data: { status: "release_pending" },
      });
      if (transitioned.count !== 1) {
        throw new HttpError(
          409,
          "INVALID_ACTION_STATE",
          "Only an executed isolation may be released",
        );
      }
      const outbox = await db.securityFusionCommandOutbox.create({
        data: {
          actionId: action.id,
          operation: "release",
          actorId: user.userId,
        },
      });
      return { action, outbox };
    });
    // Give the dispatcher a bounded chance to send the release, so the reply and the case
    // activity report the real command; a slow bridge leaves it release_pending.
    await settleWithin(dispatchSecurityFusionOutbox(), RELEASE_DISPATCH_WAIT_MS);
    const dispatched = await getDb().securityFusionCommandOutbox.findUnique({
      where: { id: claimed.outbox.id },
    });
    await getDb().securityFusionCaseActivity.create({
      data: {
        caseId: claimed.action.caseId,
        kind: "isolation.release_requested",
        actorId: user.userId,
        detailJson: JSON.stringify({
          actionId: claimed.action.id,
          outboxId: claimed.outbox.id,
          commandId: dispatched?.remoteCommandId ?? null,
        }),
      },
    });
    return c.json(
      {
        success: true,
        data: {
          id: claimed.action.id,
          status:
            dispatched?.status === "dispatched"
              ? "releasing"
              : "release_pending",
          commandId: dispatched?.remoteCommandId ?? null,
        },
      },
      202,
    );
  },
);
