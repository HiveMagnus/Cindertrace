import { SOURCE_ROWS } from "./services/source-state.js";
import { auditExportRouter } from "./routes/audit-export.js";
import {isRehearsal,securityWritesEnabled} from "./config/rehearsal.js";
import { readFile } from "node:fs/promises";
import { rateLimitMiddleware } from "./middleware/rate-limit.js";
import { authLimitsRelaxed } from "./config/auth-limits.js";
import { Hono } from "hono";
import type { MiddlewareHandler } from "hono";
import { securityFusionRouter } from "./routes/security-fusion.js";
import { hiveEventsRouter } from "./routes/hive-events.js";
import { errorHandler } from "./middleware/error-handler.js";
import { bodyLimitMiddleware } from "./middleware/body-limit.js";
import { tokenMatches } from "./middleware/auth.js";
import { getDb } from "./db/index.js";
import { backupStaleness, renderMetrics } from "./routes/metrics.js";
import { inventoryStatus, inventorySummary } from "./services/targets.js";
import type { AppVariables } from "./types/index.js";
import { oathweaveBrowserRouter } from './browser-auth/oathweave-routes.js';
import { browserAuthRouter } from './browser-auth/routes.js';
import { registerHealthRoutes, requestContext, securityHeaders } from "@hivemagnus/hive-common/hono";
export const app = new Hono<AppVariables>();
app.onError(errorHandler);
app.use("*", requestContext());
app.use("*", bodyLimitMiddleware(262144));
// Set once the handler is done, replacing what it set: every response is no-store and nosniff.
// The suite's Referrer-Policy and X-Frame-Options defaults are not sent; that is a separate change.
app.use(
  "*",
  securityHeaders({
    apply: "after",
    referrerPolicy: false,
    frameOptions: false,
    headers: { "Cache-Control": "no-store" },
  }),
);
app.route('/api/v1/auth/local', browserAuthRouter());
app.route('/api/v1/audit', auditExportRouter);
app.route('/api/v1/auth/oathweave', oathweaveBrowserRouter());
app.get("/health", (c) =>
  c.json({
    success: true,
    service: "cindertrace-api",
    authLimitsRelaxed: authLimitsRelaxed(),
  }),
);
app.get("/ready", async (c) => {
  await getDb().$queryRaw`SELECT 1`;
  const { redisReady } = await import("./middleware/rate-limit.js");
  await redisReady();
  return c.json({ success: true });
});
// Suite-standard probes. /health and /ready above keep their existing responses.
registerHealthRoutes(app, {
  service: "cindertrace-api",
  checks: [
    { name: "database", check: async () => { await getDb().$queryRaw`SELECT 1`; } },
    {
      name: "redis",
      check: async () => {
        const { redisReady } = await import("./middleware/rate-limit.js");
        await redisReady();
      },
    },
  ],
});
app.get("/metrics", async (c) => {
  if (
    !tokenMatches(
      c.req.header("Authorization")?.replace(/^Bearer /, "") ?? "",
      process.env["METRICS_TOKEN_SHA256"],
    )
  )
    return c.json({ error: "Unauthorized" }, 401);
  const sources = await getDb().securityFusionSourceState.findMany({ where: SOURCE_ROWS });
  let extra = sources
    .map(
      (s) =>
        `security_fusion_source_last_success_seconds{source="${s.source}"} ${s.lastSuccessAt ? s.lastSuccessAt.getTime() / 1000 : 0}`,
    )
    .join("\n");
  extra += "\n" + sources.filter(s => s.lastEventAt).map(s => `security_fusion_source_last_event_seconds{source="${s.source}"} ${s.lastEventAt!.getTime()/1000}`).join("\n");
  extra += `\nsecurity_fusion_unknown_actions ${await getDb().securityFusionAction.count({ where: { status: "unknown" } })}`;
  // Reasons are folded into the known set plus "other", so this is at most a few series.
  for (const [reason, count] of Object.entries(inventoryStatus().skippedByReason))
    extra += `\nsecurity_fusion_inventory_skipped_targets_by_reason{reason="${reason}"} ${count}`;
  try {
    const status = JSON.parse(
      await readFile(
        process.env["SECURITY_BACKUP_STATUS_FILE"] ?? "state/backup-status.json",
        "utf8",
      ),
    );
    extra += `\nsecurity_fusion_backup_last_success_seconds ${Date.parse(status.completedAt) / 1000}`;
    extra += backupStaleness(Date.parse(status.completedAt));
  } catch {
    extra += "\nsecurity_fusion_backup_last_success_seconds 0";
    extra += backupStaleness(0);
  }
  return c.text(renderMetrics() + extra + "\n");
});
app.get("/api/v1/security-fusion/summary", async (c) => {
  if (
    !tokenMatches(
      c.req.header("Authorization")?.replace(/^Bearer /, "") ?? "",
      process.env["SECURITY_SUMMARY_TOKEN_SHA256"],
    )
  )
    return c.json({ error: "Unauthorized" }, 401);
  const [bySeverity, sources] = await Promise.all([
    getDb().securityFusionCase.groupBy({
      by: ["severity"],
      where: {
        archivedAt: null,
        status: { notIn: ["resolved", "false_positive"] },
      },
      _count: { id: true },
    }),
    getDb().securityFusionSourceState.findMany({
      where: SOURCE_ROWS,
      select: {
        source: true,
        status: true,
        lastSuccessAt: true,
        lastEventAt: true,
      },
    }),
  ]);
  return c.json({
    success: true,
    data: {
      generatedAt: new Date().toISOString(),
      bySeverity,
      inventory: inventorySummary(),
      sources: sources.map((s) => ({
        ...s,
        status:
          s.status === "healthy" &&
          (!s.lastSuccessAt || Date.now() - s.lastSuccessAt.getTime() > 300000)
            ? "stale"
            : s.status,
      })),
    },
  });
});
export const securityFusionWriteGate: MiddlewareHandler = async (c, next) => {
  if (
    (isRehearsal() || process.env["SECURITY_INGEST_ENABLED"] !== "true") &&
    c.req.path.includes("/ingest/")
  )
    return c.json({ error: "Ingestion paused" }, 503);
  if (
    !securityWritesEnabled() &&
    c.req.method !== "GET" &&
    !(c.req.method === "POST" && /^\/api\/v1\/security-fusion\/cases\/[^/]+\/assurance\/exposure\/preview$/.test(c.req.path))
  )
    return c.json({ error: "Security writes paused" }, 503);
  await next();
};
app.use("/api/v1/security-fusion/*", securityFusionWriteGate);
app.use(
  "/api/v1/security-fusion/ingest/source-status",
  bodyLimitMiddleware(32768),
);
app.use(
  "/api/v1/security-fusion/*",
  rateLimitMiddleware({ max: 120, failClosed: true }),
);
app.route("/api/v1/security-fusion", securityFusionRouter);
// HiveEvent v1 feed for the HiveXUI inbox; same auth and role rules as case reads.
app.use("/api/v1/hive/*", rateLimitMiddleware({ max: 120, failClosed: true, keyPrefix: "rl-hive" }));
app.route("/api/v1/hive", hiveEventsRouter);
