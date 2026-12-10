import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Hono } from "hono";

/**
 * Suite audit products pulled from several installations keep one cursor per installation, under
 * `<installationId>:<source>`. Admission is by the source part; source listings leave those rows out.
 */
const fixture = vi.hoisted(() => ({
  rows: [] as Array<{ source: string; checkpoint: string | null }>,
  findManyArgs: [] as unknown[],
  ingested: [] as Array<{ checkpoints?: Record<string, string> }>,
}));
vi.mock("../db/index.js", () => {
  const db = {
    $transaction: async (fn: (tx: unknown) => unknown) => fn(db),
    securityFusionCollector: { findUnique: async () => null, upsert: async () => ({}), update: async () => ({}) },
    securityFusionNonce: { create: async () => undefined },
    securityFusionSourceState: {
      findMany: async (args: unknown) => {
        fixture.findManyArgs.push(args);
        return fixture.rows;
      },
    },
  };
  return { getDb: () => db };
});
vi.mock("../services/security-fusion-service.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../services/security-fusion-service.js")>()),
  ingestSecurityFusionBatch: async (batch: { checkpoints?: Record<string, string> }) => {
    fixture.ingested.push(batch);
    return { stored: 1, duplicates: 0, rejected: [], caseIds: [] };
  },
}));
vi.mock("../services/audit-service.js", () => ({
  logAuditEvent: vi.fn(),
  queryAuditEvents: vi.fn(),
  sanitizeDetails: (value: unknown) => value,
}));

import { errorHandler } from "../middleware/error-handler.js";
import { securityFusionIngestSignature, securityFusionRouter } from "./security-fusion.js";
import { SOURCE_ROWS } from "../services/source-state.js";

const app = new Hono();
app.onError(errorHandler);
app.route("/api/v1/security-fusion", securityFusionRouter);
const collectorSecret = "collector-fixture-".repeat(2);
let nonce = 0;
function signed(path: string, body = "", method = "GET") {
  const timestamp = new Date().toISOString();
  const value = `nonce-${++nonce}`;
  return app.request(`/api/v1/security-fusion${path}`, {
    method,
    ...(method === "GET" ? {} : { body }),
    headers: {
      "content-type": "application/json",
      "x-security-collector-id": "collector-a",
      "x-security-timestamp": timestamp,
      "x-security-nonce": value,
      "x-security-signature": securityFusionIngestSignature(collectorSecret, "collector-a", timestamp, value, body),
    },
  });
}
const event = {
  schemaVersion: "1.0",
  eventId: "a".repeat(64),
  source: "hivemem",
  sourceEventId: "srv-a:hivemem:audit:1",
  kind: "hivemem.memory.create",
  observedAt: "2026-12-10T10:00:00.000Z",
  severity: "low",
  confidence: 0.9,
  summary: "HiveMem memory.create by service svc (installation srv-a)",
};
const batch = (checkpoints: Record<string, string>) =>
  JSON.stringify({ schemaVersion: "1.0", collectorId: "collector-a", sentAt: new Date().toISOString(), events: [event], checkpoints });

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.stubEnv(
    "SECURITY_FUSION_COLLECTOR_CREDENTIALS_JSON",
    JSON.stringify({ "collector-a": { secret: collectorSecret, allowedSources: ["hivemem", "chattermost", "emberfold"] } }),
  );
  Object.assign(fixture, { rows: [], findManyArgs: [], ingested: [] });
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

it("accepts installation checkpoints for admitted sources and refuses others", async () => {
  const accepted = await signed("/ingest/events", batch({ hivemem: "c0", "srv-a:hivemem": "c1", "srv-b:emberfold": "c2" }), "POST");
  expect(accepted.status).toBe(202);
  expect(fixture.ingested.at(-1)!.checkpoints).toEqual({ hivemem: "c0", "srv-a:hivemem": "c1", "srv-b:emberfold": "c2" });
  // Admission is by the key's source: an installation cannot carry a source the collector may not send.
  expect((await signed("/ingest/events", batch({ "srv-a:hiveskills": "c1" }), "POST")).status).toBe(403);
  // Only suite audit products have installation cursors, and installation IDs keep their pattern.
  for (const key of ["srv-a:netflow", "Srv-A:hivemem", "srv-a:hivemem:x", ":hivemem", "-srv:hivemem"])
    expect([key, (await signed("/ingest/events", batch({ [key]: "c1" }), "POST")).status]).toEqual([key, 400]);
});

it("hands back plain and installation checkpoints of admitted sources only", async () => {
  fixture.rows = [
    { source: "hivemem", checkpoint: "c0" },
    { source: "srv-a:hivemem", checkpoint: "c1" },
    { source: "srv-b:chattermost", checkpoint: "c2" },
    { source: "srv-a:hiveskills", checkpoint: "c3" },
    { source: "srv-a:not-a-source", checkpoint: "c4" },
  ];
  const response = await signed("/ingest/checkpoints");
  expect(response.status).toBe(200);
  const body = (await response.json()) as { data: Record<string, string> };
  expect(body.data).toEqual({ hivemem: "c0", "srv-a:hivemem": "c1", "srv-b:chattermost": "c2" });
});

it("leaves installation checkpoint rows out of source listings", () => {
  expect(SOURCE_ROWS).toEqual({ NOT: { source: { contains: ":" } } });
});
